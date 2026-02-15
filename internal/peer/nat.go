package peer

import (
	"fmt"
	"log"
	"net/netip"
	"sync"
	"time"
)

const (
	// Default session expiry timeout (no packets for 180 seconds)
	DefaultSessionExpiry = 180 * time.Second

	// Minimum time between endpoint roaming logs (to avoid spam)
	RoamingLogThrottle = 5 * time.Second
)

// EndpointRoaming handles atomic endpoint updates with roaming detection
type EndpointRoaming struct {
	mu              sync.RWMutex
	endpoint        netip.AddrPort
	lastUpdate      time.Time
	lastRoamingLog  time.Time
	roamingCount    uint64
	logThrottle     time.Duration
	enableLogging   bool
}

// NewEndpointRoaming creates a new endpoint roaming manager
func NewEndpointRoaming(enableLogging bool) *EndpointRoaming {
	return &EndpointRoaming{
		lastUpdate:     time.Now(),
		logThrottle:    RoamingLogThrottle,
		enableLogging:  enableLogging,
	}
}

// GetEndpoint returns the current endpoint (thread-safe)
func (er *EndpointRoaming) GetEndpoint() netip.AddrPort {
	er.mu.RLock()
	defer er.mu.RUnlock()
	return er.endpoint
}

// UpdateEndpoint atomically updates the endpoint and detects roaming
// Returns true if the endpoint changed (roaming occurred)
func (er *EndpointRoaming) UpdateEndpoint(newEndpoint netip.AddrPort, peerName string) bool {
	er.mu.Lock()
	defer er.mu.Unlock()

	// Check if endpoint changed
	if er.endpoint == newEndpoint {
		return false
	}

	oldEndpoint := er.endpoint
	er.endpoint = newEndpoint
	er.lastUpdate = time.Now()
	er.roamingCount++

	// Log roaming event (throttled)
	if er.enableLogging && time.Since(er.lastRoamingLog) >= er.logThrottle {
		if oldEndpoint.IsValid() {
			log.Printf("[ROAMING] Peer %s endpoint changed: %s -> %s (count: %d)",
				peerName, oldEndpoint, newEndpoint, er.roamingCount)
		} else {
			log.Printf("[ROAMING] Peer %s endpoint set: %s (initial)",
				peerName, newEndpoint)
		}
		er.lastRoamingLog = time.Now()
	}

	return true
}

// GetRoamingCount returns the total number of endpoint changes
func (er *EndpointRoaming) GetRoamingCount() uint64 {
	er.mu.RLock()
	defer er.mu.RUnlock()
	return er.roamingCount
}

// GetLastUpdate returns when the endpoint was last updated
func (er *EndpointRoaming) GetLastUpdate() time.Time {
	er.mu.RLock()
	defer er.mu.RUnlock()
	return er.lastUpdate
}

// SetLoggingEnabled enables or disables roaming logging
func (er *EndpointRoaming) SetLoggingEnabled(enabled bool) {
	er.mu.Lock()
	defer er.mu.Unlock()
	er.enableLogging = enabled
}

// SessionExpiry handles session timeout and re-handshake triggering
type SessionExpiry struct {
	mu              sync.RWMutex
	expiryTimeout   time.Duration
	lastActivity    time.Time
	expiryCheckTime time.Time
	expiredCount    uint64
}

// NewSessionExpiry creates a new session expiry manager
func NewSessionExpiry(timeout time.Duration) *SessionExpiry {
	if timeout == 0 {
		timeout = DefaultSessionExpiry
	}

	return &SessionExpiry{
		expiryTimeout:   timeout,
		lastActivity:    time.Now(),
		expiryCheckTime: time.Now(),
	}
}

// UpdateActivity updates the last activity timestamp
func (se *SessionExpiry) UpdateActivity() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.lastActivity = time.Now()
}

// IsExpired checks if the session has expired (no activity for timeout period)
func (se *SessionExpiry) IsExpired() bool {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return time.Since(se.lastActivity) >= se.expiryTimeout
}

// GetTimeSinceActivity returns how long since last activity
func (se *SessionExpiry) GetTimeSinceActivity() time.Duration {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return time.Since(se.lastActivity)
}

// GetExpiryTimeout returns the expiry timeout duration
func (se *SessionExpiry) GetExpiryTimeout() time.Duration {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.expiryTimeout
}

// SetExpiryTimeout updates the expiry timeout
func (se *SessionExpiry) SetExpiryTimeout(timeout time.Duration) {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.expiryTimeout = timeout
}

// MarkExpired increments the expiry count
func (se *SessionExpiry) MarkExpired() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.expiredCount++
	se.expiryCheckTime = time.Now()
}

// GetExpiredCount returns the total number of expirations
func (se *SessionExpiry) GetExpiredCount() uint64 {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.expiredCount
}

// Reset resets the session expiry state
func (se *SessionExpiry) Reset() {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.lastActivity = time.Now()
}

// PeerTimer consolidates all peer timing logic
type PeerTimer struct {
	peer            *Peer
	keepalive       *KeepaliveManager
	sessionExpiry   *SessionExpiry
	endpointRoaming *EndpointRoaming
	stopCh          chan struct{}
	wg              sync.WaitGroup
}

// NewPeerTimer creates a new peer timer manager
func NewPeerTimer(peer *Peer, keepaliveInterval time.Duration, expiryTimeout time.Duration) *PeerTimer {
	return &PeerTimer{
		peer:            peer,
		keepalive:       NewKeepaliveManager(keepaliveInterval),
		sessionExpiry:   NewSessionExpiry(expiryTimeout),
		endpointRoaming: NewEndpointRoaming(true),
		stopCh:          make(chan struct{}),
	}
}

// Start begins the timer goroutines
func (pt *PeerTimer) Start(onKeepalive func(*Peer), onExpiry func(*Peer)) {
	pt.wg.Add(1)
	go pt.timerLoop(onKeepalive, onExpiry)
}

// Stop stops the timer goroutines
func (pt *PeerTimer) Stop() {
	close(pt.stopCh)
	pt.wg.Wait()
}

// timerLoop runs periodic checks for keepalive and expiry
func (pt *PeerTimer) timerLoop(onKeepalive func(*Peer), onExpiry func(*Peer)) {
	defer pt.wg.Done()

	// Use minimum of keepalive interval, expiry timeout/2, or 10 seconds for tick rate
	tickInterval := 10 * time.Second

	// Check keepalive interval
	if pt.keepalive.IsEnabled() && pt.keepalive.GetInterval() < tickInterval {
		tickInterval = pt.keepalive.GetInterval()
	}

	// Check expiry timeout (use half to ensure timely detection)
	expiryTimeout := pt.sessionExpiry.GetExpiryTimeout()
	if expiryTimeout > 0 && expiryTimeout/2 < tickInterval {
		tickInterval = expiryTimeout / 2
	}

	// Minimum tick of 10ms for testing
	if tickInterval < 10*time.Millisecond {
		tickInterval = 10 * time.Millisecond
	}

	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Check for session expiry
			if pt.sessionExpiry.IsExpired() {
				currentState := pt.peer.GetState()
				if currentState == StateEstablished {
					log.Printf("[EXPIRY] Peer %s session expired after %v of inactivity",
						pt.peer.Name, pt.sessionExpiry.GetTimeSinceActivity())

					pt.peer.SetState(StateExpired)
					pt.sessionExpiry.MarkExpired()

					if onExpiry != nil {
						onExpiry(pt.peer)
					}
				}
			}

			// Check for keepalive
			if pt.keepalive.IsEnabled() {
				lastSend := pt.peer.GetLastSend()
				if pt.keepalive.ShouldSendKeepalive(lastSend) {
					if onKeepalive != nil {
						onKeepalive(pt.peer)
					}
					pt.keepalive.MarkKeepaliveSent()
				}
			}

		case <-pt.stopCh:
			return
		}
	}
}

// GetKeepaliveManager returns the keepalive manager
func (pt *PeerTimer) GetKeepaliveManager() *KeepaliveManager {
	return pt.keepalive
}

// GetSessionExpiry returns the session expiry manager
func (pt *PeerTimer) GetSessionExpiry() *SessionExpiry {
	return pt.sessionExpiry
}

// GetEndpointRoaming returns the endpoint roaming manager
func (pt *PeerTimer) GetEndpointRoaming() *EndpointRoaming {
	return pt.endpointRoaming
}

// UpdateActivity updates activity timestamps for the peer
func (pt *PeerTimer) UpdateActivity() {
	pt.peer.SetLastRecv(time.Now())
	pt.sessionExpiry.UpdateActivity()
}

// UpdateEndpoint atomically updates the peer's endpoint with roaming detection
func (pt *PeerTimer) UpdateEndpoint(newEndpoint netip.AddrPort) bool {
	roamed := pt.endpointRoaming.UpdateEndpoint(newEndpoint, pt.peer.Name)
	if roamed {
		pt.peer.SetEndpoint(newEndpoint)
	}
	return roamed
}

// NATTraversalConfig holds configuration for NAT traversal features
type NATTraversalConfig struct {
	KeepaliveInterval time.Duration
	SessionExpiry     time.Duration
	RekeyInterval     time.Duration
	RekeyMaxMessages  uint64
	RekeyMaxBytes     uint64
	EnableRoamingLog  bool
}

// DefaultNATTraversalConfig returns default NAT traversal configuration
func DefaultNATTraversalConfig() NATTraversalConfig {
	return NATTraversalConfig{
		KeepaliveInterval: 25 * time.Second,
		SessionExpiry:     180 * time.Second,
		RekeyInterval:     2 * time.Hour,
		RekeyMaxMessages:  1000000, // 1 million messages
		RekeyMaxBytes:     1 << 30, // 1 GB
		EnableRoamingLog:  true,
	}
}

// ValidateNATTraversalConfig validates the NAT traversal configuration
func ValidateNATTraversalConfig(cfg NATTraversalConfig) error {
	if cfg.KeepaliveInterval < 0 {
		return fmt.Errorf("keepalive interval must be non-negative")
	}

	if cfg.SessionExpiry < 0 {
		return fmt.Errorf("session expiry must be non-negative")
	}

	if cfg.SessionExpiry > 0 && cfg.KeepaliveInterval > 0 {
		// Keepalive should be less than session expiry to prevent unnecessary expirations
		if cfg.KeepaliveInterval >= cfg.SessionExpiry {
			return fmt.Errorf("keepalive interval (%v) must be less than session expiry (%v)",
				cfg.KeepaliveInterval, cfg.SessionExpiry)
		}
	}

	if cfg.RekeyInterval < 0 {
		return fmt.Errorf("rekey interval must be non-negative")
	}

	return nil
}
