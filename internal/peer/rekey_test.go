package peer

import (
	"crypto/rand"
	"testing"
	"time"
)

func TestSessionKeys(t *testing.T) {
	t.Run("creation", func(t *testing.T) {
		var sendKey, recvKey, authKey [32]byte
		rand.Read(sendKey[:])
		rand.Read(recvKey[:])
		rand.Read(authKey[:])

		sk, err := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)
		if err != nil {
			t.Fatalf("NewSessionKeys failed: %v", err)
		}

		if sk == nil {
			t.Fatal("NewSessionKeys returned nil")
		}

		if sk.GetSendCipher() == nil {
			t.Error("send cipher is nil")
		}

		if sk.GetRecvCipher() == nil {
			t.Error("recv cipher is nil")
		}

		if sk.GetRekeyState() != RekeyStateActive {
			t.Errorf("initial state should be Active, got %s", sk.GetRekeyState())
		}
	})

	t.Run("counter management", func(t *testing.T) {
		var sendKey, recvKey, authKey [32]byte
		rand.Read(sendKey[:])
		rand.Read(recvKey[:])
		rand.Read(authKey[:])

		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)

		// Send counter should increment
		c1 := sk.GetSendCounter()
		c2 := sk.GetSendCounter()

		if c2 != c1+1 {
			t.Errorf("send counter not incrementing: %d -> %d", c1, c2)
		}

		// Recv counter should update correctly
		sk.UpdateRecvCounter(100)
		if sk.GetRecvCounter() != 100 {
			t.Errorf("recv counter not updated: got %d, want 100", sk.GetRecvCounter())
		}

		// Should not decrease
		sk.UpdateRecvCounter(50)
		if sk.GetRecvCounter() != 100 {
			t.Errorf("recv counter should not decrease: got %d", sk.GetRecvCounter())
		}
	})

	t.Run("stats tracking", func(t *testing.T) {
		var sendKey, recvKey, authKey [32]byte
		rand.Read(sendKey[:])
		rand.Read(recvKey[:])
		rand.Read(authKey[:])

		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)

		sk.UpdateStats(10, 20, 1000, 2000)
		sk.UpdateStats(5, 10, 500, 1000)

		msgSent, msgRecv, bytesSent, bytesRecv := sk.GetStats()

		if msgSent != 15 {
			t.Errorf("messages sent: got %d, want 15", msgSent)
		}
		if msgRecv != 30 {
			t.Errorf("messages recv: got %d, want 30", msgRecv)
		}
		if bytesSent != 1500 {
			t.Errorf("bytes sent: got %d, want 1500", bytesSent)
		}
		if bytesRecv != 3000 {
			t.Errorf("bytes recv: got %d, want 3000", bytesRecv)
		}
	})
}

func TestShouldRekey(t *testing.T) {
	var sendKey, recvKey, authKey [32]byte
	rand.Read(sendKey[:])
	rand.Read(recvKey[:])
	rand.Read(authKey[:])

	t.Run("time-based rekey", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 100*time.Millisecond)

		if sk.ShouldRekey(0, 0) {
			t.Error("should not rekey immediately")
		}

		time.Sleep(150 * time.Millisecond)

		if !sk.ShouldRekey(0, 0) {
			t.Error("should rekey after interval")
		}
	})

	t.Run("message-based rekey", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 1*time.Hour)

		sk.UpdateStats(999, 0, 0, 0)
		if sk.ShouldRekey(1000, 0) {
			t.Error("should not rekey before limit")
		}

		sk.UpdateStats(1, 0, 0, 0) // Total = 1000
		if !sk.ShouldRekey(1000, 0) {
			t.Error("should rekey at message limit")
		}
	})

	t.Run("byte-based rekey", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 1*time.Hour)

		sk.UpdateStats(0, 0, 999, 0)
		if sk.ShouldRekey(0, 1000) {
			t.Error("should not rekey before byte limit")
		}

		sk.UpdateStats(0, 0, 1, 0) // Total = 1000
		if !sk.ShouldRekey(0, 1000) {
			t.Error("should rekey at byte limit")
		}
	})

	t.Run("no rekey during in-progress rekey", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 50*time.Millisecond)

		time.Sleep(100 * time.Millisecond)

		// Initiate rekey
		sk.InitiateRekey()

		if sk.ShouldRekey(0, 0) {
			t.Error("should not rekey when already in progress")
		}
	})
}

func TestRekeyStateMachine(t *testing.T) {
	var sendKey, recvKey, authKey [32]byte
	rand.Read(sendKey[:])
	rand.Read(recvKey[:])
	rand.Read(authKey[:])

	var psk [32]byte
	rand.Read(psk[:])

	t.Run("full rekey flow - initiator", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)

		// State 1: Active
		if sk.GetRekeyState() != RekeyStateActive {
			t.Errorf("initial state should be Active, got %s", sk.GetRekeyState())
		}

		// State 2: Initiate rekey
		_, err := sk.InitiateRekey()
		if err != nil {
			t.Fatalf("InitiateRekey failed: %v", err)
		}

		if sk.GetRekeyState() != RekeyStatePending {
			t.Errorf("state should be Pending after initiate, got %s", sk.GetRekeyState())
		}

		// State 3: Prepare keys
		var remoteNonce [32]byte
		rand.Read(remoteNonce[:])

		err = sk.PrepareRekeyKeys(psk, remoteNonce, true)
		if err != nil {
			t.Fatalf("PrepareRekeyKeys failed: %v", err)
		}

		if sk.GetRekeyState() != RekeyStateInProgress {
			t.Errorf("state should be InProgress after prepare, got %s", sk.GetRekeyState())
		}

		// State 4: Activate new keys
		err = sk.ActivateRekeyKeys()
		if err != nil {
			t.Fatalf("ActivateRekeyKeys failed: %v", err)
		}

		if sk.GetRekeyState() != RekeyStateActive {
			t.Errorf("state should be Active after activate, got %s", sk.GetRekeyState())
		}

		// Verify counters were reset
		if sk.GetSendCounter() != 0 {
			t.Error("send counter should be reset after rekey")
		}

		if sk.GetRecvCounter() != 0 {
			t.Error("recv counter should be reset after rekey")
		}

		// Verify stats were reset
		msgSent, msgRecv, bytesSent, bytesRecv := sk.GetStats()
		if msgSent != 0 || msgRecv != 0 || bytesSent != 0 || bytesRecv != 0 {
			t.Error("stats should be reset after rekey")
		}

		// Verify nonce was cleared
		storedNonce := sk.GetRekeyNonce()
		if storedNonce != [32]byte{} {
			t.Error("rekey nonce should be cleared after activation")
		}
	})

	t.Run("full rekey flow - responder", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)

		// Responder receives remote nonce
		var remoteNonce [32]byte
		rand.Read(remoteNonce[:])

		// Generate local nonce
		_, err := sk.InitiateRekey()
		if err != nil {
			t.Fatalf("InitiateRekey failed: %v", err)
		}

		// Prepare keys as responder (isInitiator=false)
		err = sk.PrepareRekeyKeys(psk, remoteNonce, false)
		if err != nil {
			t.Fatalf("PrepareRekeyKeys failed: %v", err)
		}

		// Activate keys
		err = sk.ActivateRekeyKeys()
		if err != nil {
			t.Fatalf("ActivateRekeyKeys failed: %v", err)
		}

		if sk.GetRekeyState() != RekeyStateActive {
			t.Error("responder should be in Active state after rekey")
		}
	})

	t.Run("abort rekey", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)

		sk.InitiateRekey()
		if sk.GetRekeyState() != RekeyStatePending {
			t.Error("state should be Pending before abort")
		}

		sk.AbortRekey()

		if sk.GetRekeyState() != RekeyStateActive {
			t.Error("state should be Active after abort")
		}

		nonce := sk.GetRekeyNonce()
		if nonce != [32]byte{} {
			t.Error("nonce should be cleared after abort")
		}
	})

	t.Run("invalid state transitions", func(t *testing.T) {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)

		// Try to activate without preparing
		err := sk.ActivateRekeyKeys()
		if err == nil {
			t.Error("should error when activating from Active state")
		}

		// Try to prepare without initiating
		var remoteNonce [32]byte
		rand.Read(remoteNonce[:])
		err = sk.PrepareRekeyKeys(psk, remoteNonce, true)
		if err == nil {
			t.Error("should error when preparing from Active state")
		}
	})
}

func TestRekeyMessageEncoding(t *testing.T) {
	var nonce, authKey [32]byte
	rand.Read(nonce[:])
	rand.Read(authKey[:])

	t.Run("encode and decode", func(t *testing.T) {
		msg := EncodeRekeyMessage(nonce, authKey)

		if len(msg) != 64 {
			t.Errorf("message length mismatch: got %d, want 64", len(msg))
		}

		decodedNonce, err := DecodeRekeyMessage(msg, authKey)
		if err != nil {
			t.Fatalf("DecodeRekeyMessage failed: %v", err)
		}

		if decodedNonce != nonce {
			t.Error("nonce mismatch after decode")
		}
	})

	t.Run("HMAC verification failure", func(t *testing.T) {
		msg := EncodeRekeyMessage(nonce, authKey)

		var wrongAuthKey [32]byte
		rand.Read(wrongAuthKey[:])

		_, err := DecodeRekeyMessage(msg, wrongAuthKey)
		if err == nil {
			t.Error("should fail with wrong auth key")
		}
	})

	t.Run("message too short", func(t *testing.T) {
		shortMsg := []byte{1, 2, 3}

		var authKey [32]byte
		_, err := DecodeRekeyMessage(shortMsg, authKey)
		if err == nil {
			t.Error("should fail with short message")
		}
	})
}

func TestRekeyDeterminism(t *testing.T) {
	// Verify that both sides derive the same keys
	var psk [32]byte
	var initiatorNonce, responderNonce [32]byte

	rand.Read(psk[:])
	rand.Read(initiatorNonce[:])
	rand.Read(responderNonce[:])

	var sendKey, recvKey, authKey [32]byte
	rand.Read(sendKey[:])
	rand.Read(recvKey[:])
	rand.Read(authKey[:])

	// Initiator side
	skInit, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)
	skInit.rekeyNonce = initiatorNonce
	skInit.rekeyState = RekeyStatePending
	err := skInit.PrepareRekeyKeys(psk, responderNonce, true)
	if err != nil {
		t.Fatalf("initiator PrepareRekeyKeys failed: %v", err)
	}

	// Responder side
	skResp, _ := NewSessionKeys(recvKey, sendKey, authKey, 2*time.Hour) // Note: keys swapped
	skResp.rekeyNonce = responderNonce
	skResp.rekeyState = RekeyStatePending
	err = skResp.PrepareRekeyKeys(psk, initiatorNonce, false)
	if err != nil {
		t.Fatalf("responder PrepareRekeyKeys failed: %v", err)
	}

	// Verify: initiator's send key = responder's recv key
	if skInit.nextSendKey != skResp.nextRecvKey {
		t.Error("initiator send key != responder recv key")
	}

	// Verify: initiator's recv key = responder's send key
	if skInit.nextRecvKey != skResp.nextSendKey {
		t.Error("initiator recv key != responder send key")
	}

	// Verify: both have same auth key
	if skInit.nextAuthKey != skResp.nextAuthKey {
		t.Error("auth keys don't match")
	}
}

func BenchmarkRekey(b *testing.B) {
	var sendKey, recvKey, authKey, psk [32]byte
	rand.Read(sendKey[:])
	rand.Read(recvKey[:])
	rand.Read(authKey[:])
	rand.Read(psk[:])

	var remoteNonce [32]byte
	rand.Read(remoteNonce[:])

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)
		sk.InitiateRekey()
		sk.PrepareRekeyKeys(psk, remoteNonce, true)
		sk.ActivateRekeyKeys()
	}
}

func BenchmarkRekeyMessageEncoding(b *testing.B) {
	var nonce, authKey [32]byte
	rand.Read(nonce[:])
	rand.Read(authKey[:])

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msg := EncodeRekeyMessage(nonce, authKey)
		_, _ = DecodeRekeyMessage(msg, authKey)
	}
}
