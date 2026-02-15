package tunnel

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogger_Levels(t *testing.T) {
	tests := []struct {
		name        string
		level       LogLevel
		logFunc     func(*Logger)
		shouldLog   bool
	}{
		{"DEBUG at DEBUG level", DEBUG, func(l *Logger) { l.Debug("test") }, true},
		{"INFO at DEBUG level", DEBUG, func(l *Logger) { l.Info("test") }, true},
		{"WARN at DEBUG level", DEBUG, func(l *Logger) { l.Warn("test") }, true},
		{"ERROR at DEBUG level", DEBUG, func(l *Logger) { l.Error("test") }, true},
		
		{"DEBUG at INFO level", INFO, func(l *Logger) { l.Debug("test") }, false},
		{"INFO at INFO level", INFO, func(l *Logger) { l.Info("test") }, true},
		{"WARN at INFO level", INFO, func(l *Logger) { l.Warn("test") }, true},
		{"ERROR at INFO level", INFO, func(l *Logger) { l.Error("test") }, true},
		
		{"DEBUG at WARN level", WARN, func(l *Logger) { l.Debug("test") }, false},
		{"INFO at WARN level", WARN, func(l *Logger) { l.Info("test") }, false},
		{"WARN at WARN level", WARN, func(l *Logger) { l.Warn("test") }, true},
		{"ERROR at WARN level", WARN, func(l *Logger) { l.Error("test") }, true},
		
		{"DEBUG at ERROR level", ERROR, func(l *Logger) { l.Debug("test") }, false},
		{"INFO at ERROR level", ERROR, func(l *Logger) { l.Info("test") }, false},
		{"WARN at ERROR level", ERROR, func(l *Logger) { l.Warn("test") }, false},
		{"ERROR at ERROR level", ERROR, func(l *Logger) { l.Error("test") }, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			logger := NewLogger(tt.level, buf, "")
			tt.logFunc(logger)

			output := buf.String()
			if tt.shouldLog && output == "" {
				t.Errorf("Expected log output, got none")
			}
			if !tt.shouldLog && output != "" {
				t.Errorf("Expected no log output, got: %s", output)
			}
		})
	}
}

func TestLogger_Format(t *testing.T) {
	buf := &bytes.Buffer{}
	logger := NewLogger(INFO, buf, "test-prefix")

	logger.Info("test message with %s", "args")

	output := buf.String()
	
	if !strings.Contains(output, "INFO") {
		t.Error("Expected output to contain 'INFO'")
	}
	if !strings.Contains(output, "test message with args") {
		t.Error("Expected output to contain formatted message")
	}
	if !strings.Contains(output, "test-prefix") {
		t.Error("Expected output to contain prefix")
	}
}

func TestLogger_SetLevel(t *testing.T) {
	buf := &bytes.Buffer{}
	logger := NewLogger(INFO, buf, "")

	logger.Debug("debug1")
	if buf.Len() > 0 {
		t.Error("Expected no output for DEBUG at INFO level")
	}

	logger.SetLevel(DEBUG)
	logger.Debug("debug2")
	
	if buf.Len() == 0 {
		t.Error("Expected output for DEBUG after setting level to DEBUG")
	}
}

func TestLogger_WithPrefix(t *testing.T) {
	buf := &bytes.Buffer{}
	logger := NewLogger(INFO, buf, "parent")
	childLogger := logger.WithPrefix("child")

	childLogger.Info("test")

	output := buf.String()
	if !strings.Contains(output, "parent:child") {
		t.Errorf("Expected prefix 'parent:child', got: %s", output)
	}
}

func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		input    string
		expected LogLevel
		wantErr  bool
	}{
		{"DEBUG", DEBUG, false},
		{"debug", DEBUG, false},
		{"INFO", INFO, false},
		{"info", INFO, false},
		{"WARN", WARN, false},
		{"warn", WARN, false},
		{"WARNING", WARN, false},
		{"ERROR", ERROR, false},
		{"error", ERROR, false},
		{"INVALID", INFO, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			level, err := ParseLogLevel(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseLogLevel(%s) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr && level != tt.expected {
				t.Errorf("ParseLogLevel(%s) = %v, want %v", tt.input, level, tt.expected)
			}
		})
	}
}

func TestLogLevel_String(t *testing.T) {
	tests := []struct {
		level    LogLevel
		expected string
	}{
		{DEBUG, "DEBUG"},
		{INFO, "INFO"},
		{WARN, "WARN"},
		{ERROR, "ERROR"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if tt.level.String() != tt.expected {
				t.Errorf("LogLevel.String() = %s, want %s", tt.level.String(), tt.expected)
			}
		})
	}
}

func TestGetDefaultLogger(t *testing.T) {
	logger := GetDefaultLogger()
	if logger == nil {
		t.Error("Expected non-nil default logger")
	}

	// Should return the same instance
	logger2 := GetDefaultLogger()
	if logger != logger2 {
		t.Error("Expected GetDefaultLogger to return same instance")
	}
}
