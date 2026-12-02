package paymentconnection

import (
	"testing"
	"time"
)

func TestConnectionLimiterEnforcesPerKeyWindow(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter := newConnectionLimiter(2, time.Minute)
	limiter.now = func() time.Time { return now }
	if !limiter.allow("connection-a") || !limiter.allow("connection-a") || limiter.allow("connection-a") {
		t.Fatal("limiter did not enforce the configured attempt count")
	}
	if !limiter.allow("connection-b") {
		t.Fatal("one connection's limit affected another connection")
	}
	now = now.Add(time.Minute)
	if !limiter.allow("connection-a") {
		t.Fatal("limiter did not reset after the time window")
	}
}
