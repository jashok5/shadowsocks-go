package runtime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestProtocolLimitersShareDirectionalBucketsAndUpdateInPlace(t *testing.T) {
	limiters := NewProtocolLimiters()
	users := []ProtocolUser{{ID: 8, Enabled: true, SpeedLimit: 1}}
	limiters.Update(2, users)
	limiters.mu.RLock()
	up, down := limiters.up[8], limiters.down[8]
	limiters.mu.RUnlock()
	if up == nil || down == nil || up == down {
		t.Fatal("expected independent upload and download limiters")
	}
	if up.Limit() != 125000 {
		t.Fatalf("expected 1 Mbps to convert to 125000 bytes/s, got %v", up.Limit())
	}
	if err := limiters.WaitUpload(context.Background(), 8, 1); err != nil {
		t.Fatal(err)
	}
	limiters.Update(0, []ProtocolUser{{ID: 8, Enabled: true, SpeedLimit: 2}})
	limiters.mu.RLock()
	updated := limiters.up[8]
	limiters.mu.RUnlock()
	if updated != up {
		t.Fatal("rate update replaced limiter and discarded its token state")
	}
	if updated.Limit() != 250000 {
		t.Fatalf("expected updated rate 250000 bytes/s, got %v", updated.Limit())
	}
}

func TestProtocolSessionRegistryRevokesDisabledAndRemovedUsers(t *testing.T) {
	registry := NewProtocolSessionRegistry([]ProtocolUser{{ID: 3, Credential: "a", Enabled: true, MaxConnections: 2}})
	closed := 0
	if _, err := registry.Register(3, func() { closed++ }); err != nil {
		t.Fatal(err)
	}
	registry.Update([]ProtocolUser{{ID: 3, Credential: "a", Enabled: false}})
	if closed != 1 || registry.Active(3) != 0 || registry.Authorize(3) {
		t.Fatalf("disabled user session was not revoked: closed=%d active=%d", closed, registry.Active(3))
	}
	registry.Update(nil)
	if registry.Authorize(3) {
		t.Fatal("removed user remained authorized")
	}
}

func TestProtocolLimitWaitHonorsCancellation(t *testing.T) {
	limiters := NewProtocolLimiters()
	limiters.Update(0, []ProtocolUser{{ID: 5, Enabled: true, SpeedLimit: 0.001}})
	if err := limiters.WaitUpload(context.Background(), 5, 1000); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	err := limiters.WaitUpload(ctx, 5, 1000)
	if err == nil || (!errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "would exceed context deadline")) {
		t.Fatalf("expected canceled limiter wait, got %v", err)
	}
}

func TestProtocolLowRateLimiterWaitsAtConfiguredRate(t *testing.T) {
	limiters := NewProtocolLimiters()
	limiters.Update(0, []ProtocolUser{{ID: 5, Enabled: true, SpeedLimit: 0.01}})
	started := time.Now()
	if err := limiters.WaitUpload(context.Background(), 5, 2048); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < 150*time.Millisecond {
		t.Fatalf("low-rate limiter returned too quickly: %s", elapsed)
	}
}
