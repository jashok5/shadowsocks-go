package certmanager

import (
	"context"
	"net"
	"testing"
)

func TestPrepareListenerStartFailureCanRetry(t *testing.T) {
	blocker, err := net.Listen("tcp", ":80")
	if err != nil {
		t.Skipf("TCP port 80 unavailable for listener test: %v", err)
	}
	manager := New(nil)
	if _, err := manager.Prepare(context.Background(), "node.example.com"); err == nil {
		t.Fatal("expected occupied HTTP-01 listener port to fail")
	}
	_ = blocker.Close()
	if err := manager.EnsureHTTP01(); err != nil {
		t.Fatalf("HTTP-01 listener did not recover after port release: %v", err)
	}
	if err := manager.EnsureHTTP01(); err != nil {
		t.Fatalf("HTTP-01 listener cannot be reused: %v", err)
	}
}
