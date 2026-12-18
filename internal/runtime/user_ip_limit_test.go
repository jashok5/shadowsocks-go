package runtime

import (
	"sync"
	"testing"
	"time"
)

func TestUserIPConnectionRegistrySharesQuotaBetweenTCPAndUDP(t *testing.T) {
	registry := NewUserIPConnectionRegistry()
	registry.Update([]ProtocolUser{{ID: 7, Enabled: true, MaxConnections: 1}})
	if !registry.AllowPacket(7, "[2001:db8::1]:1234") {
		t.Fatal("first UDP IP was rejected")
	}
	release, err := registry.Register(7, "2001:0db8:0:0:0:0:0:1", func() {})
	if err != nil || registry.ActiveIPs(7) != 1 {
		t.Fatalf("same IPv6 address should share one slot: %v", err)
	}
	if registry.AllowPacket(7, "192.0.2.11") {
		t.Fatal("UDP accepted a second IP")
	}
	release()
	if _, err := registry.Register(7, "192.0.2.11", func() {}); err == nil {
		t.Fatal("TCP ignored the active UDP IP")
	}
	registry.packets[7]["2001:db8::1"] = time.Now().Add(-udpIPIdleTimeout)
	if !registry.AllowPacket(7, "192.0.2.11") {
		t.Fatal("expired UDP IP did not release quota")
	}
	registry.Update([]ProtocolUser{{ID: 7, Enabled: true, DisconnectIP: []string{"192.0.2.11"}}})
	if registry.AllowPacketReply(7, "192.0.2.11") || registry.AllowPacket(7, "192.0.2.11") {
		t.Fatal("banned IP still allowed UDP traffic")
	}
}

func TestUserIPConnectionRegistryCountsDistinctIPsAndUpdatesBanList(t *testing.T) {
	registry := NewUserIPConnectionRegistry()
	registry.Update([]ProtocolUser{{ID: 7, Enabled: true, MaxConnections: 1}})
	var mu sync.Mutex
	closed := 0
	closeSession := func() { mu.Lock(); closed++; mu.Unlock() }

	releaseFirst, err := registry.Register(7, "192.0.2.10:1000", closeSession)
	if err != nil {
		t.Fatal(err)
	}
	releaseSameIP, err := registry.Register(7, "::ffff:192.0.2.10", closeSession)
	if err != nil {
		t.Fatalf("same public IP should share one slot: %v", err)
	}
	if _, err := registry.Register(7, "192.0.2.11", closeSession); err == nil {
		t.Fatal("expected a second public IP to exceed the limit")
	}
	if got := registry.ActiveIPs(7); got != 1 {
		t.Fatalf("expected one active public IP, got %d", got)
	}

	registry.Update([]ProtocolUser{{ID: 7, Enabled: true, MaxConnections: 1, DisconnectIP: []string{"192.0.2.10"}}})
	mu.Lock()
	if closed != 2 {
		t.Fatalf("expected both same-IP sessions to close, got %d", closed)
	}
	mu.Unlock()
	if got := registry.ActiveIPs(7); got != 0 {
		t.Fatalf("banned IP should release its slot, got %d", got)
	}
	if _, err := registry.Register(7, "192.0.2.10", closeSession); err == nil {
		t.Fatal("banned IP should be rejected")
	}

	registry.Update([]ProtocolUser{{ID: 7, Enabled: true, MaxConnections: 1}})
	releaseAfterUnban, err := registry.Register(7, "192.0.2.10", closeSession)
	if err != nil {
		t.Fatalf("IP should be accepted after removal from ban list: %v", err)
	}
	releaseAfterUnban()
	releaseSameIP()
	releaseFirst()
}

func TestUserIPConnectionRegistryConcurrentDistinctIPLimit(t *testing.T) {
	registry := NewUserIPConnectionRegistry()
	registry.Update([]ProtocolUser{{ID: 8, Enabled: true, MaxConnections: 1}})
	var wg sync.WaitGroup
	accepted := 0
	var mu sync.Mutex
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		wg.Go(func() {
			if _, err := registry.Register(8, ip, func() {}); err == nil {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("expected exactly one concurrent public IP to be admitted, got %d", accepted)
	}
}
