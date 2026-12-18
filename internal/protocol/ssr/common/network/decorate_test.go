package network

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/protocol/ssr/common/obfs"
	"github.com/jashok5/shadowsocks-go/internal/protocol/ssr/utils/binaryx"
)

func TestSharedSSRHandshakeUsesClientUID(t *testing.T) {
	const method, protocol, password = "chacha20-ietf", "auth_aes128_md5", "listener-pass"
	for _, tc := range []struct {
		name, param string
		accepted    bool
	}{
		{name: "personal credential", param: "10:client-pass", accepted: true},
		{name: "listener UID", param: "20:listener-pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			deadline := time.Now().Add(2 * time.Second)
			_ = clientConn.SetDeadline(deadline)
			_ = serverConn.SetDeadline(deadline)
			client, err := NewShadowsocksRDecorate(NewRequestWithTCP(clientConn), "tls1.2_ticket_auth", method, password,
				protocol, "", tc.param, "", 11538, true, 0, nil, obfs.NewObfsAuthChainData(protocol))
			if err != nil {
				t.Fatal(err)
			}
			users := map[string]string{string(binaryx.LEUint32ToBytes(10)): "client-pass"}
			server, err := NewShadowsocksRDecorate(NewRequestWithTCP(serverConn), "tls1.2_ticket_auth", method, password,
				protocol, "", "", "", 11538, false, 1, users, obfs.NewObfsAuthChainData(protocol))
			if err != nil {
				t.Fatal(err)
			}
			target := []byte{1, 127, 0, 0, 1, 0, 80}
			payload, err := client.protocol.ClientPreEncrypt(target)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := client.encryptor.Encrypt(payload)
			if err != nil {
				t.Fatal(err)
			}
			hello, err := client.obfs.ClientEncode(wire)
			if err != nil {
				t.Fatal(err)
			}
			finish, err := client.obfs.ClientEncode(nil)
			if err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = io.Copy(io.Discard, clientConn) }()
			go func() {
				if _, err := clientConn.Write(hello); err == nil {
					_, _ = clientConn.Write(finish)
				}
			}()
			got := make([]byte, len(target))
			_, err = io.ReadFull(server, got)
			if tc.accepted {
				if err != nil || !bytes.Equal(got, target) || server.UID != 10 {
					t.Fatalf("target=%v uid=%d err=%v", got, server.UID, err)
				}
			} else if err == nil || server.UID != 0 {
				t.Fatalf("listener UID passed client authentication: uid=%d err=%v", server.UID, err)
			}
		})
	}
}

func TestNewShadowsocksRDecorateRequiresObfsService(t *testing.T) {
	_, err := NewShadowsocksRDecorate(nil, "", "", "", "", "", "", "", 0, false, 0, nil, nil)
	if err == nil {
		t.Fatalf("expected error when obfs service is nil")
	}
}

func TestDetectInterfaceMTUByIPCacheHit(t *testing.T) {
	oldSlow := detectInterfaceMTUByIPSlowFunc
	oldTTL := mtuCacheTTL
	defer func() {
		detectInterfaceMTUByIPSlowFunc = oldSlow
		mtuCacheTTL = oldTTL
		mtuByIPCache = syncMapReset()
	}()

	var calls atomic.Int64
	detectInterfaceMTUByIPSlowFunc = func(ip net.IP) int {
		calls.Add(1)
		return 1500
	}
	mtuCacheTTL = time.Minute
	mtuByIPCache = syncMapReset()

	ip := net.ParseIP("127.0.0.1")
	if got := detectInterfaceMTUByIP(ip); got != 1500 {
		t.Fatalf("unexpected mtu: %d", got)
	}
	if got := detectInterfaceMTUByIP(ip); got != 1500 {
		t.Fatalf("unexpected mtu on cache hit: %d", got)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("expected slow path called once, got %d", n)
	}
}

func TestDetectInterfaceMTUByIPCacheTTLExpire(t *testing.T) {
	oldSlow := detectInterfaceMTUByIPSlowFunc
	oldTTL := mtuCacheTTL
	defer func() {
		detectInterfaceMTUByIPSlowFunc = oldSlow
		mtuCacheTTL = oldTTL
		mtuByIPCache = syncMapReset()
	}()

	var calls atomic.Int64
	detectInterfaceMTUByIPSlowFunc = func(ip net.IP) int {
		return int(1400 + calls.Add(1))
	}
	mtuCacheTTL = 10 * time.Millisecond
	mtuByIPCache = syncMapReset()

	ip := net.ParseIP("127.0.0.1")
	first := detectInterfaceMTUByIP(ip)
	time.Sleep(20 * time.Millisecond)
	second := detectInterfaceMTUByIP(ip)
	if first == second {
		t.Fatalf("expected mtu to refresh after ttl, first=%d second=%d", first, second)
	}
	if n := calls.Load(); n < 2 {
		t.Fatalf("expected slow path called at least twice, got %d", n)
	}
}

func BenchmarkDetectInterfaceMTUByIPCacheHit(b *testing.B) {
	oldSlow := detectInterfaceMTUByIPSlowFunc
	oldTTL := mtuCacheTTL
	defer func() {
		detectInterfaceMTUByIPSlowFunc = oldSlow
		mtuCacheTTL = oldTTL
		mtuByIPCache = syncMapReset()
	}()

	detectInterfaceMTUByIPSlowFunc = func(ip net.IP) int { return 1500 }
	mtuCacheTTL = time.Hour
	mtuByIPCache = syncMapReset()
	ip := net.ParseIP("127.0.0.1")
	_ = detectInterfaceMTUByIP(ip)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = detectInterfaceMTUByIP(ip)
	}
}

func syncMapReset() sync.Map {
	return sync.Map{}
}
