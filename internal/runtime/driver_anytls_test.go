package runtime

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	anytls "github.com/anytls/sing-anytls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func TestAnyTLSDriverSingClientTLSEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	echo := startAnyTLSTCPEcho(t)
	certFile, keyFile, certificate := writeHysteria2DriverCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenPort := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()

	credential := "550e8400-e29b-41d4-a716-446655440000"
	users := []ProtocolUser{{ID: 42, Credential: credential, Enabled: true}}
	limiters := NewProtocolLimiters()
	limiters.Update(0, users)
	sessions := NewProtocolSessionRegistry(users)
	ipConnections := NewUserIPConnectionRegistry()
	ipConnections.Update(users)
	var trafficMu sync.Mutex
	var traffic ProtocolTraffic
	trafficEvents := make(chan [3]int64, 8)
	policy := &ProtocolPolicy{
		Sessions:      sessions,
		Limiters:      limiters,
		IPConnections: ipConnections,
		Traffic: func(id int, upload, download int64) {
			trafficMu.Lock()
			traffic.Upload += upload
			traffic.Download += download
			trafficMu.Unlock()
			trafficEvents <- [3]int64{int64(id), upload, download}
		},
	}
	config := NodeProtocolConfig{
		NodeID:        42,
		Sort:          AnyTLSSort,
		ListenAddress: "127.0.0.1",
		ListenPort:    listenPort,
		TLSMode:       "tls",
		TLSCertFile:   certFile,
		TLSKeyFile:    keyFile,
		Users:         users,
		Limiters:      limiters,
		Sessions:      sessions,
		Policy:        policy,
		Traffic:       map[int]ProtocolTraffic{},
	}
	driver := NewAnyTLSDriver().(*AnyTLSDriver)
	if err := driver.Start(ctx, config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = driver.Stop(context.Background()) })

	rootCAs := testRootPool(t, certificate)
	client, err := anytls.NewClient(ctx, anytls.ClientConfig{
		Password: credential,
		DialOut: func(ctx context.Context) (net.Conn, error) {
			dialer := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootCAs, ServerName: "localhost"}}
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)))
		},
		DisableReuse: true,
		Logger:       logger.NOP(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	proxy, err := client.CreateProxy(ctx, M.ParseSocksaddr(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if _, err := proxy.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 4)
	if _, err := io.ReadFull(proxy, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "ping" {
		t.Fatalf("echo response = %q", response)
	}

	select {
	case item := <-trafficEvents:
		if item[0] != 42 || item[1] == 0 {
			t.Fatalf("unexpected AnyTLS traffic hook: %v", item)
		}
	case <-ctx.Done():
		t.Fatal("AnyTLS traffic hook was not called")
	}
	snapshot, err := driver.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Sort != AnyTLSSort || snapshot.ListenPort != listenPort || snapshot.UserTransfer[42].Upload == 0 {
		t.Fatalf("unexpected AnyTLS snapshot: %+v", snapshot)
	}
}

func startAnyTLSTCPEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().String()
}
