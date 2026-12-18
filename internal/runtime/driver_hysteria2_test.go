package runtime

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
)

func TestHysteria2IPBanClosesQUICAndUnbanAllowsReconnect(t *testing.T) {
	certFile, keyFile, certificate := writeHysteria2DriverCertificate(t)
	config := hysteria2DriverConfig(t, certFile, keyFile)
	config.ObfsType, config.ObfsPassword = "", ""
	registry := NewUserIPConnectionRegistry()
	registry.Update(config.Users)
	config.Policy.IPConnections = registry
	driver := NewHysteria2Driver().(*Hysteria2Driver)
	if err := driver.Start(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = driver.Stop(context.Background()) })
	connect := func() (client.Client, error) {
		conn, _, err := client.NewClient(&client.Config{
			ServerAddr: driver.packet.LocalAddr(),
			Auth:       "token",
			TLSConfig:  client.TLSConfig{ServerName: "localhost", RootCAs: testRootPool(t, certificate)},
		})
		return conn, err
	}
	first, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	stream, err := first.TCP(startHysteriaTCPEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := stream.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	registry.Update([]ProtocolUser{{ID: 7, Enabled: true, DisconnectIP: []string{"127.0.0.1"}}})
	if _, err := stream.Write([]byte("revoked")); err == nil {
		if _, err := stream.Read(make([]byte, 1)); err == nil {
			t.Fatal("revoked TCP stream remained usable")
		}
	}
	if blocked, err := connect(); err == nil {
		_ = blocked.Close()
		t.Fatal("banned IP connected")
	}
	if _, err := first.TCP(startHysteriaTCPEcho(t)); err == nil {
		t.Fatal("revoked QUIC session opened a new TCP stream")
	}
	registry.Update(config.Users)
	reconnected, err := connect()
	if err != nil {
		t.Fatalf("unbanned IP could not connect: %v", err)
	}
	_ = reconnected.Close()
	deadline := time.Now().Add(3 * time.Second)
	for registry.ActiveIPs(7) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if registry.ActiveIPs(7) != 0 {
		t.Fatal("client disconnect did not release IP")
	}
}

func TestHysteria2DriverTCPUDPSalamanderAndTraffic(t *testing.T) {
	certFile, keyFile, certificate := writeHysteria2DriverCertificate(t)
	config := hysteria2DriverConfig(t, certFile, keyFile)
	driver := NewHysteria2Driver().(*Hysteria2Driver)
	if err := driver.Start(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = driver.Stop(context.Background()) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hysteriaClient, _, err := client.NewClient(&client.Config{
		ServerAddr: driver.packet.LocalAddr(), Auth: "token",
		TLSConfig:   client.TLSConfig{ServerName: "localhost", RootCAs: testRootPool(t, certificate)},
		ConnFactory: salamanderClientConnFactory{password: config.ObfsPassword},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hysteriaClient.Close() })

	tcpTarget := startHysteriaTCPEcho(t)
	tcp, err := hysteriaClient.TCP(tcpTarget)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("hysteria2 Salamander driver")
	if _, err := tcp.Write(message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(tcp, response); err != nil {
		t.Fatal(err)
	}
	_ = tcp.Close()
	if string(response) != string(message) {
		t.Fatalf("TCP echo mismatch: %q", response)
	}
	if driver.auth == nil {
		t.Fatal("Hysteria2 authenticator is missing")
	}

	udpTarget := startHysteriaUDPEcho(t)
	udpAddress, err := net.ResolveUDPAddr("udp", udpTarget)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := hysteriaClient.UDP()
	if err != nil {
		t.Fatal(err)
	}
	if err := udp.Send(message, udpAddress.String()); err != nil {
		t.Fatal(err)
	}
	udpResult := make(chan []byte, 1)
	go func() {
		payload, _, receiveErr := udp.Receive()
		if receiveErr == nil {
			udpResult <- payload
		}
	}()
	select {
	case got := <-udpResult:
		if string(got) != string(message) {
			t.Fatalf("UDP echo mismatch: %q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_ = udp.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snapshot, err := driver.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		transfer := snapshot.UserTransfer[7]
		if transfer.Upload >= int64(len(message)*2) && transfer.Download >= int64(len(message)*2) && len(snapshot.UserOnlineIP[7]) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	snapshot, _ := driver.Snapshot(ctx)
	if len(snapshot.UserOnlineIP[7]) == 0 {
		t.Fatalf("expected authenticated Hysteria2 client IP in snapshot, got %+v", snapshot.UserOnlineIP)
	}
	t.Fatalf("expected TCP/UDP payload accounting, got %+v", snapshot.UserTransfer[7])
}

func TestHysteria2DriverRejectsWrongSalamanderPassword(t *testing.T) {
	certFile, keyFile, certificate := writeHysteria2DriverCertificate(t)
	config := hysteria2DriverConfig(t, certFile, keyFile)
	driver := NewHysteria2Driver().(*Hysteria2Driver)
	if err := driver.Start(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	defer driver.Stop(context.Background())
	wrongClient, _, err := client.NewClient(&client.Config{
		ServerAddr: driver.packet.LocalAddr(), Auth: "token",
		TLSConfig:   client.TLSConfig{ServerName: "localhost", RootCAs: testRootPool(t, certificate)},
		ConnFactory: salamanderClientConnFactory{password: "wrong-password"},
	})
	if err == nil {
		_ = wrongClient.Close()
		t.Fatal("client with incorrect Salamander password connected")
	}
}

func TestHysteria2DriverApplyUpdatesCredentialAndListenerAtomically(t *testing.T) {
	certFile, keyFile, _ := writeHysteria2DriverCertificate(t)
	config := hysteria2DriverConfig(t, certFile, keyFile)
	config.ObfsType = ""
	config.ObfsPassword = ""
	driver := NewHysteria2Driver().(*Hysteria2Driver)
	if err := driver.Start(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	defer driver.Stop(context.Background())
	changed := config
	changed.ObfsPassword = "new-obfs-password"
	if err := driver.Apply(context.Background(), changed); err == nil {
		t.Fatal("listener configuration change should require manager listener replacement")
	}
	if driver.config.ObfsPassword != config.ObfsPassword {
		t.Fatal("failed listener update changed the active configuration")
	}
	updatedSessions := NewProtocolSessionRegistry([]ProtocolUser{{ID: 7, Credential: "new-token", Enabled: true}})
	config.Users = []ProtocolUser{{ID: 7, Credential: "new-token", Enabled: true}}
	config.Sessions = updatedSessions
	config.Policy = &ProtocolPolicy{Sessions: updatedSessions}
	if err := driver.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	if updatedSessions.Active(7) != 0 {
		t.Fatal("credential rotation left old sessions registered")
	}
	if _, exists := driver.auth.users["token"]; exists {
		t.Fatal("removed Hysteria2 credential remains accepted")
	}
	if id, exists := driver.auth.users["new-token"]; !exists || id != 7 {
		t.Fatalf("updated Hysteria2 credential missing: id=%d exists=%v", id, exists)
	}
}

func TestHysteria2DriverValidateSalamanderPassword(t *testing.T) {
	certFile, keyFile, _ := writeHysteria2DriverCertificate(t)
	config := hysteria2DriverConfig(t, certFile, keyFile)
	config.ObfsPassword = "abc"
	if err := NewHysteria2Driver().Validate(config); err == nil {
		t.Fatal("short Salamander password was accepted")
	}
}

type salamanderClientConnFactory struct{ password string }

func (f salamanderClientConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return obfs.WrapPacketConnSalamander(conn, []byte(f.password))
}

func hysteria2DriverConfig(t *testing.T, certFile, keyFile string) NodeProtocolConfig {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := packet.LocalAddr().(*net.UDPAddr).Port
	_ = packet.Close()
	users := []ProtocolUser{{ID: 7, Credential: "token", Enabled: true}}
	limiters := NewProtocolLimiters()
	limiters.Update(0, users)
	sessions := NewProtocolSessionRegistry(users)
	traffic := make(map[int]ProtocolTraffic)
	config := NodeProtocolConfig{
		NodeID: 5, Sort: Hysteria2Sort, ListenAddress: "127.0.0.1", ListenPort: port,
		TLSMode: "tls", TLSCertFile: certFile, TLSKeyFile: keyFile,
		Transport: "quic", ObfsType: "salamander", ObfsPassword: "test-obfs-password",
		Users: users, Limiters: limiters, Sessions: sessions,
		Policy: &ProtocolPolicy{Limiters: limiters, Sessions: sessions, Traffic: func(id int, upload, download int64) {
			current := traffic[id]
			current.Upload += upload
			current.Download += download
			traffic[id] = current
		}},
	}
	return config
}

func writeHysteria2DriverCertificate(t *testing.T) (string, string, tls.Certificate) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, certificate
}

func testRootPool(t *testing.T, certificate tls.Certificate) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	return pool
}

func startHysteriaTCPEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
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

func startHysteriaUDPEcho(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().String()
}
