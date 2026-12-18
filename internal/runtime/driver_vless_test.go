package runtime

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
)

func TestVLESSDriverTLSEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, acceptErr := echo.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	certPath, keyPath := writeVLESSTestCertificate(t)
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenPort := reservation.Addr().(*net.TCPAddr).Port
	_ = reservation.Close()
	credential := "550e8400-e29b-41d4-a716-446655440000"
	users := []ProtocolUser{{ID: 42, Credential: credential, Enabled: true}}
	sessions := NewProtocolSessionRegistry(users)
	limiters := NewProtocolLimiters()
	limiters.Update(0, users)
	traffic := make(chan [2]int64, 8)
	onlineIP := make(chan string, 1)
	policy := &ProtocolPolicy{
		Sessions: sessions,
		Limiters: limiters,
		Traffic:  func(_ int, upload, download int64) { traffic <- [2]int64{upload, download} },
		OnlineIP: func(_ int, ip string) { onlineIP <- ip },
	}
	driver := NewVLESSDriver().(*VLESSDriver)
	config := NodeProtocolConfig{
		NodeID: 42, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: listenPort,
		TLSCertFile: certPath, TLSKeyFile: keyPath, Users: users,
		Sessions: sessions, Limiters: limiters, Policy: policy,
	}
	if err := driver.Start(ctx, config); err != nil {
		t.Fatal(err)
	}

	client, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	request := makeVLESSRequest(t, credential, echo.Addr().(*net.TCPAddr))
	if _, err := client.Write(append(request, []byte("ping")...)); err != nil {
		t.Fatal(err)
	}
	responseHeader := make([]byte, 2)
	if _, err := io.ReadFull(client, responseHeader); err != nil {
		t.Fatal(err)
	}
	if responseHeader[0] != vlessVersion || responseHeader[1] != 0 {
		t.Fatalf("unexpected VLESS response header %v", responseHeader)
	}
	response := make([]byte, 4)
	if _, err := io.ReadFull(client, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "ping" {
		t.Fatalf("echo response = %q", response)
	}
	_ = client.Close()
	select {
	case ip := <-onlineIP:
		if ip != "127.0.0.1" {
			t.Fatalf("online IP = %q", ip)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-traffic:
	case <-ctx.Done():
		t.Fatal("VLESS traffic hook was not called")
	}
	if err := driver.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), 200*time.Millisecond); err == nil {
		t.Fatal("VLESS listener remained open after Stop")
	}
}

func TestVLESSDriverRejectsUnsupportedModesAndInvalidUsers(t *testing.T) {
	certPath, keyPath := writeVLESSTestCertificate(t)
	base := NodeProtocolConfig{
		NodeID: 1, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443,
		TLSCertFile: certPath, TLSKeyFile: keyPath,
		Users: []ProtocolUser{{ID: 1, Credential: "550e8400-e29b-41d4-a716-446655440000", Enabled: true}},
	}
	driver := &VLESSDriver{}
	unsupported := base
	unsupported.TLSMode = "reality"
	if err := driver.Validate(unsupported); err == nil {
		t.Fatal("Reality mode without a private key should be rejected")
	}
	invalidUUID := base
	invalidUUID.Users = []ProtocolUser{{ID: 1, Credential: "not-a-uuid", Enabled: true}}
	if err := driver.Validate(invalidUUID); err == nil {
		t.Fatal("invalid UUID should be rejected")
	}
	duplicateUUID := base
	duplicateUUID.Users = append(append([]ProtocolUser(nil), base.Users...), ProtocolUser{ID: 2, Credential: base.Users[0].Credential, Enabled: true})
	if err := driver.Validate(duplicateUUID); err == nil {
		t.Fatal("duplicate UUID should be rejected")
	}
}

func TestVLESSReadRequestFlow(t *testing.T) {
	credential := "550e8400-e29b-41d4-a716-446655440000"
	request := makeVLESSRequest(t, credential, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
	flow := []byte{10, 16}
	flow = append(flow, []byte("xtls-rprx-vision")...)
	request[17] = byte(len(flow))
	request = append(request[:18], append(flow, request[18:]...)...)
	parsed, err := vless.ReadRequest(bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Destination.String() != "127.0.0.1:443" || parsed.Flow != "xtls-rprx-vision" {
		t.Fatalf("destination=%q flow=%q", parsed.Destination, parsed.Flow)
	}
}

func TestVLESSValidatesTransportCombinations(t *testing.T) {
	certPath, keyPath := writeVLESSTestCertificate(t)
	base := NodeProtocolConfig{NodeID: 1, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443, TLSCertFile: certPath, TLSKeyFile: keyPath, Transport: "grpc", ServiceName: "tunnel", Users: []ProtocolUser{{ID: 1, Credential: "550e8400-e29b-41d4-a716-446655440000", Enabled: true}}}
	if err := (&VLESSDriver{}).Validate(base); err != nil {
		t.Fatal(err)
	}
	base.ServiceName = ""
	if err := (&VLESSDriver{}).Validate(base); err == nil {
		t.Fatal("expected empty gRPC service name rejection")
	}
}

func makeVLESSRequest(t *testing.T, credential string, target *net.TCPAddr) []byte {
	t.Helper()
	userID, err := hex.DecodeString(strings.ReplaceAll(credential, "-", ""))
	if err != nil || len(userID) != 16 {
		t.Fatalf("invalid test UUID: %v", err)
	}
	address := target.IP.To4()
	if address == nil {
		t.Fatal("test echo must listen on IPv4")
	}
	port := target.Port
	request := []byte{vlessVersion}
	request = append(request, userID...)
	request = append(request, 0, vmess.CommandTCP, byte(port>>8), byte(port), 1)
	request = append(request, address...)
	return request
}

func writeVLESSTestCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(t.TempDir(), "server.crt")
	keyPath := filepath.Join(filepath.Dir(certPath), "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
