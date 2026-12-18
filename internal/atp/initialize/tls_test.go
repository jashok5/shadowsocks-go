package initialize

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/atp/panel"
	"golang.org/x/crypto/acme/autocert"
)

func TestSharedCertificateCacheReuse(t *testing.T) {
	for _, keyType := range []string{"ecdsa", "rsa"} {
		t.Run(keyType, func(t *testing.T) {
			t.Chdir(t.TempDir())
			ctx := context.Background()
			domain := "cache-" + keyType + ".example.com"
			var privateKey any
			var publicKey any
			cacheKey := domain
			hello := &tls.ClientHelloInfo{ServerName: domain}
			if keyType == "rsa" {
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				privateKey, publicKey = key, &key.PublicKey
				cacheKey += "+rsa"
			} else {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				privateKey, publicKey = key, &key.PublicKey
				hello.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
			}
			notAfter := time.Now().Add(60 * 24 * time.Hour).Truncate(time.Second)
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1), DNSNames: []string{domain},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
			if err != nil {
				t.Fatal(err)
			}
			keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
			if err != nil {
				t.Fatal(err)
			}
			data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
			data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
			if err := autocert.DirCache(defaultACMECacheDir).Put(ctx, cacheKey, data); err != nil {
				t.Fatal(err)
			}
			state, err := ReadCertificateCacheState(ctx, domain)
			if err != nil || !state.Exists || state.Expired || !state.NotAfter.Equal(notAfter) {
				t.Fatalf("unexpected certificate cache state: %+v, err=%v", state, err)
			}
			config, err := BuildTLSConfig(&Config{}, panel.NodeInfo{Server: domain + ";port=443|transport=tls"})
			if err != nil {
				t.Fatal(err)
			}
			cert, err := config.GetCertificate(hello)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(cert.Certificate[0], der) {
				t.Fatal("ATP did not reuse the existing shared certificate")
			}
		})
	}
}
