package certmanager

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/acme/autocert"
)

const (
	cacheDir    = "data/acme"
	checkEvery  = 12 * time.Hour
	renewBefore = 30 * 24 * time.Hour
)

type Manager struct {
	mu              sync.RWMutex
	allowed         map[string]struct{}
	autocert        *autocert.Manager
	logger          *zap.Logger
	listenerMu      sync.Mutex
	listenerStarted bool
	maintenance     map[string]struct{}
}

var shared = New(zap.NewNop())

func Shared() *Manager { return shared }

func New(logger *zap.Logger) *Manager {
	if logger == nil {
		logger = zap.NewNop()
	}
	m := &Manager{allowed: make(map[string]struct{}), maintenance: make(map[string]struct{}), logger: logger}
	m.autocert = &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: m.hostAllowed, Cache: autocert.DirCache(cacheDir)}
	return m
}

func (m *Manager) hostAllowed(_ context.Context, host string) error {
	host = normalize(host)
	m.mu.RLock()
	_, ok := m.allowed[host]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("ACME domain is not configured: %s", host)
	}
	return nil
}

func normalize(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func (m *Manager) TLSConfig(domain string, nextProtos ...string) *tls.Config {
	domain = normalize(domain)
	m.mu.Lock()
	m.allowed[domain] = struct{}{}
	m.mu.Unlock()
	config := m.autocert.TLSConfig()
	config.MinVersion = tls.VersionTLS12
	config.NextProtos = append([]string(nil), nextProtos...)
	return config
}

func (m *Manager) AutocertCertificate(domain string) (*tls.Certificate, error) {
	domain = normalize(domain)
	m.mu.Lock()
	m.allowed[domain] = struct{}{}
	m.mu.Unlock()
	return m.autocert.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
}

func (m *Manager) Ensure(ctx context.Context, domain string) error {
	domain = normalize(domain)
	if domain == "" {
		return fmt.Errorf("ACME domain is empty")
	}
	chi := &tls.ClientHelloInfo{ServerName: domain, SupportedProtos: []string{"h2", "http/1.1"}}
	cert, err := m.autocert.GetCertificate(chi)
	if err != nil {
		return fmt.Errorf("obtain certificate for %s: %w", domain, err)
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse certificate for %s: %w", domain, err)
		}
	}
	return nil
}

func (m *Manager) Certificate(domain string) (*tls.Certificate, error) {
	domain = normalize(domain)
	if domain == "" {
		return nil, fmt.Errorf("ACME domain is empty")
	}
	m.mu.Lock()
	m.allowed[domain] = struct{}{}
	m.mu.Unlock()
	return m.autocert.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
}

func (m *Manager) Prepare(ctx context.Context, domain string) (*tls.Certificate, error) {
	domain = normalize(domain)
	if domain == "" {
		return nil, fmt.Errorf("ACME domain is empty")
	}
	m.mu.Lock()
	m.allowed[domain] = struct{}{}
	if _, ok := m.maintenance[domain]; !ok {
		m.maintenance[domain] = struct{}{}
		go m.Maintain(context.Background(), domain)
	}
	m.mu.Unlock()
	if err := m.EnsureHTTP01(); err != nil {
		return nil, err
	}
	if err := m.Ensure(ctx, domain); err != nil {
		return nil, err
	}
	return m.Certificate(domain)
}

func (m *Manager) EnsureHTTP01() error {
	m.listenerMu.Lock()
	defer m.listenerMu.Unlock()
	if m.listenerStarted {
		return nil
	}
	if err := m.startHTTP01(); err != nil {
		return err
	}
	m.listenerStarted = true
	return nil
}

func (m *Manager) startHTTP01() error {
	listener, err := net.Listen("tcp", ":80")
	if err != nil {
		return fmt.Errorf("listen for ACME HTTP-01 on TCP port 80: %w", err)
	}
	server := &http.Server{Handler: m.autocert.HTTPHandler(nil), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			m.logger.Error("ACME HTTP-01 listener failed", zap.Error(err))
		}
	}()
	return nil
}

func (m *Manager) StartHTTP01(ctx context.Context) error {
	return m.ServeHTTP01(ctx, "0.0.0.0", 80)
}

func (m *Manager) ServeHTTP01(ctx context.Context, address string, port int) error {
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	server := &http.Server{Addr: addr, Handler: m.autocert.HTTPHandler(nil), ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = server.Shutdown(context.Background()) }()
	m.logger.Info("ACME HTTP-01 listener starting", zap.String("addr", server.Addr))
	err := server.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (m *Manager) Maintain(ctx context.Context, domain string) {
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			if err := m.Ensure(checkCtx, domain); err != nil {
				m.logger.Warn("ACME certificate maintenance failed", zap.String("domain", domain), zap.Error(err))
			}
			cancel()
		}
	}
}

func (m *Manager) HTTPHandler() http.Handler { return m.autocert.HTTPHandler(nil) }
