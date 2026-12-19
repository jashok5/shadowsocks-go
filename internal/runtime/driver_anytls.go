package runtime

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	anytls "github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
	"github.com/jashok5/shadowsocks-go/internal/certmanager"
	"github.com/jashok5/shadowsocks-go/internal/model"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	AnyTLSSort             = 18
	anyTLSHandshakeTimeout = 15 * time.Second
)

type AnyTLSDriver struct {
	mu          sync.Mutex
	config      NodeProtocolConfig
	listener    net.Listener
	cancel      context.CancelFunc
	done        chan struct{}
	service     atomic.Pointer[anytls.Service]
	policy      atomic.Pointer[ProtocolPolicy]
	connMu      sync.Mutex
	connections map[net.Conn]struct{}
	handlers    sync.WaitGroup
	streamMu    sync.Mutex
	streaming   bool
	streamWG    sync.WaitGroup
	trafficMu   sync.Mutex
	traffic     map[int]ProtocolTraffic
	base        map[int]ProtocolTraffic
	sessionMu   sync.Mutex
	sessions    map[int]map[uint64]*anyTLSSession
	nextID      atomic.Uint64
	lastErr     atomic.Value
}

type anyTLSSession struct {
	id       uint64
	userID   int
	remoteIP string
	conn     net.Conn
	cancel   context.CancelFunc
	releases []func()
	closed   atomic.Bool
}

func NewAnyTLSDriver() NodeProtocolDriver { return &AnyTLSDriver{} }

func (*AnyTLSDriver) Sort() int { return AnyTLSSort }

func (*AnyTLSDriver) RequiresListenerReplacement(previous, next NodeProtocolConfig) bool {
	return previous.ListenAddress != next.ListenAddress || previous.ListenPort != next.ListenPort || previous.TLSCertFile != next.TLSCertFile || previous.TLSKeyFile != next.TLSKeyFile || previous.TLSACMEDomain != next.TLSACMEDomain
}

func (d *AnyTLSDriver) Validate(config NodeProtocolConfig) error {
	if config.Sort != AnyTLSSort {
		return fmt.Errorf("AnyTLS requires sort=%d, got %d", AnyTLSSort, config.Sort)
	}
	if err := validateNodeProtocolConfig(config); err != nil {
		return err
	}
	if config.LegacyInput != nil {
		return fmt.Errorf("AnyTLS does not support legacy runtime input")
	}
	if config.Transport != "" && !strings.EqualFold(config.Transport, "tcp") {
		return fmt.Errorf("AnyTLS transport must be TCP")
	}
	if config.TLSMode != "" && !strings.EqualFold(config.TLSMode, "tls") {
		return fmt.Errorf("AnyTLS requires standard TLS")
	}
	if config.TLSACMEDomain == "" && (config.TLSCertFile == "" || config.TLSKeyFile == "") {
		return fmt.Errorf("AnyTLS requires TLS certificate and key files")
	}
	if config.TLSACMEDomain == "" {
		if _, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile); err != nil {
			return fmt.Errorf("load AnyTLS TLS key pair: %w", err)
		}
	}
	if _, err := anyTLSUsers(config.Users); err != nil {
		return err
	}
	return nil
}

func anyTLSUsers(users []ProtocolUser) ([]anytls.User, error) {
	result := make([]anytls.User, 0, len(users))
	seen := make(map[string]int, len(users))
	for _, user := range users {
		if !user.Enabled {
			continue
		}
		if user.ID <= 0 || strings.TrimSpace(user.Credential) == "" {
			return nil, fmt.Errorf("invalid AnyTLS user ID or credential: user_id=%d", user.ID)
		}
		if previous, exists := seen[user.Credential]; exists {
			return nil, fmt.Errorf("duplicate AnyTLS credential for user_id=%d and user_id=%d", previous, user.ID)
		}
		seen[user.Credential] = user.ID
		result = append(result, anytls.User{Name: strconv.Itoa(user.ID), Password: user.Credential})
	}
	return result, nil
}

func (d *AnyTLSDriver) Start(ctx context.Context, config NodeProtocolConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.listener != nil {
		return fmt.Errorf("AnyTLS driver is already started")
	}
	if err := d.Validate(config); err != nil {
		return err
	}
	if config.TLSACMEDomain != "" {
		if _, err := certmanager.Shared().Prepare(ctx, config.TLSACMEDomain); err != nil {
			return fmt.Errorf("prepare AnyTLS ACME certificate: %w", err)
		}
	}
	address := net.JoinHostPort(config.ListenAddress, strconv.Itoa(config.ListenPort))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen for AnyTLS on %s: %w", address, err)
	}
	serverCtx, cancel := context.WithCancel(ctx)
	service, err := newAnyTLSService(config.Users, d)
	if err != nil {
		cancel()
		_ = listener.Close()
		return err
	}
	d.config = cloneNodeProtocolConfig(config)
	d.listener, d.cancel, d.done = listener, cancel, make(chan struct{})
	d.service.Store(service)
	d.policy.Store(config.Policy)
	d.lastErr.Store("")
	d.trafficMu.Lock()
	d.traffic = make(map[int]ProtocolTraffic)
	d.base = make(map[int]ProtocolTraffic)
	for id, traffic := range config.Traffic {
		d.base[id] = traffic
	}
	d.trafficMu.Unlock()
	d.sessionMu.Lock()
	d.sessions = make(map[int]map[uint64]*anyTLSSession)
	d.sessionMu.Unlock()
	d.connMu.Lock()
	d.connections = make(map[net.Conn]struct{})
	d.connMu.Unlock()
	d.streamMu.Lock()
	d.streaming = true
	d.streamMu.Unlock()
	go d.serve(serverCtx, listener, d.done, config)
	return nil
}

func newAnyTLSService(users []ProtocolUser, driver *AnyTLSDriver) (*anytls.Service, error) {
	credentials, err := anyTLSUsers(users)
	if err != nil {
		return nil, err
	}
	return anytls.NewService(anytls.ServiceConfig{
		PaddingScheme: padding.DefaultPaddingScheme,
		Users:         credentials,
		Handler:       &anyTLSStreamHandler{driver: driver},
		Logger:        logger.NOP(),
	})
}

func (d *AnyTLSDriver) serve(ctx context.Context, listener net.Listener, done chan struct{}, config NodeProtocolConfig) {
	defer close(done)
	defer listener.Close()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if config.TLSACMEDomain != "" {
			return certmanager.Shared().Certificate(config.TLSACMEDomain)
		}
		certificate, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
		if err != nil {
			return nil, err
		}
		return &certificate, nil
	}}
	for {
		raw, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil && !strings.Contains(strings.ToLower(err.Error()), "closed network connection") {
				d.lastErr.Store(err.Error())
			}
			return
		}
		d.handlers.Add(1)
		go d.handleConnection(ctx, tls.Server(raw, tlsConfig))
	}
}

func (d *AnyTLSDriver) handleConnection(ctx context.Context, conn *tls.Conn) {
	defer d.handlers.Done()
	d.connMu.Lock()
	d.connections[conn] = struct{}{}
	d.connMu.Unlock()
	defer func() {
		d.connMu.Lock()
		delete(d.connections, conn)
		d.connMu.Unlock()
	}()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(anyTLSHandshakeTimeout))
	if err := conn.HandshakeContext(ctx); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if service := d.service.Load(); service != nil {
		_ = service.NewConnection(ctx, conn, M.Socksaddr{}, nil)
	}
}

type anyTLSStreamHandler struct{ driver *AnyTLSDriver }

func (h *anyTLSStreamHandler) NewConnectionEx(ctx context.Context, stream net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !h.driver.beginStream() {
		_ = stream.Close()
		if onClose != nil {
			onClose(net.ErrClosed)
		}
		return
	}
	defer h.driver.streamWG.Done()
	closeWithError := func(err error) {
		_ = stream.Close()
		if onClose != nil {
			onClose(err)
		}
	}
	userID, ok := auth.UserFromContext[string](ctx)
	if !ok {
		closeWithError(net.ErrClosed)
		return
	}
	id, err := strconv.Atoi(userID)
	if err != nil || id <= 0 || !destination.IsValid() || destination.Port == 0 {
		closeWithError(fmt.Errorf("invalid AnyTLS destination or user"))
		return
	}
	h.driver.relayAnyTLS(ctx, stream, destination, id, onClose)
}

func (d *AnyTLSDriver) beginStream() bool {
	d.streamMu.Lock()
	defer d.streamMu.Unlock()
	if !d.streaming {
		return false
	}
	d.streamWG.Add(1)
	return true
}

func (d *AnyTLSDriver) relayAnyTLS(parent context.Context, stream net.Conn, destination M.Socksaddr, userID int, onClose N.CloseHandlerFunc) {
	policy := d.policy.Load()
	if policy == nil || policy.Sessions == nil || !policy.Sessions.Authorize(userID) {
		_ = stream.Close()
		if onClose != nil {
			onClose(net.ErrClosed)
		}
		return
	}
	remoteAddr := stream.RemoteAddr()
	sessionCtx, cancel := context.WithCancel(parent)
	session := &anyTLSSession{id: d.nextID.Add(1), userID: userID, remoteIP: addrIP(remoteAddr), conn: stream, cancel: cancel}
	release, err := policy.Sessions.Register(userID, session.close)
	if err == nil {
		session.releases = append(session.releases, release)
	}
	if err == nil && policy.IPConnections != nil {
		session.releases = append(session.releases, func() {})
		var releaseIP func()
		releaseIP, err = policy.IPConnections.Register(userID, session.remoteIP, session.close)
		if err == nil {
			session.releases[len(session.releases)-1] = releaseIP
		}
	}
	if err == nil && session.remoteIP != "" && policy.OnlineIP != nil {
		policy.OnlineIP(userID, session.remoteIP)
	}
	if err == nil {
		d.sessionMu.Lock()
		if d.sessions[userID] == nil {
			d.sessions[userID] = make(map[uint64]*anyTLSSession)
		}
		d.sessions[userID][session.id] = session
		d.sessionMu.Unlock()
	}
	if err != nil {
		session.close()
		_ = stream.Close()
		if onClose != nil {
			onClose(err)
		}
		return
	}
	defer func() {
		session.close()
		d.sessionMu.Lock()
		delete(d.sessions[userID], session.id)
		if len(d.sessions[userID]) == 0 {
			delete(d.sessions, userID)
		}
		d.sessionMu.Unlock()
		if onClose != nil {
			onClose(nil)
		}
	}()
	remote, err := (&net.Dialer{Timeout: anyTLSHandshakeTimeout}).DialContext(sessionCtx, "tcp", destination.String())
	if err != nil {
		if result, ok := stream.(interface{ HandshakeFailure(error) error }); ok {
			_ = result.HandshakeFailure(err)
		}
		return
	}
	defer remote.Close()
	if result, ok := stream.(interface{ HandshakeSuccess() error }); ok {
		if err := result.HandshakeSuccess(); err != nil {
			return
		}
	}
	d.relayAnyTLSStreams(sessionCtx, stream, remote, policy, userID)
}

func (s *anyTLSSession) close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	s.cancel()
	_ = s.conn.Close()
	for _, release := range s.releases {
		release()
	}
}

func (d *AnyTLSDriver) relayAnyTLSStreams(ctx context.Context, client, remote net.Conn, policy *ProtocolPolicy, userID int) {
	stop := context.AfterFunc(ctx, func() { _ = remote.Close(); _ = client.Close() })
	defer stop()
	copyDirection := func(dst, src net.Conn, upload bool) {
		buffer := make([]byte, 32*1024)
		for {
			n, readErr := src.Read(buffer)
			if n > 0 {
				if err := waitVLESS(ctx, policy, userID, n, upload); err != nil {
					return
				}
				written, writeErr := dst.Write(buffer[:n])
				if written > 0 {
					d.recordAnyTLSTraffic(policy, userID, written, upload)
				}
				if writeErr != nil {
					return
				}
			}
			if readErr != nil {
				if half, ok := dst.(interface{ CloseWrite() error }); ok && readErr == io.EOF {
					_ = half.CloseWrite()
				}
				return
			}
		}
	}
	done := make(chan struct{}, 2)
	go func() { copyDirection(remote, client, true); done <- struct{}{} }()
	go func() { copyDirection(client, remote, false); done <- struct{}{} }()
	<-done
	_ = remote.Close()
	_ = client.Close()
	<-done
}

func (d *AnyTLSDriver) recordAnyTLSTraffic(policy *ProtocolPolicy, userID, bytes int, upload bool) {
	if bytes <= 0 {
		return
	}
	var delta ProtocolTraffic
	if upload {
		delta.Upload = int64(bytes)
	} else {
		delta.Download = int64(bytes)
	}
	if policy.Traffic != nil {
		policy.Traffic(userID, delta.Upload, delta.Download)
	}
	d.trafficMu.Lock()
	if d.traffic == nil {
		d.traffic = make(map[int]ProtocolTraffic)
	}
	current := d.traffic[userID]
	if current.Upload > math.MaxInt64-delta.Upload {
		current.Upload = math.MaxInt64
	} else {
		current.Upload += delta.Upload
	}
	if current.Download > math.MaxInt64-delta.Download {
		current.Download = math.MaxInt64
	} else {
		current.Download += delta.Download
	}
	d.traffic[userID] = current
	d.trafficMu.Unlock()
}

func (d *AnyTLSDriver) Apply(_ context.Context, config NodeProtocolConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.listener == nil {
		return fmt.Errorf("AnyTLS driver is not started")
	}
	if err := d.Validate(config); err != nil {
		return err
	}
	if d.RequiresListenerReplacement(d.config, config) {
		return fmt.Errorf("AnyTLS listener configuration change requires listener replacement")
	}
	service, err := newAnyTLSService(config.Users, d)
	if err != nil {
		return err
	}
	previousPolicy := d.policy.Load()
	if config.Policy == nil && previousPolicy != nil {
		config.Policy = previousPolicy
	}
	d.closeChangedSessions(config.Users)
	d.config = cloneNodeProtocolConfig(config)
	d.service.Store(service)
	d.policy.Store(config.Policy)
	return nil
}

func (d *AnyTLSDriver) closeChangedSessions(users []ProtocolUser) {
	previous := make(map[int]ProtocolUser, len(d.config.Users))
	for _, user := range d.config.Users {
		previous[user.ID] = user
	}
	next := make(map[int]ProtocolUser, len(users))
	for _, user := range users {
		next[user.ID] = user
	}
	d.sessionMu.Lock()
	var sessions []*anyTLSSession
	for userID, byID := range d.sessions {
		oldUser, oldExists := previous[userID]
		newUser, newExists := next[userID]
		if !newExists || !newUser.Enabled || !oldExists || oldUser.Credential != newUser.Credential || !oldUser.Enabled {
			for _, session := range byID {
				sessions = append(sessions, session)
			}
		}
	}
	d.sessionMu.Unlock()
	for _, session := range sessions {
		session.close()
	}
}

func (d *AnyTLSDriver) Stop(ctx context.Context) error {
	d.mu.Lock()
	listener, cancel, done := d.listener, d.cancel, d.done
	if listener == nil {
		d.mu.Unlock()
		return nil
	}
	d.listener, d.cancel, d.done = nil, nil, nil
	d.service.Store(nil)
	d.policy.Store(nil)
	d.mu.Unlock()
	cancel()
	d.streamMu.Lock()
	d.streaming = false
	d.streamMu.Unlock()
	err := listener.Close()
	d.connMu.Lock()
	connections := make([]net.Conn, 0, len(d.connections))
	for conn := range d.connections {
		connections = append(connections, conn)
	}
	d.connMu.Unlock()
	for _, conn := range connections {
		_ = conn.Close()
	}
	d.sessionMu.Lock()
	var sessions []*anyTLSSession
	for _, byID := range d.sessions {
		for _, session := range byID {
			sessions = append(sessions, session)
		}
	}
	d.sessionMu.Unlock()
	for _, session := range sessions {
		session.close()
	}
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	d.handlers.Wait()
	d.streamWG.Wait()
	d.mu.Lock()
	d.config = NodeProtocolConfig{}
	d.sessionMu.Lock()
	d.sessions = nil
	d.sessionMu.Unlock()
	d.connMu.Lock()
	d.connections = nil
	d.connMu.Unlock()
	d.streamMu.Lock()
	d.streaming = false
	d.streamMu.Unlock()
	d.trafficMu.Lock()
	d.traffic = nil
	d.base = nil
	d.trafficMu.Unlock()
	d.mu.Unlock()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (d *AnyTLSDriver) Snapshot(context.Context) (NodeProtocolSnapshot, error) {
	d.mu.Lock()
	config := cloneNodeProtocolConfig(d.config)
	running := d.listener != nil
	policy := d.policy.Load()
	d.mu.Unlock()
	result := NodeProtocolSnapshot{UserTransfer: make(map[int]model.PortTransfer), UserOnlineIP: make(map[int][]string)}
	if value := d.lastErr.Load(); value != nil {
		result.LastError, _ = value.(string)
	}
	d.trafficMu.Lock()
	for userID, traffic := range d.traffic {
		base := d.base[userID]
		result.UserTransfer[userID] = model.PortTransfer{Upload: saturatingTraffic(base.Upload, traffic.Upload), Download: saturatingTraffic(base.Download, traffic.Download)}
	}
	d.trafficMu.Unlock()
	d.sessionMu.Lock()
	for userID, sessions := range d.sessions {
		seen := make(map[string]struct{})
		for _, session := range sessions {
			if !session.closed.Load() && session.remoteIP != "" {
				seen[session.remoteIP] = struct{}{}
			}
		}
		for ip := range seen {
			result.UserOnlineIP[userID] = append(result.UserOnlineIP[userID], ip)
		}
	}
	d.sessionMu.Unlock()
	if policy != nil && policy.OnlineIP != nil {
		for userID, ips := range result.UserOnlineIP {
			for _, ip := range ips {
				policy.OnlineIP(userID, ip)
			}
		}
	}
	result.Sort, result.ListenAddress, result.ListenPort, result.Users, result.Running = config.Sort, config.ListenAddress, config.ListenPort, len(config.Users), running
	return result, nil
}

func saturatingTraffic(base, current int64) int64 {
	if base < 0 || current < 0 || base > math.MaxInt64-current {
		return math.MaxInt64
	}
	return base + current
}

var _ NodeProtocolDriver = (*AnyTLSDriver)(nil)
