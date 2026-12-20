package runtime

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/jashok5/shadowsocks-go/internal/certmanager"
	"github.com/jashok5/shadowsocks-go/internal/model"
)

const (
	Hysteria2CoreVersion = "v2.14.1"
	Hysteria2Sort        = 17
)

type Hysteria2Driver struct {
	mu          sync.Mutex
	config      NodeProtocolConfig
	server      server.Server
	packet      net.PacketConn
	cancel      context.CancelFunc
	done        chan struct{}
	users       map[string]int
	auth        *hysteriaAuthenticator
	policy      atomic.Pointer[ProtocolPolicy]
	trafficMu   sync.Mutex
	traffic     map[int]ProtocolTraffic
	trafficBase map[int]ProtocolTraffic
	sessionMu   sync.Mutex
	sessions    map[int]map[uint64]*hysteriaSession
	nextSession atomic.Uint64
	lastErr     atomic.Value
}

func NewHysteria2Driver() NodeProtocolDriver { return &Hysteria2Driver{} }

func (d *Hysteria2Driver) Sort() int { return Hysteria2Sort }

func (*Hysteria2Driver) RequiresListenerReplacement(previous, next NodeProtocolConfig) bool {
	return previous.ListenAddress != next.ListenAddress || previous.ListenPort != next.ListenPort || !slices.Equal(previous.ListenPorts, next.ListenPorts) || previous.TLSCertFile != next.TLSCertFile || previous.TLSKeyFile != next.TLSKeyFile || previous.ObfsType != next.ObfsType || previous.ObfsPassword != next.ObfsPassword
}

func (d *Hysteria2Driver) Validate(config NodeProtocolConfig) error {
	if config.Sort != d.Sort() {
		return fmt.Errorf("Hysteria2 requires sort=%d, got %d", d.Sort(), config.Sort)
	}
	if err := validateNodeProtocolConfig(config); err != nil {
		return err
	}
	if config.LegacyInput != nil {
		return fmt.Errorf("Hysteria2 does not support legacy runtime input")
	}
	if config.TLSACMEDomain == "" && (config.TLSCertFile == "" || config.TLSKeyFile == "") {
		return fmt.Errorf("Hysteria2 requires TLS certificate and key files")
	}
	if config.TLSACMEDomain == "" {
		if _, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile); err != nil {
			return fmt.Errorf("load Hysteria2 TLS key pair: %w", err)
		}
	}
	if _, err := hysteriaUsers(config.Users); err != nil {
		return err
	}
	return nil
}

func (d *Hysteria2Driver) Start(ctx context.Context, config NodeProtocolConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.server != nil {
		return fmt.Errorf("Hysteria2 driver is already started")
	}
	if err := d.Validate(config); err != nil {
		return err
	}
	serverCtx, cancel := context.WithCancel(ctx)
	h, packet, users, auth, err := newHysteria2Server(serverCtx, config, d)
	if err != nil {
		cancel()
		return err
	}
	d.config = cloneNodeProtocolConfig(config)
	d.server, d.packet, d.cancel, d.users = h, packet, cancel, users
	d.done = make(chan struct{})
	done := d.done
	d.policy.Store(config.Policy)
	d.auth = auth
	d.trafficMu.Lock()
	d.traffic = make(map[int]ProtocolTraffic)
	d.trafficBase = make(map[int]ProtocolTraffic)
	maps.Copy(d.trafficBase, config.Traffic)
	d.trafficMu.Unlock()
	d.sessionMu.Lock()
	d.sessions = make(map[int]map[uint64]*hysteriaSession)
	d.sessionMu.Unlock()
	go func() {
		defer close(done)
		if err := h.Serve(); err != nil && serverCtx.Err() == nil {
			d.lastErr.Store(err.Error())
		}
	}()
	return nil
}

func newHysteria2Server(ctx context.Context, config NodeProtocolConfig, driver *Hysteria2Driver) (server.Server, net.PacketConn, map[string]int, *hysteriaAuthenticator, error) {
	var certificate tls.Certificate
	var err error
	if config.TLSACMEDomain == "" {
		certificate, err = tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("load Hysteria2 TLS key pair: %w", err)
		}
	} else {
		if _, err = certmanager.Shared().Prepare(ctx, config.TLSACMEDomain); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("prepare Hysteria2 ACME certificate: %w", err)
		}
	}
	ports := config.ListenPorts
	if len(ports) == 0 {
		ports = []int{config.ListenPort}
	}
	listeners := make([]net.PacketConn, 0, len(ports))
	for _, port := range ports {
		address := net.JoinHostPort(config.ListenAddress, strconv.Itoa(port))
		packet, listenErr := net.ListenPacket("udp", address)
		if listenErr != nil {
			_ = closePacketListeners(listeners)
			return nil, nil, nil, nil, fmt.Errorf("listen for Hysteria2 on %s: %w", address, listenErr)
		}
		if config.ObfsType == "salamander" {
			packet, listenErr = obfs.WrapPacketConnSalamander(packet, []byte(config.ObfsPassword))
			if listenErr != nil {
				_ = packet.Close()
				_ = closePacketListeners(listeners)
				return nil, nil, nil, nil, fmt.Errorf("configure Hysteria2 Salamander: %w", listenErr)
			}
		}
		listeners = append(listeners, packet)
	}
	packet := listeners[0]
	if len(listeners) > 1 {
		packet = newMultiPacketConn(listeners)
	}
	users, err := hysteriaUsers(config.Users)
	if err != nil {
		return nil, nil, nil, nil, errorsJoinClose(packet, err)
	}
	auth := &hysteriaAuthenticator{ctx: ctx, users: users, sessions: config.Sessions, policy: &driver.policy, driver: driver}
	auth.onlineIP = func(userID int, ip string) {
		if policy := driver.policy.Load(); policy != nil && policy.OnlineIP != nil {
			policy.OnlineIP(userID, ip)
		}
	}
	h, err := server.NewServer(&server.Config{
		TLSConfig: server.TLSConfig{Certificates: func() []tls.Certificate {
			if config.TLSACMEDomain != "" {
				return nil
			}
			return []tls.Certificate{certificate}
		}(), GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if config.TLSACMEDomain != "" {
				return certmanager.Shared().Certificate(config.TLSACMEDomain)
			}
			return &certificate, nil
		}},
		Conn:          packet,
		Authenticator: auth,
		TrafficLogger: &hysteriaTrafficLogger{ctx: ctx, driver: driver},
		Outbound:      &hysteriaOutbound{driver: driver},
		MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}),
	})
	if err != nil {
		return nil, nil, nil, nil, errorsJoinClose(packet, fmt.Errorf("create Hysteria2 server: %w", err))
	}
	return h, packet, users, auth, nil
}

func closePacketListeners(listeners []net.PacketConn) error {
	var result error
	for _, listener := range listeners {
		result = errors.Join(result, listener.Close())
	}
	return result
}

func errorsJoinClose(conn net.PacketConn, err error) error {
	return fmt.Errorf("%w (close listener: %v)", err, conn.Close())
}

func hysteriaUsers(users []ProtocolUser) (map[string]int, error) {
	credentials := make(map[string]int, len(users))
	for _, user := range users {
		if !user.Enabled {
			continue
		}
		if user.ID <= 0 || strings.TrimSpace(user.Credential) == "" {
			return nil, fmt.Errorf("invalid Hysteria2 user ID or credential: user_id=%d", user.ID)
		}
		if _, exists := credentials[user.Credential]; exists {
			return nil, fmt.Errorf("duplicate Hysteria2 credential for user_id=%d", user.ID)
		}
		credentials[user.Credential] = user.ID
	}
	return credentials, nil
}

type hysteriaAuthenticator struct {
	ctx      context.Context
	mu       sync.RWMutex
	users    map[string]int
	sessions *ProtocolSessionRegistry
	policy   *atomic.Pointer[ProtocolPolicy]
	onlineIP func(int, string)
	driver   *Hysteria2Driver
}

func (a *hysteriaAuthenticator) Authenticate(addr net.Addr, token string, _ uint64) (bool, string) {
	a.mu.RLock()
	userID, ok := a.users[token]
	policy := a.policy.Load()
	sessions := a.sessions
	defer a.mu.RUnlock()
	if !ok || policy == nil || policy.Sessions == nil || !policy.Sessions.Authorize(userID) {
		return false, ""
	}
	if sessions == nil {
		return false, ""
	}
	currentPolicy := a.policy.Load()
	if currentPolicy == nil || currentPolicy.Sessions != sessions {
		return false, ""
	}
	if a.policy.Load() != currentPolicy {
		return false, ""
	}
	sessionID := a.driver.nextSession.Add(1)
	ctx, cancel := context.WithCancel(a.ctx)
	remoteIP := addrIP(addr)
	session := &hysteriaSession{ctx: ctx, cancel: cancel, remoteIP: remoteIP}
	unregister, err := sessions.Register(userID, session.close)
	if err != nil {
		session.close()
		return false, ""
	}
	session.addRelease(unregister)
	if currentPolicy.IPConnections != nil {
		host, _, splitErr := net.SplitHostPort(addr.String())
		if splitErr != nil {
			session.close()
			return false, ""
		}
		releaseIP, registerErr := currentPolicy.IPConnections.Register(userID, host, session.close)
		if registerErr != nil {
			session.close()
			return false, ""
		}
		session.addRelease(releaseIP)
	}
	if session.closed.Load() {
		return false, ""
	}
	if a.onlineIP != nil {
		a.onlineIP(userID, remoteIP)
	}
	a.driver.sessionMu.Lock()
	if a.driver.sessions == nil {
		a.driver.sessions = make(map[int]map[uint64]*hysteriaSession)
	}
	if a.driver.sessions[userID] == nil {
		a.driver.sessions[userID] = make(map[uint64]*hysteriaSession)
	}
	a.driver.sessions[userID][sessionID] = session
	a.driver.sessionMu.Unlock()
	return true, fmt.Sprintf("%d:%d", userID, sessionID)
}

type hysteriaTrafficLogger struct {
	ctx     context.Context
	driver  *Hysteria2Driver
	streams sync.Map
}

func (l *hysteriaTrafficLogger) LogTraffic(authID string, tx, rx uint64) bool {
	userText, _, _ := strings.Cut(authID, ":")
	userID, err := strconv.Atoi(userText)
	if err != nil || tx > uint64(^uint64(0)>>1) || rx > uint64(^uint64(0)>>1) {
		return false
	}
	session := l.driver.findSession(authID)
	if session == nil || !session.authorized() {
		return false
	}
	policy := l.driver.policy.Load()
	if policy == nil || policy.Sessions == nil || !policy.Sessions.Authorize(userID) {
		return false
	}
	if tx > 0 {
		if err := waitHysteriaLimit(session.ctx, policy.Limiters, userID, true, int(tx)); err != nil {
			return false
		}
	}
	if rx > 0 {
		if err := waitHysteriaLimit(session.ctx, policy.Limiters, userID, false, int(rx)); err != nil {
			return false
		}
	}
	if !session.authorized() {
		return false
	}
	if policy.Traffic != nil {
		policy.Traffic(userID, int64(tx), int64(rx))
	}
	if l.driver.policy.Load() != policy || !policy.Sessions.Authorize(userID) {
		return false
	}
	l.driver.trafficMu.Lock()
	traffic := l.driver.traffic[userID]
	maxInt64 := int64(^uint64(0) >> 1)
	if tx > uint64(maxInt64-traffic.Upload) || rx > uint64(maxInt64-traffic.Download) {
		traffic.Upload, traffic.Download = maxInt64, maxInt64
	} else {
		traffic.Upload += int64(tx)
		traffic.Download += int64(rx)
	}
	l.driver.traffic[userID] = traffic
	l.driver.trafficMu.Unlock()
	return session.authorized() && policy.Sessions.Authorize(userID)
}

func (l *hysteriaTrafficLogger) LogOnlineState(id string, online bool) {
	if online {
		return
	}
	userText, sessionText, _ := strings.Cut(id, ":")
	userID, _ := strconv.Atoi(userText)
	sessionID, _ := strconv.ParseUint(sessionText, 10, 64)
	l.driver.sessionMu.Lock()
	session := l.driver.sessions[userID][sessionID]
	delete(l.driver.sessions[userID], sessionID)
	if len(l.driver.sessions[userID]) == 0 {
		delete(l.driver.sessions, userID)
	}
	l.driver.sessionMu.Unlock()
	if session != nil {
		session.release()
	}
}

func (l *hysteriaTrafficLogger) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	session := l.driver.findSession(stats.AuthID)
	if session == nil || !session.authorized() {
		_ = stream.Close()
		return
	}
	if release, ok := session.track(stream); ok {
		l.streams.Store(stream, release)
		if !session.authorized() {
			_ = stream.Close()
		}
	}
}

func (l *hysteriaTrafficLogger) UntraceStream(stream server.HyStream) {
	if release, ok := l.streams.LoadAndDelete(stream); ok {
		release.(func())()
	}
}

func (d *Hysteria2Driver) Apply(_ context.Context, config NodeProtocolConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.server == nil {
		return fmt.Errorf("Hysteria2 driver is not started")
	}
	if err := d.Validate(config); err != nil {
		return err
	}
	if config.ListenAddress == d.config.ListenAddress && config.ListenPort == d.config.ListenPort && slices.Equal(config.ListenPorts, d.config.ListenPorts) && config.ObfsType == d.config.ObfsType && config.ObfsPassword == d.config.ObfsPassword && config.TLSCertFile == d.config.TLSCertFile && config.TLSKeyFile == d.config.TLSKeyFile {
		users, err := hysteriaUsers(config.Users)
		if err != nil {
			return err
		}
		previousPolicy := d.policy.Load()
		if config.Sessions == nil {
			config.Sessions = previousPolicy.Sessions
		}
		if config.Policy == nil {
			config.Policy = previousPolicy
		}
		d.auth.update(users, config.Policy)
		d.config = cloneNodeProtocolConfig(config)
		return nil
	}
	return fmt.Errorf("Hysteria2 listener configuration change requires listener replacement")
}

func waitHysteriaLimit(ctx context.Context, limiters *ProtocolLimiters, userID int, upload bool, bytes int) error {
	if limiters == nil {
		return nil
	}
	limiters.mu.RLock()
	limiter := limiters.down[userID]
	if upload {
		limiter = limiters.up[userID]
	}
	limiters.mu.RUnlock()
	if limiter == nil {
		return nil
	}
	for bytes > 0 {
		chunk := min(bytes, limiter.Burst())
		if err := limiter.WaitN(ctx, chunk); err != nil {
			return err
		}
		bytes -= chunk
	}
	return nil
}

func (a *hysteriaAuthenticator) update(users map[string]int, policy *ProtocolPolicy) {
	a.mu.Lock()
	defer a.mu.Unlock()
	previousUsers := a.users
	a.users = users
	a.sessions = policy.Sessions
	a.policy.Store(policy)
	for credential, userID := range previousUsers {
		if users[credential] != userID || !hasUserCredential(users, userID) || policy == nil || policy.Sessions == nil || !policy.Sessions.Authorize(userID) {
			a.driver.closeSessions(userID)
		}
	}
}

func hasUserCredential(users map[string]int, userID int) bool {
	for _, currentUserID := range users {
		if currentUserID == userID {
			return true
		}
	}
	return false
}

func (d *Hysteria2Driver) closeSessions(userID int) {
	d.sessionMu.Lock()
	sessions := make([]*hysteriaSession, 0, len(d.sessions[userID]))
	for _, session := range d.sessions[userID] {
		sessions = append(sessions, session)
	}
	d.sessionMu.Unlock()
	for _, session := range sessions {
		session.close()
	}
}

func (d *Hysteria2Driver) closeUserSessions(userID int) {
	d.closeSessions(userID)
}

func (d *Hysteria2Driver) startLocked(ctx context.Context, config NodeProtocolConfig) error {
	serverCtx, cancel := context.WithCancel(ctx)
	h, packet, users, auth, err := newHysteria2Server(serverCtx, config, d)
	if err != nil {
		cancel()
		return err
	}
	d.server, d.packet, d.cancel, d.users = h, packet, cancel, users
	d.config = cloneNodeProtocolConfig(config)
	d.policy.Store(config.Policy)
	d.auth = auth
	d.trafficMu.Lock()
	if d.traffic == nil {
		d.traffic = make(map[int]ProtocolTraffic)
		d.trafficBase = make(map[int]ProtocolTraffic)
	}
	maps.Copy(d.trafficBase, config.Traffic)
	d.trafficMu.Unlock()
	d.done = make(chan struct{})
	done := d.done
	go func() {
		defer close(done)
		if err := h.Serve(); err != nil && serverCtx.Err() == nil {
			d.lastErr.Store(err.Error())
		}
	}()
	return nil
}

func (d *Hysteria2Driver) Stop(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stopLocked(ctx)
}

func (d *Hysteria2Driver) stopLocked(ctx context.Context) error {
	if d.server == nil {
		return nil
	}
	h, cancel, done := d.server, d.cancel, d.done
	d.server, d.packet, d.cancel, d.done = nil, nil, nil, nil
	d.auth = nil
	cancel()
	closeErr := h.Close()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	d.users = nil
	d.policy.Store(nil)
	d.sessionMu.Lock()
	var sessions []*hysteriaSession
	for userID := range d.sessions {
		for _, session := range d.sessions[userID] {
			sessions = append(sessions, session)
		}
	}
	d.sessions = nil
	d.sessionMu.Unlock()
	for _, session := range sessions {
		session.release()
	}
	d.trafficMu.Lock()
	d.traffic = nil
	d.trafficBase = nil
	d.trafficMu.Unlock()
	return closeErr
}

func (d *Hysteria2Driver) Snapshot(context.Context) (NodeProtocolSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := NodeProtocolSnapshot{UserTransfer: make(map[int]model.PortTransfer), UserOnlineIP: make(map[int][]string)}
	if value := d.lastErr.Load(); value != nil {
		result.LastError, _ = value.(string)
	}
	d.trafficMu.Lock()
	for userID, traffic := range d.traffic {
		base := d.trafficBase[userID]
		if traffic.Upload > math.MaxInt64-base.Upload || traffic.Download > math.MaxInt64-base.Download {
			result.UserTransfer[userID] = model.PortTransfer{Upload: math.MaxInt64, Download: math.MaxInt64}
		} else {
			result.UserTransfer[userID] = model.PortTransfer{Upload: base.Upload + traffic.Upload, Download: base.Download + traffic.Download}
		}
	}
	d.trafficMu.Unlock()
	d.sessionMu.Lock()
	activeSessions := make(map[int][]string, len(d.sessions))
	for userID, sessions := range d.sessions {
		for _, session := range sessions {
			if session.authorized() && session.remoteIP != "" {
				activeSessions[userID] = append(activeSessions[userID], session.remoteIP)
			}
		}
	}
	d.sessionMu.Unlock()
	if policy := d.policy.Load(); policy != nil {
		for userID, ips := range activeSessions {
			for _, ip := range ips {
				if policy.OnlineIP != nil {
					policy.OnlineIP(userID, ip)
				}
				result.UserOnlineIP[userID] = append(result.UserOnlineIP[userID], ip)
			}
		}
	}
	return result, nil
}

var _ NodeProtocolDriver = (*Hysteria2Driver)(nil)
