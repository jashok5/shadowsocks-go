package runtime

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/jashok5/shadowsocks-go/internal/certmanager"
	"github.com/jashok5/shadowsocks-go/internal/model"
	utls "github.com/metacubex/utls"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	"golang.org/x/net/http2"
)

const (
	vlessVersion          = 0
	vlessHandshakeTimeout = 15 * time.Second
)

type VLESSDriver struct {
	mu          sync.Mutex
	config      NodeProtocolConfig
	listener    net.Listener
	cancel      context.CancelFunc
	policy      *ProtocolPolicy
	users       map[string]int
	closed      chan struct{}
	connections map[net.Conn]struct{}
	traffic     map[int]ProtocolTraffic
	online      map[int]map[string]struct{}
	certificate *tls.Certificate
	acmeCancel  context.CancelFunc
	lastError   string
}

func validateRealityConfig(config NodeProtocolConfig) error {
	if len(config.RealityPrivateKey) != 43 && len(config.RealityPrivateKey) != 44 {
		return fmt.Errorf("Reality private key must be base64url encoded X25519 key")
	}
	if config.RealityServerName == "" || config.RealityServer == "" {
		return fmt.Errorf("Reality server name and handshake target are required")
	}
	_, err := makeRealityConfig(config)
	return err
}

func makeRealityConfig(config NodeProtocolConfig) (*utls.RealityConfig, error) {
	privateKey, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(config.RealityPrivateKey, "="))
	if err != nil {
		return nil, fmt.Errorf("decode Reality private key: %w", err)
	}
	if len(privateKey) != 32 {
		return nil, fmt.Errorf("Reality private key must be 32 bytes")
	}
	target := config.RealityServer
	if config.RealityPort > 0 {
		if host, _, splitErr := net.SplitHostPort(target); splitErr == nil {
			target = net.JoinHostPort(host, strconv.Itoa(config.RealityPort))
		} else {
			target = net.JoinHostPort(strings.Trim(target, "[]"), strconv.Itoa(config.RealityPort))
		}
	} else if _, _, splitErr := net.SplitHostPort(target); splitErr != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "443")
	}
	host, port, err := net.SplitHostPort(target)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || host == "" || portErr != nil || portNumber < 1 || portNumber > 65535 {
		return nil, fmt.Errorf("invalid Reality handshake target")
	}
	short := strings.TrimSpace(config.RealityShortID)
	if len(short) > 16 || len(short)%2 != 0 {
		return nil, fmt.Errorf("Reality short ID must contain 0 to 16 even-length hexadecimal characters")
	}
	shortBytes, err := hex.DecodeString(short)
	if err != nil || len(shortBytes) > 8 {
		return nil, fmt.Errorf("invalid Reality short ID")
	}
	var shortID [8]byte
	copy(shortID[:], shortBytes)
	return &utls.RealityConfig{Type: "tcp", Dest: target, ServerNames: map[string]bool{config.RealityServerName: true}, PrivateKey: privateKey, ShortIds: map[[8]byte]bool{shortID: true}, Config: utls.Config{SessionTicketsDisabled: true}, DialContext: realityTargetDialer(config)}, nil
}

func realityTargetDialer(config NodeProtocolConfig) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		dialerCopy := *dialer
		dialerCopy.ControlContext = func(_ context.Context, _, resolved string, _ syscall.RawConn) error {
			host, port, err := net.SplitHostPort(resolved)
			if err != nil || port != strconv.Itoa(config.ListenPort) {
				return nil
			}
			ip := net.ParseIP(host)
			if ip.Equal(net.ParseIP(config.ListenAddress)) || ip.IsUnspecified() || ip.IsLoopback() && (config.ListenAddress == "0.0.0.0" || config.ListenAddress == "::") {
				return fmt.Errorf("Reality handshake target points to the VLESS listener")
			}
			if config.ListenAddress == "0.0.0.0" || config.ListenAddress == "::" {
				interfaces, _ := net.InterfaceAddrs()
				for _, addr := range interfaces {
					if local, ok := addr.(*net.IPNet); ok && ip.Equal(local.IP) {
						return fmt.Errorf("Reality handshake target points to the VLESS listener")
					}
				}
			}
			return nil
		}
		conn, err := dialerCopy.DialContext(ctx, network, address)
		if err == nil {
			if deadline, ok := ctx.Deadline(); ok {
				_ = conn.SetDeadline(deadline)
			}
			context.AfterFunc(ctx, func() { _ = conn.Close() })
		}
		return conn, err
	}
}

func NewVLESSDriver() NodeProtocolDriver { return &VLESSDriver{} }

func (*VLESSDriver) Sort() int { return 15 }

func (*VLESSDriver) Validate(config NodeProtocolConfig) error {
	if config.Sort != 15 {
		return fmt.Errorf("VLESS driver requires sort=15, got %d", config.Sort)
	}
	if err := validateNodeProtocolConfig(config); err != nil {
		return err
	}
	transport := strings.ToLower(config.Transport)
	if transport == "" {
		transport = "tcp"
	}
	if transport != "tcp" && transport != "ws" && transport != "websocket" && transport != "grpc" && transport != "http" && transport != "httpupgrade" && transport != "quic" {
		return fmt.Errorf("unsupported VLESS transport=%q", config.Transport)
	}
	mode := strings.ToLower(config.TLSMode)
	if mode != "" && mode != "tls" && mode != "reality" {
		return fmt.Errorf("unsupported VLESS security=%q", config.TLSMode)
	}
	if transport != "tcp" && mode == "reality" {
		return fmt.Errorf("VLESS Reality is supported only with TCP transport")
	}
	if config.Flow != "" && config.Flow != "xtls-rprx-vision" {
		return fmt.Errorf("unsupported VLESS flow=%q", config.Flow)
	}
	if config.Flow != "" && (!strings.EqualFold(config.TLSMode, "reality") || transport != "tcp") {
		return fmt.Errorf("VLESS Vision requires TCP + Reality")
	}
	if config.Flow == vless.FlowVision && !vlessVisionAvailable {
		return fmt.Errorf("VLESS Reality + Vision requires a build with the with_utls tag")
	}
	if mode == "reality" {
		if err := validateRealityConfig(config); err != nil {
			return err
		}
	} else {
		if config.TLSCertFile != "" || config.TLSKeyFile != "" {
			if config.TLSCertFile == "" || config.TLSKeyFile == "" {
				return fmt.Errorf("VLESS TLS certificate and key must be configured together")
			}
			if _, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile); err != nil {
				return fmt.Errorf("load VLESS TLS key pair: %w", err)
			}
		}
	}
	if transport == "grpc" && (config.ServiceName == "" || strings.ContainsAny(config.ServiceName, "/%?# \t\r\n")) {
		return fmt.Errorf("invalid VLESS gRPC service name")
	}
	_, err := validatedVLESSUserMap(config.Users)
	return err
}

func (d *VLESSDriver) Start(ctx context.Context, config NodeProtocolConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.listener != nil {
		return fmt.Errorf("VLESS driver already started")
	}
	if err := d.Validate(config); err != nil {
		return err
	}
	var certificate *tls.Certificate
	if !strings.EqualFold(config.TLSMode, "reality") {
		if config.TLSACMEDomain != "" {
			cert, err := certmanager.Shared().Prepare(ctx, config.TLSACMEDomain)
			if err != nil {
				return fmt.Errorf("prepare VLESS ACME certificate: %w", err)
			}
			certificate = cert
		} else if config.TLSCertFile != "" {
			cert, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
			if err != nil {
				return err
			}
			certificate = &cert
		} else {
			certificate = nil
		}
	}
	address := net.JoinHostPort(config.ListenAddress, strconv.Itoa(config.ListenPort))
	var listener net.Listener
	var err error
	if strings.EqualFold(config.Transport, "quic") {
		listener, err = listenVLESSQUIC(ctx, address, d.getCertificate)
	} else {
		listener, err = net.Listen("tcp", address)
	}
	if err != nil {
		return fmt.Errorf("listen for VLESS on %s: %w", address, err)
	}
	listenerCtx, cancel := context.WithCancel(ctx)
	d.listener = listener
	d.cancel = cancel
	d.policy = config.Policy
	d.users = vlessUserMap(config.Users)
	d.closed = make(chan struct{})
	d.config = cloneNodeProtocolConfig(config)
	d.connections = make(map[net.Conn]struct{})
	d.traffic = make(map[int]ProtocolTraffic)
	d.online = make(map[int]map[string]struct{})
	d.certificate = certificate
	d.lastError = ""
	go d.serve(listenerCtx, listener, d.closed, config)
	return nil
}

func (d *VLESSDriver) Apply(_ context.Context, config NodeProtocolConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.listener == nil || d.cancel == nil {
		return fmt.Errorf("VLESS driver is not started")
	}
	if err := d.Validate(config); err != nil {
		return err
	}
	if d.config.ListenAddress != config.ListenAddress || d.config.ListenPort != config.ListenPort || d.config.Transport != config.Transport || d.config.TransportPath != config.TransportPath || d.config.ServiceName != config.ServiceName {
		return fmt.Errorf("VLESS listener or transport change requires listener replacement")
	}
	if !strings.EqualFold(config.TLSMode, "reality") && config.TLSACMEDomain != "" {
		if _, err := certmanager.Shared().Prepare(context.Background(), config.TLSACMEDomain); err != nil {
			return err
		}
		d.certificate = nil
	} else if !strings.EqualFold(config.TLSMode, "reality") {
		if config.TLSCertFile != "" {
			cert, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
			if err != nil {
				return err
			}
			d.certificate = &cert
		} else {
			d.certificate = nil
		}
	} else {
		d.certificate = nil
	}
	d.users = vlessUserMap(config.Users)
	d.policy = config.Policy
	d.config = cloneNodeProtocolConfig(config)
	return nil
}

func (d *VLESSDriver) Stop(context.Context) error {
	d.mu.Lock()
	listener, cancel, closed := d.listener, d.cancel, d.closed
	if listener == nil {
		d.mu.Unlock()
		return nil
	}
	if d.cancel == nil {
		d.mu.Unlock()
		<-closed
		return nil
	}
	d.cancel = nil
	connections := make([]net.Conn, 0, len(d.connections))
	for conn := range d.connections {
		connections = append(connections, conn)
	}
	d.mu.Unlock()
	cancel()
	err := listener.Close()
	for _, conn := range connections {
		_ = conn.Close()
	}
	<-closed
	d.mu.Lock()
	d.config = NodeProtocolConfig{}
	d.listener = nil
	d.policy = nil
	d.users = nil
	d.closed = nil
	d.connections = nil
	d.traffic = nil
	d.online = nil
	d.certificate = nil
	d.mu.Unlock()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (d *VLESSDriver) track(conn net.Conn, add bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if add {
		if d.cancel == nil {
			return false
		}
		d.connections[conn] = struct{}{}
	} else {
		delete(d.connections, conn)
	}
	return true
}

func (d *VLESSDriver) Snapshot(context.Context) (NodeProtocolSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := NodeProtocolSnapshot{UserTransfer: make(map[int]model.PortTransfer), UserOnlineIP: make(map[int][]string), LastError: d.lastError}
	for id, traffic := range d.traffic {
		result.UserTransfer[id] = model.PortTransfer{Upload: traffic.Upload, Download: traffic.Download}
	}
	return result, nil
}

func (d *VLESSDriver) serve(ctx context.Context, listener net.Listener, closed chan struct{}, config NodeProtocolConfig) {
	var handlers sync.WaitGroup
	var handlerGate sync.Mutex
	accepting := true
	register := func() bool {
		handlerGate.Lock()
		defer handlerGate.Unlock()
		if accepting {
			handlers.Add(1)
		}
		return accepting
	}
	stopListenerClose := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopListenerClose()
	defer func() {
		_ = listener.Close()
		handlerGate.Lock()
		accepting = false
		handlerGate.Unlock()
		handlers.Wait()
		close(closed)
	}()
	transport := strings.ToLower(config.Transport)
	if transport == "" {
		transport = "tcp"
	}
	if transport == "ws" || transport == "websocket" {
		d.serveWebSocket(ctx, listener, config, register, handlers.Done)
		return
	}
	if transport == "grpc" || transport == "http" {
		d.serveGRPC(ctx, listener, config, register, handlers.Done)
		return
	}
	if transport == "httpupgrade" {
		d.serveHTTPUpgrade(ctx, listener, config, register, handlers.Done)
		return
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				d.setLastError(err)
			}
			return
		}
		handlers.Go(func() { ; d.handleAccepted(ctx, conn) })
	}
}

func (d *VLESSDriver) handleAccepted(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	if !d.track(raw, true) {
		return
	}
	defer d.track(raw, false)
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	d.mu.Lock()
	config, certificate := d.config, d.certificate
	d.mu.Unlock()
	_ = raw.SetDeadline(time.Now().Add(vlessHandshakeTimeout))
	if strings.EqualFold(config.Transport, "quic") {
		d.handleStream(ctx, raw, "")
		return
	}
	if strings.EqualFold(config.TLSMode, "reality") {
		cfg, err := makeRealityConfig(config)
		if err != nil {
			return
		}
		handshakeCtx, cancel := context.WithTimeout(ctx, vlessHandshakeTimeout)
		conn, err := utls.RealityServer(handshakeCtx, raw, cfg)
		cancel()
		if err != nil {
			d.setLastError(err)
			return
		}
		if err = conn.HandshakeContext(ctx); err != nil {
			d.setLastError(err)
			return
		}
		d.handleStream(ctx, conn, config.Flow)
		return
	}
	if certificate == nil {
		return
	}
	conn := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*certificate}})
	if err := conn.HandshakeContext(ctx); err != nil {
		return
	}
	d.handleStream(ctx, conn, config.Flow)
}

func (d *VLESSDriver) handleStream(parent context.Context, stream net.Conn, flow string) bool {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	request, err := vless.ReadRequest(stream)
	if err != nil || request.Flow != flow {
		return false
	}
	switch request.Command {
	case vmess.CommandTCP, vmess.CommandUDP:
		if !request.Destination.IsValid() || (request.Destination.Port == 0 && !(request.Command == vmess.CommandUDP && isVLESSPacketAddr(request.Destination))) || (flow != "" && request.Command == vmess.CommandUDP) {
			return false
		}
	case vmess.CommandMux:
	default:
		return false
	}
	credential := hex.EncodeToString(request.UUID[:])
	d.mu.Lock()
	policy := d.policy
	userID, exists := d.users[credential]
	if !exists || policy == nil || policy.Sessions == nil || !policy.Sessions.Authorize(userID) {
		d.mu.Unlock()
		return false
	}
	release, err := policy.Sessions.Register(userID, func() {
		cancel()
		_ = stream.Close()
	})
	d.mu.Unlock()
	if err != nil {
		return false
	}
	defer release()
	if remote, ok := stream.RemoteAddr().(*net.TCPAddr); ok && remote.IP != nil {
		ip := remote.IP.String()
		if policy.IPConnections != nil {
			releaseIP, registerErr := policy.IPConnections.Register(userID, ip, func() { cancel(); _ = stream.Close() })
			if registerErr != nil {
				return false
			}
			defer releaseIP()
		}
		if policy.OnlineIP != nil {
			policy.OnlineIP(userID, ip)
		}
		d.mu.Lock()
		if d.online[userID] == nil {
			d.online[userID] = make(map[string]struct{})
		}
		d.online[userID][ip] = struct{}{}
		d.mu.Unlock()
	}
	_ = stream.SetDeadline(time.Time{})
	var clientConn net.Conn = stream
	if flow == vless.FlowVision {
		vision, err := vless.NewVisionConn(stream, stream, request.UUID, logger.NOP())
		if err != nil {
			return false
		}
		clientConn = vision
	}
	response := func() error {
		_, err := writeVLESSBuffer(stream, []byte{vless.Version, 0})
		return err
	}
	switch request.Command {
	case vmess.CommandTCP:
		remote, err := (&net.Dialer{Timeout: vlessHandshakeTimeout}).DialContext(ctx, "tcp", request.Destination.String())
		if err != nil {
			return false
		}
		defer remote.Close()
		if response() != nil {
			return false
		}
		d.relay(ctx, clientConn, remote, policy, userID)
	case vmess.CommandUDP:
		if response() != nil {
			return false
		}
		d.relayVLESSPackets(ctx, newVLESSPacketConn(stream, request.Destination), policy, userID)
	case vmess.CommandMux:
		if response() != nil {
			return false
		}
		d.serveVLESSMux(ctx, clientConn, policy, userID)
	}
	return true
}

func (d *VLESSDriver) relay(ctx context.Context, client, remote net.Conn, policy *ProtocolPolicy, userID int) {
	stop := context.AfterFunc(ctx, func() { _ = remote.Close(); _ = client.Close() })
	defer stop()
	copyDirection := func(dst, src net.Conn, upload bool) bool {
		buffer := make([]byte, 32*1024)
		for {
			n, readErr := src.Read(buffer)
			if n > 0 {
				if waitVLESS(ctx, policy, userID, n, upload) != nil {
					return false
				}
				written, writeErr := writeVLESSBuffer(dst, buffer[:n])
				d.recordVLESSTraffic(policy, userID, written, upload)
				if writeErr != nil {
					return false
				}
			}
			if readErr != nil {
				if half, ok := dst.(interface{ CloseWrite() error }); ok && errors.Is(readErr, io.EOF) {
					return half.CloseWrite() == nil
				}
				return false
			}
		}
	}
	done := make(chan bool, 2)
	go func() { done <- copyDirection(remote, client, true) }()
	go func() { done <- copyDirection(client, remote, false) }()
	if !<-done {
		_ = remote.Close()
		_ = client.Close()
	}
	<-done
}

func waitVLESS(ctx context.Context, policy *ProtocolPolicy, userID, bytes int, upload bool) error {
	if policy.Limiters == nil {
		return ctx.Err()
	}
	if upload {
		return policy.Limiters.WaitUpload(ctx, userID, bytes)
	}
	return policy.Limiters.WaitDownload(ctx, userID, bytes)
}

func (d *VLESSDriver) recordVLESSTraffic(policy *ProtocolPolicy, userID, bytes int, upload bool) {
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
	d.mu.Lock()
	current := d.traffic[userID]
	current.Upload += delta.Upload
	current.Download += delta.Download
	d.traffic[userID] = current
	d.mu.Unlock()
}

func (d *VLESSDriver) serveWebSocket(ctx context.Context, listener net.Listener, config NodeProtocolConfig, register func() bool, done func()) {
	path := config.TransportPath
	if path == "" {
		path = "/"
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		if !register() {
			return
		}
		defer done()
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		stream := websocket.NetConn(r.Context(), conn, websocket.MessageBinary)
		stream = &vlessWebSocketConn{Conn: stream, socket: conn}
		defer conn.CloseNow()
		if !d.track(stream, true) {
			return
		}
		defer d.track(stream, false)
		defer context.AfterFunc(ctx, func() { _ = conn.CloseNow() })()
		_ = stream.SetReadDeadline(time.Now().Add(vlessHandshakeTimeout))
		d.handleStream(r.Context(), stream, "")
	})}
	stopServerClose := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stopServerClose()
	defer server.Close()
	if err := server.Serve(tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.getCertificate, NextProtos: []string{"http/1.1"}})); err != nil && ctx.Err() == nil {
		d.setLastError(err)
	}
}

func (d *VLESSDriver) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if d.config.TLSACMEDomain != "" {
		return certmanager.Shared().Certificate(d.config.TLSACMEDomain)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.certificate, nil
}

func vlessHTTPPath(path string) string {
	if path == "" {
		return "/"
	}
	return "/" + strings.TrimPrefix(path, "/")
}

type bufferedVLESSConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedVLESSConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (d *VLESSDriver) serveHTTPUpgrade(ctx context.Context, listener net.Listener, config NodeProtocolConfig, register func() bool, done func()) {
	path := vlessHTTPPath(config.TransportPath)
	server := &http.Server{ReadHeaderTimeout: vlessHandshakeTimeout, BaseContext: func(net.Listener) context.Context { return ctx }, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Connection"), "upgrade") || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Key") != "" {
			http.NotFound(w, r)
			return
		}
		if !register() {
			return
		}
		defer done()
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if !d.track(conn, true) {
			return
		}
		defer d.track(conn, false)
		defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
		_ = conn.SetDeadline(time.Now().Add(vlessHandshakeTimeout))
		if _, err = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil || buffered.Flush() != nil {
			return
		}
		d.handleStream(r.Context(), &bufferedVLESSConn{Conn: conn, reader: buffered.Reader}, "")
	})}
	defer context.AfterFunc(ctx, func() { _ = server.Close() })()
	defer server.Close()
	if err := server.Serve(tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.getCertificate, NextProtos: []string{"http/1.1"}})); err != nil && ctx.Err() == nil {
		d.setLastError(err)
	}
}

func (d *VLESSDriver) serveGRPC(ctx context.Context, listener net.Listener, config NodeProtocolConfig, register func() bool, done func()) {
	grpc := strings.EqualFold(config.Transport, "grpc")
	path := "/" + config.ServiceName + "/Tun"
	method := http.MethodPost
	if !grpc {
		path = vlessHTTPPath(config.TransportPath)
		method = http.MethodPut
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.URL.Path != path || r.Method != method || grpc && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			http.NotFound(w, r)
			return
		}
		if !register() {
			return
		}
		defer done()
		if grpc {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.WriteHeader(http.StatusOK)
		controller := http.NewResponseController(w)
		if err := controller.Flush(); err != nil {
			return
		}
		streamCtx, cancel := context.WithCancel(r.Context())
		defer cancel()
		remote, _ := net.ResolveTCPAddr("tcp", r.RemoteAddr)
		stream := &grpcTunnelConn{reader: r.Body, writer: w, controller: controller, remote: remote, ctx: streamCtx, cancel: cancel, raw: !grpc}
		if !d.track(stream, true) {
			return
		}
		defer d.track(stream, false)
		_ = stream.SetReadDeadline(time.Now().Add(vlessHandshakeTimeout))
		status := "0"
		if !d.handleStream(streamCtx, stream, "") {
			status = "13"
		}
		if grpc {
			w.Header().Set("Grpc-Status", status)
		}
	})
	h2server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	stopServerClose := context.AfterFunc(ctx, func() { _ = h2server.Close() })
	defer stopServerClose()
	defer h2server.Close()
	if err := http2.ConfigureServer(h2server, &http2.Server{}); err != nil {
		d.setLastError(err)
		return
	}
	tlsListener := tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: d.getCertificate, NextProtos: []string{"h2"}})
	if err := h2server.Serve(tlsListener); err != nil && ctx.Err() == nil {
		d.setLastError(err)
	}
}

func (d *VLESSDriver) setLastError(err error) { d.mu.Lock(); d.lastError = err.Error(); d.mu.Unlock() }

type grpcTunnelConn struct {
	reader     io.ReadCloser
	buffered   *bufio.Reader
	writer     http.ResponseWriter
	controller *http.ResponseController
	remaining  uint32
	remote     net.Addr
	ctx        context.Context
	cancel     context.CancelFunc
	raw        bool
}

type vlessWebSocketConn struct {
	net.Conn
	socket *websocket.Conn
}

func (c *vlessWebSocketConn) Close() error {
	return c.socket.CloseNow()
}

func (c *grpcTunnelConn) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if c.raw {
		return c.reader.Read(p)
	}
	if c.buffered == nil {
		c.buffered = bufio.NewReader(c.reader)
	}
	for c.remaining == 0 {
		var header [5]byte
		if _, err := io.ReadFull(c.buffered, header[:]); err != nil {
			return 0, err
		}
		if header[0] != 0 {
			return 0, fmt.Errorf("compressed gRPC frames are unsupported")
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length > 16*1024*1024 {
			return 0, fmt.Errorf("gRPC frame exceeds 16 MiB limit")
		}
		if length == 0 {
			continue
		}
		var message []byte
		// Hunk encodes its byte payload as protobuf field 1.
		message, err := c.buffered.Peek(min(int(length), 1+binary.MaxVarintLen64))
		if err != nil || len(message) < 2 || message[0] != 0x0a {
			return 0, fmt.Errorf("invalid gRPC Hunk")
		}
		size, n := binary.Uvarint(message[1:])
		if n <= 0 || size != uint64(length)-uint64(1+n) {
			return 0, fmt.Errorf("invalid gRPC Hunk payload length")
		}
		_, _ = c.buffered.Discard(1 + n)
		c.remaining = uint32(size)
	}
	if uint32(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.buffered.Read(p)
	c.remaining -= uint32(n)
	return n, err
}
func (c *grpcTunnelConn) Write(p []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(vlessHandshakeTimeout))
	defer c.SetWriteDeadline(time.Time{})
	if c.raw {
		n, err := c.writer.Write(p)
		if err != nil {
			return n, err
		}
		return n, c.controller.Flush()
	}
	frame := make([]byte, 5, 6+binary.MaxVarintLen64+len(p))
	frame = append(frame, 0x0a)
	frame = appendUvarint(frame, uint64(len(p)))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(frame)-5+len(p)))
	frame = append(frame, p...)
	if _, err := c.writer.Write(frame); err != nil {
		return 0, err
	}
	return len(p), c.controller.Flush()
}

func appendUvarint(buffer []byte, value uint64) []byte {
	for value >= 0x80 {
		buffer = append(buffer, byte(value)|0x80)
		value >>= 7
	}
	return append(buffer, byte(value))
}
func (c *grpcTunnelConn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	return c.reader.Close()
}
func (c *grpcTunnelConn) LocalAddr() net.Addr { return &net.TCPAddr{} }
func (c *grpcTunnelConn) RemoteAddr() net.Addr {
	if c.remote == nil {
		return &net.TCPAddr{}
	}
	return c.remote
}
func (c *grpcTunnelConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *grpcTunnelConn) SetReadDeadline(t time.Time) error  { return c.controller.SetReadDeadline(t) }
func (c *grpcTunnelConn) SetWriteDeadline(t time.Time) error { return c.controller.SetWriteDeadline(t) }

func writeVLESSBuffer(dst net.Conn, buffer []byte) (int, error) {
	total := 0
	for total < len(buffer) {
		written, err := dst.Write(buffer[total:])
		total += written
		if err != nil {
			return total, err
		}
		if written == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func vlessUserMap(users []ProtocolUser) map[string]int {
	result := make(map[string]int, len(users))
	for _, user := range users {
		if !user.Enabled {
			continue
		}
		credential := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(user.Credential)), "-", "")
		if len(credential) != 32 {
			continue
		}
		if _, err := hex.DecodeString(credential); err == nil {
			result[credential] = user.ID
		}
	}
	return result
}

func validatedVLESSUserMap(users []ProtocolUser) (map[string]int, error) {
	result := vlessUserMap(users)
	seenIDs := make(map[int]struct{}, len(result))
	for _, user := range users {
		if !user.Enabled {
			continue
		}
		credential := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(user.Credential)), "-", "")
		if _, ok := result[credential]; !ok {
			return nil, fmt.Errorf("invalid VLESS UUID for user_id=%d", user.ID)
		}
		if previousID, exists := result[credential]; exists && previousID != user.ID {
			return nil, fmt.Errorf("duplicate VLESS UUID for user_id=%d and user_id=%d", previousID, user.ID)
		}
		if _, exists := seenIDs[user.ID]; exists {
			return nil, fmt.Errorf("duplicate VLESS user ID=%d", user.ID)
		}
		seenIDs[user.ID] = struct{}{}
	}
	return result, nil
}
