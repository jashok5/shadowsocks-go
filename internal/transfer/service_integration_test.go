package transfer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/api"
	"github.com/jashok5/shadowsocks-go/internal/config"
	"github.com/jashok5/shadowsocks-go/internal/model"
	"github.com/jashok5/shadowsocks-go/internal/runtime"

	"go.uber.org/zap"
)

func TestSyncOnceWithMockAPI(t *testing.T) {
	var (
		mu            sync.Mutex
		trafficPosted []model.UserTraffic
		nodeInfoPost  int
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "test-token" {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		uri := strings.TrimPrefix(r.URL.Path, "/mod_mu/")
		switch {
		case r.Method == http.MethodGet && uri == "func/ping":
			writeJSON(w, map[string]any{"ret": 1, "data": "pong"})
		case r.Method == http.MethodGet && uri == "nodes/5/info":
			writeJSON(w, map[string]any{"ret": 1, "data": map[string]any{"node_speedlimit": 0.0, "traffic_rate": 1.0, "mu_only": 1, "port_offset": 0}})
		case r.Method == http.MethodGet && uri == "nodes":
			writeJSON(w, map[string]any{"ret": 1, "data": []map[string]any{{"id": 5, "name": "HK #1200", "node_ip": "10.0.0.1"}}})
		case r.Method == http.MethodGet && uri == "users":
			writeJSON(w, map[string]any{"ret": 1, "data": []map[string]any{{"id": 1001, "port": 9001, "passwd": "p1", "method": "aes-256-gcm", "protocol": "origin", "obfs": "plain", "is_multi_user": 1}}})
		case r.Method == http.MethodGet && uri == "func/detect_rules":
			writeJSON(w, map[string]any{"ret": 1, "data": []any{}})
		case r.Method == http.MethodPost && uri == "users/traffic":
			var body struct {
				Data []model.UserTraffic `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			trafficPosted = append(trafficPosted, body.Data...)
			mu.Unlock()
			writeJSON(w, map[string]any{"ret": 1, "data": map[string]any{}})
		case r.Method == http.MethodPost && uri == "nodes/5/info":
			mu.Lock()
			nodeInfoPost++
			mu.Unlock()
			writeJSON(w, map[string]any{"ret": 1, "data": map[string]any{}})
		default:
			http.Error(w, "not found: "+uri, http.StatusNotFound)
		}
	}))
	defer server.Close()

	cfg := config.Config{
		Node: config.NodeConfig{ID: 5, GetPortOffsetByNodeName: true},
		API: config.APIConfig{
			URL:             server.URL,
			Token:           "test-token",
			Timeout:         time.Second,
			RetryMax:        0,
			RetryBackoff:    10 * time.Millisecond,
			RetryMaxBackoff: 10 * time.Millisecond,
		},
		Sync: config.SyncConfig{
			UpdateInterval:  time.Second,
			FailureBaseWait: time.Millisecond,
			FailureMaxWait:  5 * time.Millisecond,
		},
		RT: config.RuntimeConfig{ReconcileWorkers: 1},
	}

	client := api.NewClient(&http.Client{Timeout: time.Second}, cfg.API)
	log := zap.NewNop()
	drv := runtime.NewMockDriver()
	drv.InjectUserTransfer(1001, model.PortTransfer{Upload: 123, Download: 456})
	rt := runtime.NewMemoryManagerWithDriver(log, drv, 1)
	svc := NewService(cfg, filepath.Join(t.TempDir(), "config.yaml"), log, client, rt, nil, "v0.0.0")

	if err := svc.syncOnce(context.Background()); err != nil {
		t.Fatalf("syncOnce failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if nodeInfoPost == 0 {
		t.Fatalf("expected nodes/{id}/info post called")
	}
	if len(trafficPosted) != 1 {
		t.Fatalf("expected 1 traffic record, got %d", len(trafficPosted))
	}
	if trafficPosted[0].UserID != 1001 || trafficPosted[0].U != 123 || trafficPosted[0].D != 456 {
		t.Fatalf("unexpected traffic payload: %+v", trafficPosted[0])
	}

	if !drv.HasPort(9001) {
		t.Fatalf("expected effective port from API port_offset, ignoring node name")
	}
}

func TestPushTrafficRetainsPendingReportWhenPostFails(t *testing.T) {
	var attempts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			http.Error(w, "temporary failure", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, map[string]any{"ret": 1, "data": map[string]any{}})
	}))
	defer server.Close()

	cfg := config.APIConfig{URL: server.URL, Token: "test-token", Timeout: time.Second, RetryMax: 0}
	client := api.NewClient(&http.Client{Timeout: time.Second}, cfg)
	client.SetNodeID(5)
	outbox, err := newTrafficOutbox(filepath.Join(t.TempDir(), "outbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{api: client, log: zap.NewNop(), trafficOutbox: outbox}
	current := map[int]model.PortTransfer{1001: {Upload: 120, Download: 240}}

	if err := svc.pushTraffic(context.Background(), nil, current, nil); err == nil {
		t.Fatal("expected first traffic post to fail")
	}
	if got := outbox.state.Pending; got == nil || got.ID == "" {
		t.Fatal("failed post did not retain its pending report")
	}
	if got := svc.lastTraffic[-1001]; got != (model.PortTransfer{}) {
		t.Fatalf("failed post advanced in-memory cursor: %+v", got)
	}
	if err := svc.pushTraffic(context.Background(), nil, current, nil); err != nil {
		t.Fatalf("retry traffic post failed: %v", err)
	}
	if got := svc.lastTraffic[-1001]; got != current[1001] {
		t.Fatalf("successful post did not advance cursor: %+v", got)
	}
}

func TestPushTrafficFailsClosedWithoutOutbox(t *testing.T) {
	svc := &Service{api: &api.Client{}, log: zap.NewNop(), trafficOutboxErr: errors.New("missing path")}
	err := svc.pushTraffic(context.Background(), nil, map[int]model.PortTransfer{1001: {Upload: 1}}, nil)
	if err == nil || !strings.Contains(err.Error(), "traffic outbox unavailable") {
		t.Fatalf("expected outbox failure, got %v", err)
	}
}

func TestPushTrafficTreatsMissingCounterBaselineAsRestartedCounter(t *testing.T) {
	var posted []model.UserTraffic
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Data []model.UserTraffic `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode traffic request: %v", err)
		}
		posted = append(posted, request.Data...)
		writeJSON(w, map[string]any{"ret": 1, "data": map[string]any{}})
	}))
	defer server.Close()
	client := api.NewClient(&http.Client{Timeout: time.Second}, config.APIConfig{URL: server.URL, Token: "token", Timeout: time.Second, RetryMax: 0})
	client.SetNodeID(5)
	outbox, err := newTrafficOutbox(filepath.Join(t.TempDir(), "outbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{api: client, log: zap.NewNop(), trafficOutbox: outbox}
	if err := service.pushTraffic(context.Background(), nil, map[int]model.PortTransfer{1001: {Upload: 7, Download: 11}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := service.pushTraffic(context.Background(), nil, map[int]model.PortTransfer{1001: {Upload: 2, Download: 3}}, nil); err != nil {
		t.Fatal(err)
	}
	if len(posted) != 2 || posted[0] != (model.UserTraffic{UserID: 1001, U: 7, D: 11}) || posted[1] != (model.UserTraffic{UserID: 1001, U: 2, D: 3}) {
		t.Fatalf("unexpected restart traffic reports: %+v", posted)
	}
}

func TestTrafficOutboxReusesReportAfterResponseLossAndRestart(t *testing.T) {
	var (
		mu       sync.Mutex
		requests []struct {
			ReportID string              `json:"report_id"`
			Data     []model.UserTraffic `json:"data"`
		}
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ReportID string              `json:"report_id"`
			Data     []model.UserTraffic `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode traffic request: %v", err)
		}
		mu.Lock()
		requests = append(requests, request)
		attempt := len(requests)
		mu.Unlock()
		if attempt == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		writeJSON(w, map[string]any{"ret": 1, "data": map[string]any{}})
	}))
	defer server.Close()

	cfg := config.APIConfig{URL: server.URL, Token: "test-token", Timeout: time.Second, RetryMax: 0}
	client := api.NewClient(&http.Client{Timeout: time.Second}, cfg)
	client.SetNodeID(5)
	outboxPath := filepath.Join(t.TempDir(), "traffic-outbox.json")
	outbox, err := newTrafficOutbox(outboxPath)
	if err != nil {
		t.Fatal(err)
	}
	current := map[int]model.PortTransfer{1001: {Upload: 120, Download: 240}}
	svc := &Service{api: client, log: zap.NewNop(), trafficOutbox: outbox}
	if err := svc.pushTraffic(context.Background(), nil, current, nil); err == nil {
		t.Fatal("expected response loss to fail the first request")
	}
	pending := outbox.state.Pending
	if pending == nil || pending.ID == "" {
		t.Fatal("failed report was not kept in the outbox")
	}
	firstID := pending.ID
	firstPayload, _ := json.Marshal(pending.Payload)

	// Simulate restart after the server may have committed but before the response arrived.
	recovered, err := newTrafficOutbox(outboxPath)
	if err != nil {
		t.Fatal(err)
	}
	restarted := &Service{api: client, log: zap.NewNop(), trafficOutbox: recovered}
	if err := restarted.pushTraffic(context.Background(), nil, current, nil); err != nil {
		t.Fatal(err)
	}
	if recovered.state.Pending != nil {
		t.Fatal("acknowledged report remained pending")
	}
	if len(restarted.lastTraffic) != 0 {
		t.Fatalf("recovered cursor was reused after restart: %+v", restarted.lastTraffic)
	}
	if err := restarted.pushTraffic(context.Background(), nil, current, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("expected retry plus a new process report, got %d requests", len(requests))
	}
	if requests[0].ReportID != requests[1].ReportID || requests[0].ReportID != firstID {
		t.Fatalf("retry changed report ID: %q vs %q", requests[0].ReportID, requests[1].ReportID)
	}
	secondPayload, _ := json.Marshal(requests[1].Data)
	if string(firstPayload) != string(secondPayload) {
		t.Fatalf("retry changed payload: %s vs %s", firstPayload, secondPayload)
	}
	if requests[2].ReportID == firstID || len(requests[2].Data) != 1 || requests[2].Data[0] != (model.UserTraffic{UserID: 1001, U: 120, D: 240}) {
		t.Fatalf("new process did not report its counter from zero: %+v", requests[2])
	}
}

func TestTrafficOutboxPersistsPendingReportWithoutCursors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-outbox.json")
	outbox, err := newTrafficOutbox(path)
	if err != nil {
		t.Fatal(err)
	}
	outbox.state.Pending = &trafficReport{
		ID:      "550e8400-e29b-41d4-a716-446655440000",
		Payload: []model.UserTraffic{{UserID: 1001, U: 12, D: 34}},
		Cursors: map[int]model.PortTransfer{-1001: {Upload: 12, Download: 34}},
	}
	if err := outbox.save(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]json.RawMessage
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatal(err)
	}
	if _, exists := persisted["last_traffic"]; exists {
		t.Fatalf("persisted outbox contains in-memory traffic cursors: %s", data)
	}
	if _, exists := persisted["pending"]; !exists {
		t.Fatalf("persisted outbox is missing pending report: %s", data)
	}
}

func TestPruneLastTrafficRemovesInactiveUserCursors(t *testing.T) {
	service := &Service{lastTraffic: map[int]model.PortTransfer{
		-1001: {Upload: 10},
		-1002: {Upload: 20},
	}}
	service.pruneLastTraffic(map[int]struct{}{-1001: {}})
	if _, exists := service.lastTraffic[-1002]; exists {
		t.Fatalf("inactive user cursor was retained: %+v", service.lastTraffic)
	}
	if got := service.lastTraffic[-1001]; got.Upload != 10 {
		t.Fatalf("active user cursor was removed: %+v", got)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
