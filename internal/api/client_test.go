package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/config"
	"github.com/jashok5/shadowsocks-go/internal/model"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestClientRetrySuccessAfterFailures(t *testing.T) {
	var n atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := n.Add(1)
		if cur < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ret":1,"data":"pong"}`))
	}))
	defer ts.Close()

	cfg := config.APIConfig{
		URL:             ts.URL,
		Token:           "t",
		Timeout:         time.Second,
		RetryMax:        3,
		RetryBackoff:    10 * time.Millisecond,
		RetryMaxBackoff: 50 * time.Millisecond,
	}
	c := NewClient(&http.Client{Timeout: time.Second}, cfg)

	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("ping should succeed after retries: %v", err)
	}
	if got := n.Load(); got != 3 {
		t.Fatalf("expected 3 attempts, got %d", got)
	}
}

func TestClientNoRetryOnBadRequest(t *testing.T) {
	var n atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad request"))
	}))
	defer ts.Close()

	cfg := config.APIConfig{
		URL:             ts.URL,
		Token:           "t",
		Timeout:         time.Second,
		RetryMax:        3,
		RetryBackoff:    10 * time.Millisecond,
		RetryMaxBackoff: 50 * time.Millisecond,
	}
	c := NewClient(&http.Client{Timeout: time.Second}, cfg)

	err := c.Ping(context.Background())
	if err == nil {
		t.Fatalf("ping should fail")
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("expected no retry on bad request, got attempts=%d", got)
	}
}

func TestTrafficRetryJitterPreservesReport(t *testing.T) {
	bodies := make(chan string, 3)
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		bodies <- string(body)
		if attempts.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"ret":1}`))
	}))
	defer server.Close()
	const base = 10 * time.Millisecond
	const capWait = 15 * time.Millisecond
	c := NewClient(server.Client(), config.APIConfig{
		URL: server.URL, RetryMax: 2, RetryBackoff: base, RetryMaxBackoff: capWait,
	})
	core, logs := observer.New(zap.DebugLevel)
	c.SetLogger(zap.New(core))
	if err := c.PostUserTrafficReport(context.Background(), "stable-id", []model.UserTraffic{{UserID: 1, U: 2, D: 3}}); err != nil {
		t.Fatal(err)
	}
	close(bodies)
	const wantBody = `{"data":[{"u":2,"d":3,"user_id":1}],"report_id":"stable-id"}`
	for body := range bodies {
		if body != wantBody {
			t.Fatalf("unexpected report body: %s", body)
		}
	}
	retries := logs.FilterMessage("api call retrying").All()
	if attempts.Load() != 3 || len(retries) != 2 {
		t.Fatalf("attempts = %d, retry logs = %d", attempts.Load(), len(retries))
	}
	for i, limit := range []time.Duration{base, capWait} {
		wait, ok := retries[i].ContextMap()["wait"].(time.Duration)
		if !ok || wait < limit/2 || wait > limit {
			t.Fatalf("retry %d wait = %v, expected %v–%v", i+1, wait, limit/2, limit)
		}
	}
}

func TestGetUsersUsesETagAndCachedPayload(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("If-None-Match") == `"users-v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"users-v1"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ret":1,"data":[{"id":7,"port":9007,"passwd":"secret"}]}`))
	}))
	defer server.Close()

	c := NewClient(&http.Client{Timeout: time.Second}, config.APIConfig{
		URL: server.URL, Token: "test", Timeout: time.Second,
	})
	c.SetNodeID(4)
	first, err := c.GetUsers(context.Background())
	if err != nil || len(first) != 1 || first[0].ID != 7 {
		t.Fatalf("first response = %#v, %v", first, err)
	}
	second, err := c.GetUsers(context.Background())
	if err != nil || len(second) != 1 || second[0].Port != 9007 || second[0].Passwd != "secret" {
		t.Fatalf("cached response = %#v, %v", second, err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("expected initial and conditional requests, got %d", got)
	}
}
