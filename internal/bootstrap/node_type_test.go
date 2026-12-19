package bootstrap

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/jashok5/shadowsocks-go/internal/api"
	"github.com/jashok5/shadowsocks-go/internal/config"
	"github.com/jashok5/shadowsocks-go/internal/model"
	"github.com/jashok5/shadowsocks-go/internal/runtime"
	"go.uber.org/zap"
)

func TestResolveRuntimeDriverRejectsUnsupportedSort(t *testing.T) {
	for _, sort := range []int{99} {
		t.Run(fmt.Sprintf("sort_%d", sort), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/mod_mu/nodes/1/info" {
					t.Fatalf("unexpected request path: %s", r.URL.Path)
				}
				_, _ = w.Write([]byte(`{"ret":1,"data":{"sort":` + strconv.Itoa(sort) + `}}`))
			}))
			defer server.Close()

			client := api.NewClient(server.Client(), config.APIConfig{URL: server.URL})
			client.SetNodeID(1)
			got, info, err := ResolveRuntimeDriver(context.Background(), config.Config{}, client, zap.NewNop())
			if err == nil {
				t.Fatalf("expected sort %d to be rejected, got driver %q", sort, got)
			}
			if info.Sort != sort {
				t.Fatalf("returned node sort %d, want %d", info.Sort, sort)
			}
		})
	}
}

func TestBuildRuntimeRegistersVLESSHysteria2AndAnyTLS(t *testing.T) {
	manager, err := BuildRuntime(config.Config{}, "vless", zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Stop(context.Background())

	for _, sort := range []int{15, 17, 18} {
		if err := manager.Sync(context.Background(), runtime.SyncInput{NodeID: 1, NodeInfo: model.NodeInfo{Sort: sort}}); err == nil {
			t.Fatalf("expected sort %d config validation to fail for empty node data, proving it reached registered protocol", sort)
		} else if strings.Contains(err.Error(), "unsupported node protocol sort") {
			t.Fatalf("sort %d was not registered: %v", sort, err)
		}
	}
}

func TestResolveRuntimeDriverRejectsMismatchedExplicitDriver(t *testing.T) {
	for driver, nodeSort := range map[string]int{"ssr": 15, "atp": 0} {
		t.Run(driver, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"ret":1,"data":{"sort":` + strconv.Itoa(nodeSort) + `}}`))
			}))
			defer server.Close()

			client := api.NewClient(server.Client(), config.APIConfig{URL: server.URL})
			client.SetNodeID(1)
			cfg := config.Config{}
			cfg.RT.Driver = driver
			if got, _, err := ResolveRuntimeDriver(context.Background(), cfg, client, zap.NewNop()); err == nil {
				t.Fatalf("mismatched driver %q accepted sort %d as %q", driver, nodeSort, got)
			}
		})
	}
}

func TestResolveRuntimeDriverMapsSupportedLegacySorts(t *testing.T) {
	for sort, want := range map[int]string{0: "ss-auto", 11: "ssr", 12: "ssr", 13: "ssr", 14: "ssr", 15: "vless", 16: "atp", 17: "hy2", 18: "anytls"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ret":1,"data":{"sort":` + strconv.Itoa(sort) + `}}`))
		}))
		client := api.NewClient(server.Client(), config.APIConfig{URL: server.URL})
		client.SetNodeID(1)
		got, _, err := ResolveRuntimeDriver(context.Background(), config.Config{}, client, zap.NewNop())
		server.Close()
		if err != nil {
			t.Fatalf("sort %d: %v", sort, err)
		}
		if got != want {
			t.Errorf("sort %d resolved to %q, want %q", sort, got, want)
		}
	}
}

func TestResolveRuntimeDriverAllowsExplicitSSForSortZero(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ret":1,"data":{"sort":0}}`))
	}))
	defer server.Close()

	client := api.NewClient(server.Client(), config.APIConfig{URL: server.URL})
	client.SetNodeID(1)
	cfg := config.Config{}
	cfg.RT.Driver = "ss"
	got, _, err := ResolveRuntimeDriver(context.Background(), cfg, client, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got != "ss" {
		t.Fatalf("sort 0 resolved to %q, want explicit ss driver", got)
	}
}
