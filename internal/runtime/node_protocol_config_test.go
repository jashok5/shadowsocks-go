package runtime

import (
	"strings"
	"testing"

	"github.com/jashok5/shadowsocks-go/internal/model"
)

func TestNodeProtocolConfigParsesListenerParametersAcrossSections(t *testing.T) {
	config, err := nodeProtocolConfig(SyncInput{
		NodeID: 9,
		NodeInfo: model.NodeInfo{
			Sort:   15,
			Server: "edge.example;443;0;tcp;reality;host=front.example|publicKey=PUBLIC|shortId=0123",
		},
		Users: []model.User{{ID: 23, UUID: "user-uuid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if config.ListenAddress != "0.0.0.0" || config.ListenPort != 443 || config.RealityPrivateKey != "" || config.RealityServerName != "front.example" || config.RealityServer != "edge.example:443" || config.RealityShortID != "0123" {
		t.Fatalf("unexpected VLESS listener config: %+v", config)
	}
}

func TestNodeProtocolConfigParsesServiceNameAndRealityTarget(t *testing.T) {
	config, err := nodeProtocolConfig(SyncInput{
		NodeID:   9,
		NodeInfo: model.NodeInfo{Sort: 15, Server: "edge.example;443;0;grpc;tls;serviceName=grpc.service|reality_target=handshake.example:8443"},
		Users:    []model.User{{ID: 23, UUID: "user-uuid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if config.ServiceName != "grpc.service" || config.RealityServer != "edge.example:443" {
		t.Fatalf("unexpected gRPC configuration: %+v", config)
	}
	reality, err := nodeProtocolConfig(SyncInput{
		NodeID:   10,
		NodeInfo: model.NodeInfo{Sort: 15, Server: "edge.example;443;0;tcp;reality;host=front.example|publicKey=PUBLIC|shortId=0123|reality_target=handshake.example:8443"},
		Users:    []model.User{{ID: 23, UUID: "user-uuid"}},
	}, "node-private-key")
	if err != nil {
		t.Fatal(err)
	}
	if reality.RealityServer != "handshake.example:8443" || reality.RealityPrivateKey != "node-private-key" {
		t.Fatalf("unexpected Reality target: %+v", reality)
	}
}

func TestNodeProtocolConfigRejectsUnsupportedVLESSFeatures(t *testing.T) {
	for _, option := range []string{"multiplex=true", "mux=smux", "ech=true", "ech_config=list", "max_early_data=2048", "early_data_header_name=Sec-WebSocket-Protocol"} {
		input := SyncInput{NodeID: 15, NodeInfo: model.NodeInfo{Sort: 15, Server: "edge.example;443;0;ws;tls;" + option}}
		if _, err := nodeProtocolConfig(input); err == nil {
			t.Errorf("unsupported VLESS option was accepted: %s", option)
		}
	}
	input := SyncInput{NodeID: 15, NodeInfo: model.NodeInfo{Sort: 15, Server: "edge.example;443;0;ws;tls;max_early_data=0"}}
	if _, err := nodeProtocolConfig(input); err == nil {
		t.Fatal("explicitly configured zero early-data option was silently ignored")
	}
}

func TestNodeProtocolConfigRejectsMissingTLSMaterial(t *testing.T) {
	config, err := nodeProtocolConfig(SyncInput{
		NodeID:   9,
		NodeInfo: model.NodeInfo{Sort: 17, Server: "0.0.0.0;port=443"},
		Users:    []model.User{{ID: 23, UUID: "user-uuid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNodeProtocolConfig(config); err == nil || !strings.Contains(err.Error(), "requires TLS") {
		t.Fatalf("expected missing TLS material error, got %v", err)
	}
}

func TestNodeProtocolConfigParsesNodeLocalRealityParameters(t *testing.T) {
	config, err := nodeProtocolConfig(SyncInput{
		NodeID:   4,
		NodeInfo: model.NodeInfo{Sort: 15, Server: "edge.example;443;0;tcp;reality;host=front.example|publicKey=PUBLIC|shortId=0123abcd"},
		Users:    []model.User{{ID: 5, UUID: "uuid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if config.RealityServerName != "front.example" || config.RealityServer != "edge.example:443" || config.RealityShortID != "0123abcd" {
		t.Fatalf("unexpected node-local Reality configuration: %+v", config)
	}
}

func TestNodeProtocolConfigUsesLocalRealitySettings(t *testing.T) {
	config, err := nodeProtocolConfig(SyncInput{
		NodeID: 4,
		NodeInfo: model.NodeInfo{
			Sort: 15, Server: "edge.example;443;0;tcp;reality;host=front.example|publicKey=PUBLIC|shortId=0123abcd",
		},
		Users: []model.User{{ID: 5, UUID: "uuid"}},
	}, "node-private-key")
	if err != nil {
		t.Fatal(err)
	}
	if config.RealityPrivateKey != "node-private-key" || config.RealityServerName != "front.example" || config.RealityServer != "edge.example:443" || config.RealityShortID != "0123abcd" {
		t.Fatalf("unexpected merged local Reality settings: %+v", config)
	}
}
