package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jashok5/shadowsocks-go/internal/config"
)

func TestCompareVersion(t *testing.T) {
	v1, _ := parseVersion("v1.2.3")
	v2, _ := parseVersion("v1.2.4")
	if compareVersion(v2, v1) <= 0 {
		t.Fatalf("expected v1.2.4 > v1.2.3")
	}
	if compareVersion(v1, v2) >= 0 {
		t.Fatalf("expected v1.2.3 < v1.2.4")
	}
}

func TestMergeConfigFilePreservesRealityPrivateKey(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "config.yaml")
	example := filepath.Join("..", "..", "configs", "config.example.yaml")
	content := []byte("node:\n  id: 999\napi:\n  token: old-token\nvless:\n  reality:\n    private_key: old-reality-private-key\n")
	if err := os.WriteFile(current, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mergeConfigFile(current, example); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(current)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VLESS.Reality.PrivateKey != "old-reality-private-key" {
		t.Fatal("Reality private key was not preserved in the activated config")
	}
	for _, path := range []string{current, current + ".bak"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected config permissions 0600 for %s, got %o", path, info.Mode().Perm())
		}
	}
	backup, err := os.ReadFile(current + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != string(content) {
		t.Fatal("config backup differs from the original config")
	}
}

func TestParseChecksums(t *testing.T) {
	content := "aaa111  node_linux_amd64\nbbb222 *node_windows_amd64.exe\n"
	m := parseChecksums(content)
	if got := m["node_linux_amd64"]; got != "aaa111" {
		t.Fatalf("linux checksum mismatch: %q", got)
	}
	if got := m["node_windows_amd64.exe"]; got != "bbb222" {
		t.Fatalf("windows checksum mismatch: %q", got)
	}
}

func TestMergeYAML_PreservesDefaultsAndOverridesOldValues(t *testing.T) {
	base := []byte(`node:
  id: 100
api:
  url: https://new.example
  token: new-token
panel:
  enabled: true
  token: panel-new
vless:
  reality:
    private_key: NEW-DEFAULT
update:
  enabled: false
  check_interval: 1h
`)
	override := []byte(`node:
  id: 999
api:
  token: old-token
panel:
  token: panel-old
vless:
  reality:
    private_key: old-reality-private-key
`)

	out, err := mergeYAML(base, override)
	if err != nil {
		t.Fatalf("mergeYAML failed: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "id: 999") {
		t.Fatalf("expected merged node.id from old config, got: %s", s)
	}
	if !strings.Contains(s, "token: old-token") {
		t.Fatalf("expected merged api.token from old config, got: %s", s)
	}
	if !strings.Contains(s, "token: panel-old") {
		t.Fatalf("expected merged panel.token from old config, got: %s", s)
	}
	if !strings.Contains(s, "private_key: old-reality-private-key") {
		t.Fatalf("expected VLESS Reality private key to survive update, got: %s", s)
	}
	if !strings.Contains(s, "url: https://new.example") {
		t.Fatalf("expected new default api.url preserved, got: %s", s)
	}
	if !strings.Contains(s, "check_interval: 1h") {
		t.Fatalf("expected new default update.check_interval preserved, got: %s", s)
	}
}
