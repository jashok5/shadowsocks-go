package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestRealityNodeConfigUnmarshal(t *testing.T) {
	config := Config{}
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader("vless:\n  reality:\n    private_key: secret-key\n")); err != nil {
		t.Fatal(err)
	}
	if err := v.Unmarshal(&config); err != nil {
		t.Fatal(err)
	}
	if got := config.VLESS.Reality.PrivateKey; got != "secret-key" {
		t.Fatalf("Reality private key = %q", got)
	}
}
