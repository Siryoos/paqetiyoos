package conf

import (
	"testing"

	"github.com/goccy/go-yaml"
)

// Documents the downgrade path: an older binary using the same decoder
// call must ignore keys it does not know (connect_ack, metrics).
func TestUnknownKeysIgnored(t *testing.T) {
	var c struct {
		Role string `yaml:"role"`
	}
	if err := yaml.Unmarshal([]byte("role: client\nconnect_ack: true\nmetrics:\n  listen: x\n"), &c); err != nil || c.Role != "client" {
		t.Fatalf("err=%v c=%+v", err, c)
	}
}
