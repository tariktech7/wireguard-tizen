package main

import (
	"strings"
	"testing"
)

func TestParseFritzBoxConfig(t *testing.T) {
	// Synthetische Test-Keys (32x 0x01 / 0x02 / 0x03), keine echten Geheimnisse.
	sample := `
[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Address = 192.168.178.201/24, fd28:4d05:8fc4::203/64
DNS = 192.168.178.1, fritz.box

[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
PresharedKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=
AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, fd28:4d05:8fc4::/64, ::/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
`
	cfg, err := ParseWGConfig(sample)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(cfg.Addresses) != 2 {
		t.Fatalf("expected 2 addresses, got %d", len(cfg.Addresses))
	}
	if len(cfg.DNS) != 1 || cfg.DNS[0].String() != "192.168.178.1" {
		t.Fatalf("expected DNS [192.168.178.1] (ignoring fritz.box), got %v", cfg.DNS)
	}
	uapi, err := cfg.ToUAPI()
	if err != nil {
		t.Fatalf("unexpected UAPI error: %v", err)
	}
	for _, want := range []string{
		"private_key=",
		"public_key=",
		"preshared_key=",
		"endpoint=203.0.113.10:51820",
		"persistent_keepalive_interval=25",
	} {
		if !strings.Contains(uapi, want) {
			t.Fatalf("missing %q in UAPI output:\n%s", want, uapi)
		}
	}
}

func TestParseRejectsMissingFields(t *testing.T) {
	_, err := ParseWGConfig("[Interface]\nAddress = 10.0.0.2/24\n")
	if err == nil {
		t.Fatal("expected error for missing PrivateKey/Peer")
	}
}
