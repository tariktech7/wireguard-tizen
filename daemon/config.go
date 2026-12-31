package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// WGConfig represents a parsed standard WireGuard configuration (e.g. from a FRITZ!Box).
type WGConfig struct {
	PrivateKey          string
	Addresses           []netip.Prefix
	DNS                 []netip.Addr
	MTU                 int
	PublicKey           string
	PresharedKey        string
	AllowedIPs          []string
	Endpoint            string
	PersistentKeepalive int
}

// ParseWGConfig parses a standard WireGuard .conf file text.
func ParseWGConfig(raw string) (*WGConfig, error) {
	cfg := &WGConfig{
		MTU: 1420,
	}

	section := ""
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")

	for lineNum, orig := range lines {
		line := strings.TrimSpace(orig)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section != "interface" && section != "peer" {
				return nil, fmt.Errorf("Zeile %d: unbekannter Abschnitt [%s]", lineNum+1, section)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("Zeile %d: erwartetes 'Schlüssel = Wert'-Format", lineNum+1)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.PrivateKey = val
			case "address":
				for _, part := range splitCSV(val) {
					p, err := netip.ParsePrefix(part)
					if err != nil {
						return nil, fmt.Errorf("Zeile %d: ungültige Address %q: %w", lineNum+1, part, err)
					}
					cfg.Addresses = append(cfg.Addresses, p)
				}
			case "dns":
				for _, part := range splitCSV(val) {
					// FRITZ!Box includes "fritz.box" as search domain in DNS= line; ignore non-IP entries.
					if addr, err := netip.ParseAddr(part); err == nil {
						cfg.DNS = append(cfg.DNS, addr)
					}
				}
			case "mtu":
				mtu, err := strconv.Atoi(val)
				if err != nil || mtu < 576 || mtu > 1500 {
					return nil, fmt.Errorf("Zeile %d: ungültige MTU %q", lineNum+1, val)
				}
				cfg.MTU = mtu
			}
		case "peer":
			switch key {
			case "publickey":
				cfg.PublicKey = val
			case "presharedkey":
				cfg.PresharedKey = val
			case "allowedips":
				for _, part := range splitCSV(val) {
					if _, err := netip.ParsePrefix(part); err != nil {
						return nil, fmt.Errorf("Zeile %d: ungültige AllowedIPs %q: %w", lineNum+1, part, err)
					}
					cfg.AllowedIPs = append(cfg.AllowedIPs, part)
				}
			case "endpoint":
				cfg.Endpoint = val
			case "persistentkeepalive":
				ka, err := strconv.Atoi(val)
				if err != nil || ka < 0 || ka > 65535 {
					return nil, fmt.Errorf("Zeile %d: ungültiger PersistentKeepalive %q", lineNum+1, val)
				}
				cfg.PersistentKeepalive = ka
			}
		default:
			return nil, fmt.Errorf("Zeile %d: Schlüssel außerhalb eines Abschnitts", lineNum+1)
		}
	}

	if cfg.PrivateKey == "" {
		return nil, errors.New("PrivateKey fehlt im Abschnitt [Interface]")
	}
	if _, err := keyBase64ToHex(cfg.PrivateKey); err != nil {
		return nil, fmt.Errorf("PrivateKey ungültig: %w", err)
	}
	if len(cfg.Addresses) == 0 {
		return nil, errors.New("Address fehlt im Abschnitt [Interface]")
	}
	if cfg.PublicKey == "" {
		return nil, errors.New("PublicKey fehlt im Abschnitt [Peer]")
	}
	if _, err := keyBase64ToHex(cfg.PublicKey); err != nil {
		return nil, fmt.Errorf("PublicKey ungültig: %w", err)
	}
	if cfg.PresharedKey != "" {
		if _, err := keyBase64ToHex(cfg.PresharedKey); err != nil {
			return nil, fmt.Errorf("PresharedKey ungültig: %w", err)
		}
	}
	if cfg.Endpoint == "" {
		return nil, errors.New("Endpoint fehlt im Abschnitt [Peer]")
	}
	if _, _, err := net.SplitHostPort(cfg.Endpoint); err != nil {
		return nil, fmt.Errorf("Endpoint %q muss host:port sein: %w", cfg.Endpoint, err)
	}
	if len(cfg.AllowedIPs) == 0 {
		cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	if len(cfg.DNS) == 0 {
		cfg.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	return cfg, nil
}

// ToUAPI converts the parsed config into WireGuard userspace IPC format.
func (c *WGConfig) ToUAPI() (string, error) {
	privHex, err := keyBase64ToHex(c.PrivateKey)
	if err != nil {
		return "", err
	}
	pubHex, err := keyBase64ToHex(c.PublicKey)
	if err != nil {
		return "", err
	}

	resolvedEndpoint, err := resolveEndpoint(c.Endpoint)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "public_key=%s\n", pubHex)
	if c.PresharedKey != "" {
		pskHex, err := keyBase64ToHex(c.PresharedKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", resolvedEndpoint)
	for _, aip := range c.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", aip)
	}
	if c.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", c.PersistentKeepalive)
	}
	return b.String(), nil
}

func (c *WGConfig) LocalAddrs() []netip.Addr {
	addrs := make([]netip.Addr, 0, len(c.Addresses))
	for _, p := range c.Addresses {
		addrs = append(addrs, p.Addr())
	}
	return addrs
}

func keyBase64ToHex(k string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("erwartet 32 Bytes, erhalten %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func resolveEndpoint(endpoint string) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); ip != nil {
		return net.JoinHostPort(ip.String(), port), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("DNS-Auflösung für Endpoint %q fehlgeschlagen: %v", host, err)
	}
	// Prefer IPv4 for broad compatibility on home routers/TV networks.
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return net.JoinHostPort(v4.String(), port), nil
		}
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}
