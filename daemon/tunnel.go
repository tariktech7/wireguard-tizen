package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// TunnelStats contains live transfer and handshake data from WireGuard UAPI.
type TunnelStats struct {
	RxBytes           int64 `json:"rxBytes"`
	TxBytes           int64 `json:"txBytes"`
	LastHandshakeUnix int64 `json:"lastHandshakeUnix"`
}

// TunnelManager manages a single active userspace WireGuard tunnel.
type TunnelManager struct {
	mu      sync.RWMutex
	dev     *device.Device
	tnet    *netstack.Net
	cfg     *WGConfig
	profile string
	state   string
	lastErr string
}

func NewTunnelManager() *TunnelManager {
	return &TunnelManager{
		state: "disconnected",
	}
}

func (m *TunnelManager) Connect(profileID string, cfg *WGConfig) error {
	m.Disconnect()

	m.mu.Lock()
	m.state = "connecting"
	m.profile = profileID
	m.lastErr = ""
	m.mu.Unlock()

	uapi, err := cfg.ToUAPI()
	if err != nil {
		m.setError(err)
		return err
	}

	tunDev, tnet, err := netstack.CreateNetTUN(cfg.LocalAddrs(), cfg.DNS, cfg.MTU)
	if err != nil {
		m.setError(err)
		return err
	}

	logger := device.NewLogger(device.LogLevelError, "(wg-tizen) ")
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)

	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		m.setError(err)
		return err
	}

	if err := dev.Up(); err != nil {
		dev.Close()
		m.setError(err)
		return err
	}

	m.mu.Lock()
	m.dev = dev
	m.tnet = tnet
	m.cfg = cfg
	m.state = "connected"
	m.lastErr = ""
	m.mu.Unlock()
	return nil
}

func (m *TunnelManager) Disconnect() {
	m.mu.Lock()
	dev := m.dev
	m.dev = nil
	m.tnet = nil
	m.cfg = nil
	m.profile = ""
	m.state = "disconnected"
	m.mu.Unlock()

	if dev != nil {
		dev.Close()
	}
}

func (m *TunnelManager) setError(err error) {
	m.mu.Lock()
	m.state = "error"
	m.lastErr = err.Error()
	m.mu.Unlock()
}

func (m *TunnelManager) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	m.mu.RLock()
	tnet := m.tnet
	m.mu.RUnlock()

	if tnet == nil {
		return nil, errors.New("WireGuard-Tunnel ist nicht verbunden")
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return tnet.DialContext(dialCtx, network, address)
}

func (m *TunnelManager) Snapshot() (state, profileID, lastErr, endpoint string, stats TunnelStats) {
	m.mu.RLock()
	state = m.state
	profileID = m.profile
	lastErr = m.lastErr
	dev := m.dev
	if m.cfg != nil {
		endpoint = m.cfg.Endpoint
	}
	m.mu.RUnlock()

	if dev != nil {
		if raw, err := dev.IpcGet(); err == nil {
			stats = parseIpcStats(raw)
		}
	}
	return
}

func parseIpcStats(raw string) TunnelStats {
	var s TunnelStats
	for _, line := range strings.Split(raw, "\n") {
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		k := line[:eq]
		v := strings.TrimSpace(line[eq+1:])
		switch k {
		case "rx_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				s.RxBytes = n
			}
		case "tx_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				s.TxBytes = n
			}
		case "last_handshake_time_sec":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				s.LastHandshakeUnix = n
			}
		}
	}
	return s
}
