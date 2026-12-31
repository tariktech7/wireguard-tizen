package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed companion.html
var companionHTML string

// StoredProfile persists a WireGuard profile locally on the TV.
type StoredProfile struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Endpoint  string `json:"endpoint"`
	Addresses string `json:"addresses"`
	CreatedAt string `json:"createdAt"`
	RawConf   string `json:"rawConf,omitempty"`
}

// PublicProfile strips the raw config (and thus PrivateKey) for API responses.
type PublicProfile struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Endpoint  string `json:"endpoint"`
	Addresses string `json:"addresses"`
	CreatedAt string `json:"createdAt"`
}

type APIServer struct {
	mu         sync.RWMutex
	dataDir    string
	httpProxy  string
	socksProxy string
	apiPort    string
	setupToken string
	profiles   []StoredProfile
	tunnel     *TunnelManager
	autoTimer  *time.Timer
}

func NewAPIServer(dataDir, apiPort, httpProxy, socksProxy string, tunnel *TunnelManager) (*APIServer, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	token, err := randomHex(6)
	if err != nil {
		return nil, err
	}
	s := &APIServer{
		dataDir:    dataDir,
		apiPort:    apiPort,
		httpProxy:  httpProxy,
		socksProxy: socksProxy,
		setupToken: token,
		tunnel:     tunnel,
	}
	s.loadProfiles()
	return s, nil
}

func (s *APIServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/setup", s.handleSetupPage)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/profiles", s.handleProfiles)
	mux.HandleFunc("/api/profiles/", s.handleProfileItem)
	mux.HandleFunc("/api/disconnect", s.handleDisconnect)
	mux.HandleFunc("/api/auto-disconnect", s.handleAutoDisconnect)
	mux.HandleFunc("/api/check-ip", s.handleCheckIP)
	return withCORS(mux)
}

func (s *APIServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/setup"+queryWithLeadingQ(r.URL.RawQuery), http.StatusFound)
}

func (s *APIServer) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, companionHTML)
}

func (s *APIServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	state, activeID, lastErr, endpoint, stats := s.tunnel.Snapshot()
	tvIP := detectLocalIP()
	setupURL := fmt.Sprintf("http://%s:%s/setup?token=%s", tvIP, s.apiPort, s.setupToken)

	writeJSON(w, http.StatusOK, map[string]any{
		"state":       state,
		"activeId":    activeID,
		"endpoint":    endpoint,
		"lastError":   lastErr,
		"rxBytes":     stats.RxBytes,
		"txBytes":     stats.TxBytes,
		"handshake":   stats.LastHandshakeUnix,
		"httpProxy":   s.httpProxy,
		"socksProxy":  s.socksProxy,
		"tvIp":        tvIP,
		"setupUrl":    setupURL,
		"setupToken":  s.setupToken,
		"profileCount": len(s.listPublicProfiles()),
	})
}

func (s *APIServer) handleProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"profiles": s.listPublicProfiles()})
	case http.MethodPost:
		if !s.isAuthorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Ungültiges Setup-Token. Bitte QR-Code am Fernseher erneut scannen."})
			return
		}
		var body struct {
			Name     string `json:"name"`
			Conf     string `json:"conf"`
			Activate bool   `json:"activate"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültiges JSON: " + err.Error()})
			return
		}
		cfg, err := ParseWGConfig(body.Conf)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		name := strings.TrimSpace(body.Name)
		if name == "" {
			name = "FRITZ!Box (" + cfg.Endpoint + ")"
		}
		id, _ := randomHex(4)
		addrParts := make([]string, 0, len(cfg.Addresses))
		for _, p := range cfg.Addresses {
			addrParts = append(addrParts, p.String())
		}

		prof := StoredProfile{
			ID:        id,
			Name:      name,
			Endpoint:  cfg.Endpoint,
			Addresses: strings.Join(addrParts, ", "),
			CreatedAt: time.Now().Format(time.RFC3339),
			RawConf:   body.Conf,
		}

		s.mu.Lock()
		s.profiles = append([]StoredProfile{prof}, s.profiles...)
		err = s.saveProfilesLocked()
		s.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Profil konnte nicht gespeichert werden: " + err.Error()})
			return
		}

		if body.Activate {
			if err := s.tunnel.Connect(prof.ID, cfg); err != nil {
				writeJSON(w, http.StatusOK, map[string]any{
					"profile": toPublic(prof),
					"warning": "Gespeichert, aber Verbindung fehlgeschlagen: " + err.Error(),
				})
				return
			}
		}

		writeJSON(w, http.StatusCreated, map[string]any{"profile": toPublic(prof)})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *APIServer) handleProfileItem(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Nicht autorisiert"})
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/api/profiles/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "activate" && r.Method == http.MethodPost {
		prof, ok := s.findProfile(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Profil nicht gefunden"})
			return
		}
		cfg, err := ParseWGConfig(prof.RawConf)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.tunnel.Connect(prof.ID, cfg); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "activeId": prof.ID})
		return
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		s.mu.Lock()
		idx := -1
		for i, p := range s.profiles {
			if p.ID == id {
				idx = i
				break
			}
		}
		if idx >= 0 {
			s.profiles = append(s.profiles[:idx], s.profiles[idx+1:]...)
			_ = s.saveProfilesLocked()
		}
		s.mu.Unlock()
		if idx < 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Profil nicht gefunden"})
			return
		}
		_, activeID, _, _, _ := s.tunnel.Snapshot()
		if activeID == id {
			s.tunnel.Disconnect()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (s *APIServer) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.isAuthorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Nicht autorisiert"})
		return
	}
	s.cancelAutoDisconnect()
	s.tunnel.Disconnect()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *APIServer) handleAutoDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.isAuthorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Nicht autorisiert"})
		return
	}
	var body struct {
		Seconds int `json:"seconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültiges JSON"})
		return
	}
	if body.Seconds < 10 || body.Seconds > 600 {
		body.Seconds = 90
	}
	s.cancelAutoDisconnect()
	s.mu.Lock()
	s.autoTimer = time.AfterFunc(time.Duration(body.Seconds)*time.Second, func() {
		s.tunnel.Disconnect()
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "disconnectInSeconds": body.Seconds})
}

func (s *APIServer) cancelAutoDisconnect() {
	s.mu.Lock()
	if s.autoTimer != nil {
		s.autoTimer.Stop()
		s.autoTimer = nil
	}
	s.mu.Unlock()
}

func (s *APIServer) handleCheckIP(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: s.tunnel.DialContext,
		},
	}
	resp, err := client.Get("https://api.ipify.org?format=json")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "IP-Check durch Tunnel fehlgeschlagen: " + err.Error()})
		return
	}
	defer resp.Body.Close()

	var ipResp struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ipResp); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ip": ipResp.IP})
}

func (s *APIServer) isAuthorized(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	tok := r.Header.Get("X-Setup-Token")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	return tok != "" && tok == s.setupToken
}

func (s *APIServer) profilesPath() string {
	return filepath.Join(s.dataDir, "profiles.json")
}

func (s *APIServer) loadProfiles() {
	raw, err := os.ReadFile(s.profilesPath())
	if err != nil {
		return
	}
	var list []StoredProfile
	if err := json.Unmarshal(raw, &list); err != nil {
		return
	}
	s.mu.Lock()
	s.profiles = list
	s.mu.Unlock()
}

func (s *APIServer) saveProfilesLocked() error {
	data, err := json.MarshalIndent(s.profiles, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.profilesPath(), data, 0o600)
}

func (s *APIServer) findProfile(id string) (StoredProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.profiles {
		if p.ID == id {
			return p, true
		}
	}
	return StoredProfile{}, false
}

func (s *APIServer) listPublicProfiles() []PublicProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PublicProfile, 0, len(s.profiles))
	for _, p := range s.profiles {
		out = append(out, toPublic(p))
	}
	return out
}

func toPublic(p StoredProfile) PublicProfile {
	return PublicProfile{
		ID:        p.ID,
		Name:      p.Name,
		Endpoint:  p.Endpoint,
		Addresses: p.Addresses,
		CreatedAt: p.CreatedAt,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Setup-Token")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func queryWithLeadingQ(q string) string {
	if q == "" {
		return ""
	}
	return "?" + q
}

func detectLocalIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() {
				return v4.String()
			}
		}
	}
	return "127.0.0.1"
}
