# TASKS – WireGuard Tizen

## Erledigt
- [x] Recherche zu Tizen-VPN-Limits, `tizen:service` (embedded Node.js v4.4.x auf Tizen 5), `tailscale/tailscale-tizen` und `webapis.network.setProxyserverInfo` abgeschlossen.
- [x] Lokale Tools gefunden: `node`, `python`, `git`, `cargo`/`rustc` und **`Apps2Samsung v3.3.3`** (`C:\Program Files\Apps2Samsung-v3.3.3-beta-win-x64\Apps2Samsung.exe`) + bestehende Samsung-Zertifikate.
- [x] Komplette eigenständige **`.wgt`-App** (`tizen-web/`) ohne Go/Tizen-Studio/externe Pakete entwickelt:
  - `tizen-web/service/crypto.js`: Pure-JS ES5 X25519 (RFC 7748), BLAKE2s (RFC 7693), ChaCha20-Poly1305 & XChaCha20-Poly1305 (RFC 8439), TAI64N.
  - `tizen-web/service/config.js`: FRITZ!Box-`.conf`-Parser.
  - `tizen-web/service/wg.js`: WireGuard `Noise_IKpsk2`-Client über `dgram` (Initiation, Response, Cookie Reply, Transport Data, Keepalive, Rekey, Replay-Fenster).
  - `tizen-web/service/netstack.js`: Userspace-IPv4 + UDP-DNS (`:53`) + TCP-Client (`stream.Duplex`, MSS=1360, Out-of-Order-Puffer, Retransmission).
  - `tizen-web/service/proxy.js`: HTTP/HTTPS (`CONNECT`) Proxy (`127.0.0.1:8080`) und SOCKS5-Proxy (`127.0.0.1:1080`).
  - `tizen-web/service/index.js`: Tizen Web Service (`<tizen:service>`), QR-Setup- & Status-API (`0.0.0.0:8787`), Einmal-Token, Auto-Disconnect mit `proxyResetPending`.
  - `tizen-web/service/companion.html`: Mobile Handy-Setup-Webseite (`.conf`-Upload, Text-Paste, manuelle Felder, Profil-Liste, Trennen).
  - `tizen-web/index.html`, `styles.css`, `app.js`, `qrcode.js`, `config.xml`: Tizen-5-kompatible 1080p-TV-UI (kein Flexbox-`gap`, ES5/`XMLHttpRequest`, Service-Auto-Start, Offline-QR-Code, damals Button „Netflix aktualisieren (Experimentell)“; im aktuellen Quellstand Verbindungsversuch und Netflix-Start mit ausdrücklicher Warnung bei unbestätigter Route).
- [x] End-to-End-Testsuite [scripts/test_e2e.js](scripts/test_e2e.js) bestanden (ES5-Audit, RFC-Krypto-Vektoren inkl. OpenSSL-Gegentest, QR-Decode/Reed-Solomon=0 für V1–V4, vollständiger WireGuard-Handshake + DNS + Multi-Segment-TCP `>5 KB` + HTTP-Proxy + `CONNECT` + SOCKS5 + Auto-Disconnect).
- [x] **`dist/WireGuardTV.wgt`** (39,5 KB, 13 Dateien, unsigniert, POSIX-Pfade) mit [scripts/build_wgt.py](scripts/build_wgt.py) gebaut und erfolgreich auf Tariks TV installiert (`install completed`).
- [x] Live-Diagnose per TV-API (`:8787/api/status`) + DNS-Check abgeschlossen: Ursache für `getaddrinfo ENOTFOUND` war **DS-Lite / IPv6-only-FRITZ!Box** (nur `AAAA`-Eintrag, kein `A`-Record), während `wg.js` nur `family: 4` / `udp4` unterstützte.
- [x] **v1.1.0 (Build 2)** komplett fertiggestellt:
  - Signierter **GitHub-Auto-Updater** nach Dado-Player-Vorbild (`service/index.js` Bootloader, `boot.js`, `service/server.js`, ECDSA P-256 / SHA-256 mit `update-key.pem`, privater Schlüssel lokal unter `~/.wireguard-tizen/tizen-update-private.pem`, Crash-Rollback für Service & UI).
  - Release-/Publish-Pipeline: `release.json`, `scripts/sign-update.mjs`, `scripts/publish-update.mjs` (`tizen-updates` Branch, ohne GitHub-Token abrufbar).
  - **2D-Spatial-D-Pad-Navigation** in `tizen-web/app.js` (Hoch/Runter bleibt in der Spalte, Links/Rechts wechselt seitwärts, Scroll in langer Profilliste).
  - **Handy-Copy-Paste-Fix** in `tizen-web/service/companion.html` (`16px` Eingabefelder gegen iOS-Auto-Zoom, „Einfügen“-Button, `autocorrect`/`autocapitalize`/`spellcheck` aus, automatische Bereinigung beim Einfügen).
  - **`require.cache.hasOwnProperty`-Fix** für Node 18+/24 in `service/index.js`.
- [x] Alle 6 E2E-Tests (`node scripts/test_e2e.js`) bestanden (ES5-Audit über 11 Skripte, RFC-Krypto + OpenSSL, Parser, QR V1–V4 RS=0, WireGuard+DNS+TCP+Proxy+SOCKS5+Auto-Disconnect+IPv6, ECDSA-Auto-Update inkl. Tamper-Abweisung & Hot-Reload).

## Abgeschlossener Live-Beweis am echten Samsung TV (31.12.2026)
- [x] **`v1.1.2 (Build 4)` wurde automatisch ohne PC über GitHub (`tizen-updates`) auf dem TV installiert** (`fromUpdate: true`).
- [x] **Echter WireGuard-Tunnel über IPv6 DS-Lite zur FRITZ!Box funktioniert live** (`state: "connected"`, `peerFamily: 6`, `tvHasIPv6: true`, Handshake OK, `lastError: ""`, `rxBytes: 1536`, `txBytes: 1216`).
- [x] **Endgültiger Grund bewiesen, warum Netflix nicht durch den Tunnel läuft:**
  - `webapis.network.setProxyserverInfo` und `getProxyserverInfo` liefern auf Consumer-Samsung-TVs den Fehler **`"signage apis not supported"`** (nur auf B2B/Hotel-/Signage-SSSP-Displays unterstützt).
  - `proxyStats` blieb während laufendem Netflix-Film bei **`httpHits: 0, connectHits: 0, socksHits: 0, bytesRelayed: 0`**.
- [x] **`v1.2.0 (Build 5)`** mit verzögerungsfreier GitHub-Commit-SHA-Update-Abfrage (0 s CDN-Cache) gebaut, signiert und auf `main` + `tizen-updates` veröffentlicht.

## Fazit / Praktische Optionen
- [ ] Optional `dist/WireGuardTV.wgt` (**v1.2.0**) per Apps2Samsung installieren (für 0-Sekunden-Updates ohne 5-Min.-CDN-Cache).
- [x] Falschen Netflix-Erfolg im Quellcode beseitigt: Der TV versucht auf Wunsch den App-Tunnel und Netflix-Start, erhält einen bestehenden Tunnel, wartet auf einen bestätigten lokalen Proxy oder ausdrückliche Fortsetzung; kein automatischer Disconnect und kein vorgetäuschter Netflix-Verkehr.
- [ ] Für die native Netflix-App auf dem Consumer-TV den vollständigen TV-Datenpfad über ein **separates VPN-Gateway** einrichten und am Gateway messen ([Anleitung und Grenzen](docs/TV-WIDE-GATEWAY.md)).
