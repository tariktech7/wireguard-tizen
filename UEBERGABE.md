# Übergabeprotokoll für Claude – WireGuard Tizen (.wgt)

**Datum:** 31.12.2026  
**Auftraggeber:** Tarik  
**Projektordner:** `c:\Users\Tarik\WorkBuddy AI\WireGuard Tizen`  
**Vorherige KI:** Antigravity (Gemini Helium XHigh)

---

## 1. Status in einem Satz
Die **vollständige, eigenständige `.wgt`-App liegt fertig paketiert unter [dist/WireGuardTV.wgt](dist/WireGuardTV.wgt) (39,5 KB, 13 Dateien)** und hat eine komplette **End-to-End-Testsuite gegen einen unabhängigen nativen Node.js/OpenSSL-WireGuard-Peer** bestanden. Offen ist nur noch der **echte Live-Test auf Tariks Samsung-TVs** (Sideloading via Apps2Samsung mit **Partner-Zertifikat**).

---

## 2. Architektur-Durchbruch für die `.wgt`
- Auf Tariks PC ist **`Apps2Samsung v3.3.3`** (`C:\Program Files\Apps2Samsung-v3.3.3-beta-win-x64\Apps2Samsung.exe`) installiert; es unterstützt **`.wgt` + `.tpk` und Partner-Zertifikat-Signierung**.
- Wie **TizenBrew** nutzt unsere `.wgt` einen **Tizen Web Service (`<tizen:service id="wgtizen001.WGService">`)** mit der auf Tizen 5+ eingebetteten Node.js-Runtime (auf Tizen 5.0/5.5: Node.js v4.4.x-Linie).
- Deshalb sind **alle 9 Skripte in `tizen-web/` streng ES5 / Node 4.4.3 / Chromium 63 kompatibel** — keine nativen Binaries, kein Go, kein Tizen Studio, kein npm-Paket nötig.
- Hinweis: Die Ordner `daemon/` (Go) und `tizen-net/` (.NET `.tpk`) aus dem ersten Entwurf liegen weiter im Repo als optionale schnellere Alternative, werden für `dist/WireGuardTV.wgt` aber nicht benötigt.

---

## 3. Was in `dist/WireGuardTV.wgt` enthalten ist
| Datei | Aufgabe |
|---|---|
| `config.xml` | Tizen-5.0-Manifest, `web.service`-Feature, `<tizen:service>` (`wgtizen001.WGService`), Privileges `internet`, `network.public`, `tv.inputdevice`, `application.launch` |
| `index.html`, `styles.css`, `app.js` | 1080p-Wohnzimmer-UI (ohne Flexbox-`gap` für Chromium 63!), D-Pad-Steuerung, `XMLHttpRequest`, Service-Auto-Start (`launchAppControl` + `launch`-Fallback), Proxy-Toggle (`webapis.network.setProxyserverInfo`), Auto-Reset bei `proxyResetPending`, Button **„Netflix aktualisieren (Experimentell)“** |
| `qrcode.js` | Offline-QR-Code-Generator (ES5, Byte-Mode, ECC-L, Version 1–6) |
| `service/crypto.js` | Pure-JS X25519 (RFC 7748), BLAKE2s (RFC 7693), ChaCha20-Poly1305 & XChaCha20-Poly1305 (RFC 8439), `tai64nNow()` (exakt in 32-Bit-Hälften, kein >2^53 Precision Loss!) |
| `service/config.js` | FRITZ!Box-`.conf`-Parser (`fritz.box` in `DNS=` wird sauber ignoriert) |
| `service/wg.js` | WireGuard `Noise_IKpsk2`-Client über `dgram` (Init 148 B, Resp 92 B, Cookie Reply 64 B, Transport Data, Padding, Keepalive, Rekey nach 120 s, Replay-Fenster 2048) |
| `service/netstack.js` | Userspace-IPv4 + UDP-DNS (`:53`) + TCP-Client (`stream.Duplex`, MSS=1360, Out-of-Order-Puffer, RTO-Retransmit, `FIN_WAIT_2`-Cleanup) |
| `service/proxy.js` | HTTP/HTTPS (`CONNECT`) Proxy (`127.0.0.1:8080`) + SOCKS5-Proxy (`127.0.0.1:1080`) |
| `service/index.js` | Web-Service (`onStart`/`onRequest`/`onStop`), API & Handy-Setup auf `0.0.0.0:8787`, Einmal-Token, `http://api.ipify.org/?format=json` (HTTP statt HTTPS wegen abgelaufener Root-CAs auf alten Tizen-5-TVs!), Auto-Disconnect mit `proxyResetPending` |
| `service/companion.html` | Mobile Handy-Webseite (ES5, Tabs `.conf/Text` + `Manuell eingeben`, Profil-Liste, Verbinden/Trennen) |
| `icon.png` | 117×117 App-Icon |

---

## 4. Was lokal verifiziert wurde (`node scripts/test_e2e.js`)
Alle 5 Prüfungen liefen grün (`exit 0`):
1. **ES5 / Node 4.4.3 / Chromium 63 Audit** über alle 9 JS-Skripte (inkl. `companion.html`-Inline-JS).
2. **Offizielle RFC-Krypto-Vektoren**: BLAKE2s (`""`, `"abc"`), X25519 (RFC 7748 + OpenSSL-Abgleich), ChaCha20-Poly1305 (RFC 8439 + OpenSSL-Abgleich + Tamper-Test), TAI64N-Monotonie.
3. **FRITZ!Box-`.conf`-Parser** inkl. Negativtest.
4. **QR-Code Exact Decode** (Version 1–4): Format-Bits (`0x77c4`), Mask-0-Demasking, exakter Byte-Payload-Rücklesetest und **alle Reed-Solomon-Syndrome = 0**.
5. **Voller End-to-End-Tunnel-Test** gegen einen unabhängigen WireGuard-Responder (native Node.js OpenSSL-Krypto): `Noise_IKpsk2`-Handshake → DNS-over-WireGuard → TCP-3-Way-Handshake → `/api/check-ip` → HTTP-Proxy → **Multi-Segment (>5 KB) `CONNECT`-Tunnel** → SOCKS5-Proxy → `auto-disconnect` + `proxyResetPending` + `proxy-reset-ack`.

---

## 5. Bekannte ehrliche Grenzen & Risiken für den Live-Test am TV
1. **Partner-Zertifikat Pflicht:** `<tizen:service>` benötigt ein **Partner-Level-Zertifikat** (in Apps2Samsung: *Settings → Installing → Signing → Level: Partner* bzw. *Automatic*). Bei Public-Zertifikat schlägt die Installation (`install failed [118]`) oder der Service-Start fehl.
2. **Echte FRITZ!Box / Tizen-5-Node-Quirks:**
   - Auf Tizen 5 Node 4.4.3 testen, ob `dgram.createSocket("udp4")`, `http.createServer` auf `0.0.0.0:8787` und `dns.lookup(host, { family: 4 })` problemlos laufen.
   - Falls `resolveDataDir()` keinen schreibbaren Pfad findet oder die App im Hintergrund pausiert wird, `onStop`/Tizen-Logs prüfen.
   - Reines JS-X25519/ChaCha20-Poly1305 ist ideal für Setup, DNS, Web/API & Netflix-Check-in; für dauerhaftes 4K-Streaming über WireGuard wäre der Go-Daemon (`daemon/`) deutlich schneller.
3. **Netflix / System-Proxy (wichtigste offene Wahrheit):**
   - Tizen erlaubt kein `/dev/net/tun` und kein Android-`VpnService`.
   - `webapis.network.setProxyserverInfo` (auf Consumer-Tizen ungarantiert) wird von nativen Apps wie Netflix oft ignoriert. Außerdem öffnet `tizen.application.launch("org.tizen.netflix-app")` Netflix sichtbar im Vordergrund (kein unsichtbarer Hintergrund-Start), und unsere App kann Netflix' interne Heimnetz-Prüfung nicht auslesen.
   - **Wenn Netflix auf dem TV trotz laufendem Tunnel nicht über die Heim-IP geht:** ein kleiner **GL.iNet-Reiserouter** mit der FRITZ!Box-WireGuard-`.conf` vor dem TV ist der einzige Weg, der garantiert *jedes* Paket jeder TV-App durch Tariks Heimnetz schickt.
4. **Sicherheit:**
   - `withCORS` nutzt aktuell `*` (wegen `file://`-Origin der TV-WebView); `profiles.json` speichert `rawConf` mit `0600` lokal am TV.
   - Im Test-Suite-Output erschien eine harmlose Node-22+-Deprecation-Warnung für `url.parse()` — beabsichtigt, da `url.parse()` in Tizen 5 Node 4.4.3 nötig ist (dort gibt es kein `WHATWG URL`).

---

## 6. Live-Test-Befund (31.12.2026) & Fix v1.0.1
- **Was schon live auf Tariks TV funktioniert hat:** `WireGuardTV.wgt` wurde via Apps2Samsung sauber installiert (`install completed`), `<tizen:service>` lief mit **Node.js `v18.18.2`**, QR-Code-Setup + Profil-Upload vom Handy klappten auf Anhieb (`profileCount: 1`).
- **Exakte Ursache von `DNS-Auflösung für Endpoint fehlgeschlagen`:** Tariks FRITZ!Box hängt an einem **DS-Lite / IPv6-only-Anschluss** (`myfritz.net` liefert **nur einen `AAAA`-Record**, keinen `A`-Record). `wg.js` v1.0.0 erzwang `family: 4` und `udp4`.
- **Fix in v1.0.1 (`dist/WireGuardTV.wgt`, 40,2 KB):**
  - `tizen-web/service/wg.js`: `resolveEndpoint` nutzt `net.isIP`, `dns.lookup(host, { family: 0, all: true })` und `dns.resolve4`/`dns.resolve6`-Fallback; `connect()` öffnet automatisch `udp6` bei IPv6-Endpoints; `sendRaw()` liefert bei fehlender IPv6-Route (`ENETUNREACH`/`EHOSTUNREACH`/`EADDRNOTAVAIL`) eine klare deutsche Meldung.
  - `tizen-web/service/index.js`: `/api/status` meldet jetzt zusätzlich `peerIp`, `peerFamily` und `tvHasIPv6`.
  - `scripts/test_e2e.js`: erweitert um IPv6-Handshake-Init-Test auf `::1` — **alle 5 Tests grün**.
- **Wichtig für Tariks Schwiegereltern:** Bei IPv6-only-FRITZ!Box muss auch das **WLAN bei den Schwiegereltern IPv6 können**, sonst kann kein IPv4-only-Client den Tunnel aufbauen (Alternative: beim Provider echtes Dual-Stack/IPv4 aktivieren lassen).

## 7. v1.1.0 (Build 2) – GitHub-Auto-Update, 2D-Scrolling & Handy-Copy-Paste
- **Auto-Update 1:1 nach Dado-Player-Muster (ohne PC, ohne Token):**
  - Repository: `https://github.com/tariktech7/wireguard-tizen` (Update-Branch `tizen-updates`, Datei `wg-tizen-update.json`).
  - Privater ECDSA-P-256-Schlüssel liegt **nur lokal** unter `~/.wireguard-tizen/tizen-update-private.pem` (nie in Git!). Öffentlicher Schlüssel steckt in `tizen-web/service/update-key.pem`.
  - `tizen-web/service/index.js` ist der dauerhafte Bootloader: prüft Signaturen (`"WireGuard Tizen update v1\n" + payload`), lädt verifizierte Updates aus `<DATA_DIR>/live-service/` (inkl. Rollback bei Startfehler) und liefert das verifizierte UI-Bundle an `tizen-web/boot.js`.
  - Ab diesem **einmalig** installierten `v1.1.0`-`.wgt` ziehen sich alle künftigen Änderungen in `service/*.js`, `companion.html`, `app.js`, `styles.css` und `qrcode.js` **vollautomatisch** (oder per Button „Updates prüfen“). Nur bei Änderungen an `config.xml` oder am Bootloader selbst ist ein neues `.wgt` nötig.
  - **Neues Update veröffentlichen:** `build` in `release.json` erhöhen → `node scripts/sign-update.mjs` → `node scripts/publish-update.mjs`.
- **TV-D-Pad-Fix (`app.js`):** 1D-Index ersetzt durch echte **2D-Spatial-Navigation** (`getBoundingClientRect()`). Runter springt jetzt nach unten statt nach rechts.
- **Handy-Copy-Paste-Fix (`companion.html`):** Alle Felder `font-size: 16px` (gegen iOS-Safari-Auto-Zoom/kaputtes Paste-Menü), `autocomplete`/`autocorrect`/`autocapitalize`/`spellcheck` aus, eigener **„Einfügen“-Button** und `normalizeConfText()`.
- **Node-18-Fix (`service/index.js`):** `Object.prototype.hasOwnProperty.call(require.cache, k)` statt `require.cache.hasOwnProperty(k)`.
- **Tests:** Alle **6/6** E2E-Tests (`node scripts/test_e2e.js`) grün.

## 8. Nächste Schritte für Claude (nach Tariks v1.1.0-TV-Test)
1. Rückmeldung von Tarik einsammeln: Lässt sich `dist/WireGuardTV.wgt` mit Apps2Samsung (Partner-Signierung) installieren? Startet `wgtizen001.WGService`? Öffnet der QR-Code `companion.html` am Handy? Klappt der Handshake mit der echten FRITZ!Box und liefert `Heim-IP prüfen` Tariks Heim-IP?
2. Bei Problemen auf Tizen 5 (Node 4.4.3): Fehlermeldung aus `badge`/`toast` bzw. `sdb dlog` prüfen (`wg.js`, `index.js`, `config.xml`).
3. Bei Bedarf Performance/Komfort ausbauen: `daemon/` (Go) + `tizen-net/` (.NET `.tpk`) als Turbo-Variante oder ein `companion.html`-Kamerascanner für den FRITZ!Box-QR-Code.
4. Nach Änderungen immer `node scripts/test_e2e.js` und `python scripts/build_wgt.py` neu ausführen.
