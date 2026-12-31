# Übergabeprotokoll für Claude – WireGuard Tizen (.wgt)

**Datum:** 31.12.2026  
**Auftraggeber:** Tarik  
**Projektordner:** `c:\Users\Tarik\WorkBuddy AI\WireGuard Tizen`  
**Vorherige KI:** Antigravity (Gemini Helium XHigh)

---

## 1. Status in einem Satz
Die eigenständige `.wgt` verbindet **ihren lokalen Dienst** per WireGuard mit der FRITZ!Box. Der dokumentierte TV-Test (Abschnitt 8) zeigt ausdrücklich **keine** Umleitung der nativen Netflix-App. Der aktuelle Quellstand versucht, einen App-Tunnel herzustellen und Netflix zu starten. Falls eine lokale Proxy-Route nicht bestätigt werden kann, verlangt er ausdrücklich die Entscheidung, Netflix trotzdem zu öffnen. Ein Quell-Push allein aktualisiert keine installierte App.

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
| `index.html`, `styles.css`, `app.js` | 1080p-Wohnzimmer-UI (ohne Flexbox-`gap` für Chromium 63!), D-Pad-Steuerung, `XMLHttpRequest`, Service-Auto-Start (`launchAppControl` + `launch`-Fallback), Proxy-Toggle (`webapis.network.setProxyserverInfo`), Auto-Reset bei `proxyResetPending`, Aktion **„VPN verbinden & Netflix öffnen“** (Verbindungsversuch, bestätigter lokaler Proxy oder ausdrückliche Fortsetzung ohne bestätigte Netflix-Route) |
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
   - Die Nutzdatenrate des lokalen Proxys ist keine Aussage darüber, welche externen Apps ihn verwenden. Auch ein schnellerer Dienst ändert die TV-Routen nicht.
3. **Netflix / System-Proxy:**
   - Diese App betreibt einen eigenen Netzwerkstack und lokale Proxys, keine VPN-Schnittstelle für den Fernseher. Die Ausgabe von „Tunnel-IP prüfen“ gilt nur für den Dienst.
   - Samsung dokumentiert [`getProxyserverInfo` und `setProxyserverInfo`](https://developer.samsung.com/smarttv/develop/api-references/samsung-product-api-references/network-api.html?device=signage) für B2B-Geräte (seit 6.5). Eine erfolgreiche Rückmeldung auf einem unterstützten Gerät konfiguriert nur einen HTTP-Proxy und belegt weder Netflix-Traffic noch die Umleitung sämtlicher Apps/Protokolle.
   - Die Netflix-Aktion erhält einen bestehenden Tunnel, versucht andernfalls das ausgewählte bzw. einzige Profil einmal, wartet auf den Status und prüft auf einem unterstützten Gerät den Proxy. Bei unbestätigter Route öffnet erst die separate Schaltfläche „Netflix trotzdem öffnen“ die native App. Kein 90-Sekunden-Timer wird mehr gesetzt. Im TV-Menü bleiben die RX/TX-Zähler dem **App-Tunnel** zugeordnet; „Proxy-Nutzdaten“ zählt weitergeleitete Bytes über alle lokalen Proxy-Clients. Es gibt keine Zuordnung zu einer bestimmten App.
   - TV-Status: im Vordergrund ein Statusabruf pro Sekunde, höchstens eine offene Statusanfrage; keine Abfrage bei versteckter Oberfläche. Die Transportzähler (RX/TX seit Verbindungsstart) und die Proxy-Nutzdaten (Summe beider Richtungen seit Dienststart) liegen auf unterschiedlichen Ebenen und dürfen **nicht addiert** werden. Proxy-Zähler messen weitergereichte Daten, keine Wiedergabebestätigung und keine Gerätebilanz.
   - Anzeige in B/KiB/MiB/GiB; Durchsatz in B/s bzw. KiB/s usw. aus zwei gültigen Messungen und der tatsächlichen Zeitspanne. Nach Neustart, Verbindungswechsel oder Messlücke ist keine Rate belegt (`—`); ältere Dienste ohne Zählergeneration liefern nur Summen. Erst zwei unveränderte gültige Messungen ergeben `0 B/s`.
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

## 8. Endgültiger Live-Hardware-Befund (31.12.2026, `v1.1.2 Build 4` & `v1.2.0 Build 5`)
- **Was zu 100 % bewiesen funktioniert:**
  1. **Signed GitHub Auto-Update** lief real über die Luft auf Tariks TV: `v1.1.0 (B2)` → **`v1.1.2 (B4)` (`fromUpdate: true`)**, ohne PC/Apps2Samsung.
  2. **Pure-JS WireGuard (`Noise_IKpsk2`) über IPv6 DS-Lite (`udp6`)** verband sich real mit Tariks FRITZ!Box (`state: "connected"`, `peerFamily: 6`, `tvHasIPv6: true`, `lastError: ""`, `rxBytes: 1536`, `txBytes: 1216`).
  3. **`v1.2.0 (Build 5)`** ergänzt im Bootloader (`service/index.js`) die **0-Sekunden-GitHub-Commit-SHA-Abfrage** (`api.github.com/repos/.../git/refs/heads/tizen-updates` → unveränderliche SHA-URL), sodass der 5-Minuten-CDN-Cache von `raw.githubusercontent.com` komplett entfällt.
- **Endgültig bewiesene Plattform-Grenze auf Consumer-Samsung-TVs:**
  - Während ein Netflix-Film lief, meldete der TV in `/api/status`:
    - `proxyDiag.before`: **`"ERR: signage apis not supported"`**
    - `proxyDiag.error`: **`"signage apis not supported"`**
    - `proxyStats`: **`httpHits: 0, connectHits: 0, socksHits: 0, bytesRelayed: 0`**
  - Auf diesem Gerät konnte der Dienst den TV-Systemproxy nicht konfigurieren; während der Wiedergabe erreichte keine Verbindung seinen Proxy. Die wenigen Tunnel-KB sind kein Beleg für übertragenes Video. Dieses Ergebnis ist ein früherer Test im Projekt, kein Gerätetest des neuen Quellstands.

### Wenn die native Netflix-App des TVs durch das Heimnetz soll

**[Einrichtung und Test eines VPN-Gateways für den ganzen TV](docs/TV-WIDE-GATEWAY.md)**

**Bereits zu Hause?** Ist der TV bereits am LAN/WLAN derselben FRITZ!Box, nutzt er diesen Internetanschluss normalerweise schon ohne Tunnel. Gleiche öffentliche IPv4-Adressen im TV-Browser und in der App können dann auch ohne gemeinsame VPN-Route entstehen. Um einen Zugang von unterwegs zu prüfen, muss der Test-Gateway einen wirklich anderen Internetzugang verwenden.

1. **WireGuard vor den Fernseher setzen:** einen kompatiblen Router/Gateway am Standort des TVs als WireGuard-Client mit dem Heimnetz verbinden. Dafür ein **eigenes Peer-Profil** verwenden, nicht dasselbe Profil gleichzeitig auf Router und TV-App betreiben. Der Gateway muss den Endpoint der FRITZ!Box erreichen können (bei einem ausschließlich über IPv6 erreichbaren Endpoint auch am Gaststandort IPv6).
2. **Den TV über diesen Gateway verbinden** (dessen WLAN/LAN, nicht parallel das bisherige WLAN). Auf dem Gateway die **Internet-Standardroute des TVs** durch WireGuard führen; eine Route nur zum Heim-LAN reicht nicht. IPv6 und DNS ebenfalls durch den gewünschten Pfad leiten oder einen unbeabsichtigten direkten Ausweichpfad für diesen TV sperren. Das ist eine Einstellung des Gateways, keine Einstellung dieser App.
3. **Mit ausgeschaltetem App-Tunnel prüfen:** öffentliche IP im TV-Browser mit dem gedachten Heim-Ausgang vergleichen. Dann andere Transfers am Test-Gateway pausieren, ein Video auf dem TV abspielen und auf dem **Gateway** die übertragenen TV-/Peer-Bytes vergleichen. Ein Router-Tunnel muss auch funktionieren, wenn diese App geschlossen ist; deren Zähler dürfen dabei null bleiben. Der IP-Check allein beweist weder Netflix-Verkehr noch eine Änderung des Netflix-Kontostatus.

### Kurzer Test auf einem zweiten Fernseher (Review-Build)

1. Nur auf einem für private Tests eingerichteten Gerät installieren. Der Review-Branch enthält Quellcode, keinen veröffentlichten OTA-Build. Das Prüf-WGT ist **unsigniert**; für die Installation die übliche eigene gültige Tizen-Signierung verwenden. Die OTA-Release-Metadaten bereiten v1.2.1 (Build 6) vor; das unsignierte Prüf-WGT behält den kompatiblen Bootstrap von v1.2.0 (Build 5). **Erkennungsmerkmal** der neuen UI ist „VPN verbinden & Netflix öffnen“. Falls noch „Netflix aktualisieren“ oder nur „Netflix & andere TV-Apps: Verbindungsweg“ erscheint, wird nicht diese UI ausgeführt. Eine bestehende Installation mit gespeicherten Profilen nicht zur Fehlersuche löschen.
2. Die Netflix-Aktion per Fernbedienung öffnen: Bei bestehendem Tunnel wird er nicht erneut verbunden, sonst wird das gewählte oder einzige Profil einmalig versucht. Ohne bestätigten lokalen Proxy erscheint eine Warnung. „Abbrechen“ (Vorauswahl) beendet nur die UI-Aktion; „Netflix trotzdem öffnen“ versucht den Start über das aktuelle TV-Netzwerk, dessen VPN-Route die App nicht bestätigen kann. **Nicht unterstützt** bedeutet fehlende Schnittstelle oder bekannte Plattformabsage. **Nicht prüfbar** ist keine Bestätigung.
3. Nur auf einem geeigneten B2B-Testgerät: App-Tunnel verbinden und die Tunnel-IP prüfen. Die Netflix-Aktion versucht bei verbundenem App-Tunnel einen verifizierbaren, leeren lokalen Proxy einzurichten; die manuelle Schaltfläche „B2B-Proxy setzen“ bleibt ein separater schreibender Schritt. Beide ändern nur eine als leer erkannte Konfiguration. Der Test darf eine vorhandene oder unbekannte Proxy-Einstellung nicht überschreiben. Ein bestätigter lokaler Proxy gilt ausschließlich für Clients, die diesen Proxy nutzen. Nach dem Test den eigenen Proxy zurücksetzen. Falls das nicht bestätigt wird, TV-Netzwerkeinstellungen kontrollieren.
4. App-Tunnel-RX/TX und die separaten Proxy-Nutzdaten vergleichen. Der frühere Test mit null Proxy-Nutzdaten war **kein** Netflix-Video im Tunnel. Für einen Gerätetest ohne diese B2B-Schnittstelle gilt die [Gateway-Anleitung](docs/TV-WIDE-GATEWAY.md).

## 9. Nächste Schritte für Claude (falls weitergebaut wird)
1. Rückmeldung von Tarik einsammeln: Lässt sich `dist/WireGuardTV.wgt` mit Apps2Samsung (Partner-Signierung) installieren? Startet `wgtizen001.WGService`? Öffnet der QR-Code `companion.html` am Handy? Klappt der Handshake mit der echten FRITZ!Box und liefert `Heim-IP prüfen` Tariks Heim-IP?
2. Bei Problemen auf Tizen 5 (Node 4.4.3): Fehlermeldung aus `badge`/`toast` bzw. `sdb dlog` prüfen (`wg.js`, `index.js`, `config.xml`).
3. Bei Bedarf Performance/Komfort ausbauen: `daemon/` (Go) + `tizen-net/` (.NET `.tpk`) als Turbo-Variante oder ein `companion.html`-Kamerascanner für den FRITZ!Box-QR-Code.
4. Nach Änderungen die UI-Regressionsprüfung (`node scripts/test_tv_routing.js`), die Diagnoseprüfung (`node scripts/test_proxy_diag.js`), die Integrationstests (`node scripts/test_e2e.js`) und den Paketbau (`python3 scripts/build_wgt.py`) ausführen. Die UI-Prüfung mit simulierten TV-APIs ersetzt keinen Test auf einem realen Fernseher.
