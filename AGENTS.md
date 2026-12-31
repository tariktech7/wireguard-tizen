# Projektregeln: WireGuard Tizen

Dieses Projekt entwickelt eine private Sideloading-Lösung für **WireGuard auf Samsung Smart TVs (Tizen 5 und neuer)**, um den Fernseher unterwegs (z. B. bei den Schwiegereltern) mit einer heimischen **FRITZ!Box (WireGuard)** zu verbinden.

## Verbindliche Rahmenbedingungen
- **Kein Store-Release**: Ausschließlich für den privaten Einsatz per Sideloading (Developer Mode / `sdb` / TizenBrew-Umfeld).
- **Ehrliche Architektur**: Tizen OS erlaubt Drittanbieter-Apps **keinen** Zugriff auf `/dev/net/tun`, kein `NET_ADMIN` und kein Android-ähnliches `VpnService`.
  - Echter WireGuard-Tunnel läuft im **Userspace** (`wireguard-go` + `gVisor netstack`) als Go-Binary (`daemon/`).
  - Bereitgestellt wird ein lokaler **HTTP/HTTPS-Proxy (`127.0.0.1:8080`)** und **SOCKS5-Proxy (`127.0.0.1:1080`)**.
  - `tizen-web/` versucht optional über `webapis.network.setProxyserverInfo` (Public-Privilege `network.public`) den TV-Systemproxy umzuleiten.
  - Eine reine `.wgt`-Web-App kann **kein** natives Go-Binary starten; dafür braucht es den `.tpk`-Wrapper (`tizen-net/`), analog zu `tailscale/tailscale-tizen`.
- **Keine Geheimnisse in Git**: Echte `.conf`-Dateien, Private Keys, Preshared Keys und TV-DUIDs gehören niemals ins Repo.
- **Sprache**: Deutsch mit Tarik; Code, Bezeichner und Protokoll-APIs technisch sauber auf Englisch.
