# WireGuard TV (`wireguard-tizen`)

Pure-JavaScript WireGuard userspace companion app (`.wgt`) for Samsung Tizen 5+ Smart TVs with QR-code setup from a phone, IPv4/IPv6 endpoint support and signed GitHub auto-updates.

> [!NOTE]
> This is a development source repository. There are no public GitHub Releases yet, and the app must be signed with a Samsung Partner certificate to run its background web service.

## What is inside

| Folder | Content |
| --- | --- |
| `tizen-web/` | Samsung Tizen 5+ web app (ES5 / Chromium 63) and `<tizen:service>` background service (`wgtizen001.WGService`, Node.js 4.4+) |
| `scripts/` | E2E test suite (`test_e2e.js`), `.wgt` packager (`build_wgt.py`) and ECDSA update signing/publishing scripts |
| `daemon/` | Optional Go daemon prototype (cross-compiled via `.github/workflows/build.yml`) |
| `tizen-net/` | Optional .NET `.tpk` prototype |

The web service implements WireGuard (`Noise_IKpsk2`), pure-JS X25519/BLAKE2s/ChaCha20-Poly1305, a minimal userspace IPv4/UDP-DNS/TCP stack, local HTTP/SOCKS5 proxies and a mobile setup page reached via QR code. It supports FRITZ!Box `.conf` imports over both IPv4 and IPv6 (DS-Lite) endpoints.

## Proven platform limitation on consumer Samsung TVs

Live hardware testing (v1.2.0, build 5, 2026-12-31) showed that:

- Installing the `.wgt`, starting `wgtizen001.WGService`, scanning the QR code, importing a `.conf` and completing a WireGuard handshake over IPv6 all work on a Samsung TV.
- Signed over-the-air updates from the `tizen-updates` branch work directly on the TV.
- However, consumer Samsung TVs reject `webapis.network.setProxyserverInfo` and `getProxyserverInfo` with `"signage apis not supported"`. Because Tizen also offers no `/dev/net/tun` or `VpnService`, no third-party Tizen app can route traffic from other apps (such as Netflix) through WireGuard.

For system-wide VPN routing on a consumer Samsung TV, use an external router (for example a travel router running WireGuard), a shared hotspot, or an external streaming device with a native WireGuard app.

## Test and package

```bash
node scripts/test_e2e.js
python scripts/build_wgt.py
```

`build_wgt.py` outputs an unsigned `dist/WireGuardTV.wgt` and excludes local profiles, `.conf` files and keys.

## Updates

Installed `v1.1.0+` packages verify ECDSA P-256 signed update bundles using the public key in `tizen-web/service/update-key.pem`. The private signing key is never stored in this repository.
