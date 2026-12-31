# Optionaler Lesetest für einen separaten Linux-TV-Gateway

Nur für einen **bereits eingerichteten, gerouteten** Linux-Gateway am TV-Standort. Nicht auf dem Fernseher ausführen. Das Programm richtet weder ein VPN noch Forwarding, NAT, DNS oder eine Ausfallsperre ein. Es liest einzelne Netzwerkschnittstellen, den Forwarding-Schalter und zwei gezielte Kernel-Routenabfragen; es sendet keine Testpakete. Erforderlich: Python 3 und iproute2 mit JSON-Ausgabe. Weder Root-Rechte noch WireGuard-Schlüssel werden angefordert.

Eingabe beim Aufruf `python3 scripts/check_gateway_routes.py` als JSON auf der Standardeingabe, anschließend EOF. Nur lokal ausführen. **Kein WireGuard-Profil eingeben.** Beispiel mit reinen Dokumentationsadressen, vor dem Test durch tatsächliche Werte ersetzen:

```json
{"tv_if":"br-tv","wg_if":"wg-tv","tv_ip":"192.0.2.10","test_ip":"198.51.100.10","peer_ip":"2001:db8::100"}
```

- `tv_ip`: Clientadresse des Fernsehers am privaten TV-Segment. `test_ip`: tatsächliche externe Zieladresse eines eigenen gewöhnlichen Testdownloads, gleiche IP-Familie wie der Client. `peer_ip`: tatsächliche Transportadresse des VPN-Endpunkts. Bei gerichteter Policy-Routing-Konfiguration können die tatsächlich verwendeten Numerikwerte `tv_mark` und `peer_mark` mitgegeben werden. Ein nicht bekannter Mark darf nicht geraten werden.
- `selected_vpn_interface` zeigt nur, welche Route die Kernel-Abfrage unter den angegebenen Annahmen auswählt. Firewall, NAT, WireGuard-Peer/AllowedIPs, DNS, Netfilter-Marks, IPv6-Adresswahl, Bridges und Hardware-Offload beeinflussen den tatsächlichen Verkehr. Kein Ergebnis attestiert Netflix-, Leak- oder Ausfallschutz. `unknown` bedeutet etwa fehlende Daten, Berechtigung oder nicht unterstütztes Werkzeug, nicht „geschützt“.
- In einer **anderen** Umgebung bei geschlossener WGT und ausschließlich dem TV am Gateway: frische, bekannte Testdatei laden und separate Gateway-Peer-Zähler vergleichen. Beide IP-Familien und DNS testen. Einen kontrollierten Tunnelausfall nur auf dem dedizierten TV-Netz testen: neue Internetanfragen müssen fehlschlagen statt ans WAN auszuweichen. Bestehende Haushaltsverbindungen nicht unterbrechen.
- Sind Fernseher und VPN-Endpunkt im **gleichen Heimnetz**, sind identische öffentliche Ausgangsadressen zu erwarten. Eine gleiche IP vor/nach VPN ist hier kein Nachweis. Das Tool löst auf dem Samsung-TV keinen Systemtunnel aus.

Tests (synthetische Eingaben, keine echten Netzwerkeinstellungen): `python3 -B -m unittest discover -s scripts/tests -p 'test_gateway_routes.py'`.
