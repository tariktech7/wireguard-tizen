# Den ganzen Fernseher über WireGuard verbinden

**Der Fernseher muss das VPN-Gateway als Internetzugang verwenden.** Dann laufen auch vorinstallierte Apps darüber, ohne die WireGuard-TV-App zu öffnen. Das gilt unabhängig von der TV-Marke, solange der Fernseher mit dem vorgesehenen WLAN oder LAN verbunden werden kann. Die WGT allein schaltet diese Route nicht ein.

| Ausgangslage | Was zu tun ist |
|---|---|
| TV bereits direkt im LAN/WLAN der heimischen FRITZ!Box | Für den Internetzugang **über diesen Anschluss** ist kein VPN nötig. Eine identische öffentliche IPv4 mit und ohne WGT beweist hier nichts. |
| TV an einem anderen Anschluss | Am TV-Standort ein Gateway als WireGuard-Client der heimischen FRITZ!Box einrichten. Nur den TV darüber verbinden. |
| Nur eine App soll einen expliziten Proxy nutzen | Der lokale Proxy der WGT kann mit entsprechend konfigurierten Clients arbeiten. Das macht ihn nicht zum Gateway der anderen TV-Apps. |

Der [frühere Hardwaretest](../UEBERGABE.md#8-endgültiger-live-hardware-befund-31122026-v112-build-4--v120-build-5) zeigte einen aufgebauten Tunnel, aber keine einzige Proxy-Verbindung während der Netflix-Wiedergabe. Samsung führt die verwendeten [Proxy-Methoden](https://developer.samsung.com/smarttv/develop/api-references/samsung-product-api-references/network-api.html?device=signage) als B2B-Funktion. Ein Handshake oder der erfolgreiche IP-Test **der App** ist kein Nachweis für TV-weites Routing.

## Einrichten

```text
Fernseher → eigenes TV-WLAN/LAN → WireGuard-Gateway → Tunnel → Heim-FRITZ!Box → Internet
```

1. **Gateway wählen.** Zuerst prüfen, ob der vorhandene Router am TV-Standort einen WireGuard-Client mit Internet-Volltunnel und einer auf den TV begrenzten Ausfallsperre unterstützt. Die bloße Aufschrift „WireGuard“ oder „VPN-Server“ genügt nicht. Funktionen sind modell- und firmwareabhängig. Andernfalls ein separates, geroutetes Gateway mit eigenem WLAN oder LAN-Port verwenden, keinen reinen Repeater. Kein anderes Haushaltsgerät muss seinen Internetweg ändern. [FRITZ!Box-Clientbetrieb, Beispiel 7590](https://fritz.com/apps/knowledge-base/FRITZ-Box-7590/3737_fritz-box-als-vpn-client-wireguard-mit-anderem-fritz-netzwerk-verbinden) · [Beispiel für VPN-Routingregeln](https://docs.gl-inet.com/router/en/4/interface_guide/vpn_dashboard/)
2. **Eigenes Profil für das Gateway anlegen.** Nicht gleichzeitig die Konfiguration der WGT verwenden. Nur lokal auf das Gateway übertragen; keine Schlüssel, Profile, QR-Codes oder Router-Backups an Dritte senden oder in Git ablegen. Verschiedene Netze für den TV-Abschnitt und das Heimnetz verwenden.
3. **Internetverkehr statt nur Heimnetz routen.** Der TV nutzt ausschließlich das TV-Segment (kein zweites Kabel oder anderes WLAN). Für dessen Internetverkehr die Standardroute durch WireGuard wählen, unabhängig von Zielport oder Protokoll; DNS ebenfalls über den Tunnel führen. Ein lediglich erreichbarer Heimserver bestätigt noch keinen Internet-Volltunnel.
4. **Direkten Rückfall sperren.** Gerätetyp oder SSID allein ist keine Ausfallsperre. Für das TV-Segment nur Weiterleitung ins VPN erlauben, keine ersatzweise Weiterleitung ins normale Internet. IPv6 des TVs ebenfalls tunneln oder, falls die Gegenseite kein Internet über inneres IPv6 unterstützt, direktes IPv6 auf **diesem Segment** sperren. Davon unabhängig benötigt das Gateway für einen nur per IPv6 erreichbaren Heim-Endpunkt eine funktionierende **äußere** IPv6-Verbindung. Nicht pauschal IPv6 am Anschluss abschalten. [FRITZ! zu IPv6 über VPN](https://fritz.com/apps/knowledge-base/FRITZ-Box-7590/3732_Ubertragt-die-FRITZ-Box-IPv6-Netzwerkverkehr-uber-VPN/)

**Windows als vorläufiger Testzugang:** Wenn sich der verbundene WireGuard-Adapter als Internetquelle des eigenen TV-Hotspots bzw. der Internetfreigabe auswählen lässt, kann ein Laptop die Gateway-Rolle zum Test übernehmen. Nicht stattdessen den physischen Internetadapter freigeben. Ein laufender Hotspot oder ein Kill-Switch für den Laptop beweist noch keine Ausfallsperre für weitergeleiteten Verkehr. Wenn der Adapter nicht wählbar ist oder der folgende Abbruchtest fehlschlägt, diese Variante nicht als TV-weites VPN verwenden. [Microsoft: Mobilen Hotspot einrichten](https://support.microsoft.com/de-de/windows/experience/connectivity-networking/use-your-windows-device-as-a-mobile-hotspot)

## Abnehmen: tatsächlichen Netzwerkweg prüfen

- **Messung isolieren:** WGT-Tunnel trennen, WGT schließen. Der TV ist das einzige Gerät am Testzugang. RX/TX des **eigenen Gateway-Peers** notieren, zunächst ohne Nutzung; die App-Zähler werden nicht benötigt.
- **Definierte Datenmenge:** Im TV-Browser eine frische, nicht zwischengespeicherte Testdatei bekannter Größe von einem erlaubten HTTPS-Server **im Internet** vollständig abrufen, etwa 16 MiB (16.777.216 Byte). Der Empfangszähler dieses Gateway-Peers bzw. der Sendezähler seines Gegenübers muss grob um die Nutzlast wachsen; Protokolloverhead ist normal. Nur einige KB reichen nicht. Eine separat gestartete, gewöhnliche Wiedergabe in der vorinstallierten App sollte ebenfalls deutlich am selben Peer sichtbar sein.
- **DNS und beide IP-Familien:** Mit einem neuen Hostnamen sowie getrennten IPv4-/IPv6-Testzielen prüfen. IPv6 muss wie vorgesehen über den Tunnel funktionieren oder kontrolliert scheitern, nicht direkt ausweichen. Ein erreichter öffentlicher Testserver kann den erwarteten Heim-Ausgang bestätigen; im selben Heimnetz beweist die öffentliche IPv4 allein den Weg nicht. Für einen realistischen Außentest einen zweiten, geeigneten Internetanschluss verwenden.
- **Ausfall provozieren:** Nur den Testtunnel trennen, den physischen Uplink verbunden lassen. Frische TV-Anfragen müssen jetzt fehlschlagen. Andere Haushaltsgeräte müssen unverändert funktionieren. Nach Wiederverbindung muss der TV wieder ins Internet kommen; nach einem Gateway-Neustart wiederholen. Kein bereits gepuffertes Video als Ausfalltest verwenden.

Die Prüfung bestätigt den Netzwerkweg unter den getesteten Bedingungen. Sie bestätigt weder einen Netflix-Kontostatus noch einen Haushaltswechsel und ersetzt keinen Test des verwendeten Routers und seiner Firmware.

**Bereits eingerichteter Linux-Gateway?** Der [optionale lokale Route-Lesetest](../scripts/GATEWAY-PREFLIGHT.md) zeigt Routingentscheidungen für angegebene Testadressen, ohne Einstellungen zu ändern. Er ersetzt weder die Übertragung noch den Ausfalltest.
