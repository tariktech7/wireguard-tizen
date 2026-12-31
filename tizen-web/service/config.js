/*
 * FRITZ!Box / Standard WireGuard .conf Parser (ES5 / Node 4.4+ compatible)
 */
"use strict";

var wgCrypto = require("./crypto");

function splitCSV(val) {
  var parts = val.split(",");
  var out = [];
  for (var i = 0; i < parts.length; i++) {
    var t = parts[i].trim();
    if (t) out.push(t);
  }
  return out;
}

function isIPv4(s) {
  var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return false;
  for (var i = 1; i <= 4; i++) {
    var n = parseInt(m[i], 10);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function decodeKey32(b64, label) {
  var clean = (b64 || "").trim();
  if (!clean) throw new Error(label + " fehlt.");
  var buf = wgCrypto.bufFrom(clean, "base64");
  if (buf.length !== 32) {
    throw new Error(label + " muss genau 32 Bytes (Base64) lang sein.");
  }
  return buf;
}

function parseEndpoint(ep) {
  var s = (ep || "").trim();
  if (!s) throw new Error("Endpoint fehlt im Abschnitt [Peer].");
  var host, portStr;
  if (s.charAt(0) === "[") {
    var close = s.indexOf("]:");
    if (close < 0) throw new Error("Ungültiger IPv6-Endpoint: " + s);
    host = s.slice(1, close);
    portStr = s.slice(close + 2);
  } else {
    var idx = s.lastIndexOf(":");
    if (idx < 0) throw new Error("Endpoint muss Host:Port sein: " + s);
    host = s.slice(0, idx).trim();
    portStr = s.slice(idx + 1).trim();
  }
  var port = parseInt(portStr, 10);
  if (!host || isNaN(port) || port < 1 || port > 65535) {
    throw new Error("Ungültiger Endpoint/Port: " + s);
  }
  return { host: host, port: port, raw: s };
}

function parseWGConfig(rawText) {
  if (typeof rawText !== "string" || !rawText.trim()) {
    throw new Error("Leere WireGuard-Konfiguration.");
  }

  var cfg = {
    privateKey: null,
    privateKeyB64: "",
    addresses: [],
    ipv4: "",
    dns: [],
    mtu: 1420,
    publicKey: null,
    publicKeyB64: "",
    presharedKey: null,
    allowedIPs: [],
    endpoint: null,
    persistentKeepalive: 25
  };

  var lines = rawText.replace(/\r\n/g, "\n").split("\n");
  var section = "";

  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].trim();
    if (!line || line.charAt(0) === "#" || line.charAt(0) === ";") continue;

    if (line.charAt(0) === "[" && line.charAt(line.length - 1) === "]") {
      section = line.slice(1, line.length - 1).trim().toLowerCase();
      if (section !== "interface" && section !== "peer") {
        throw new Error("Zeile " + (i + 1) + ": Unbekannter Abschnitt [" + section + "]");
      }
      continue;
    }

    var eq = line.indexOf("=");
    if (eq < 0) {
      throw new Error("Zeile " + (i + 1) + ": Erwartetes 'Schlüssel = Wert'-Format");
    }
    var key = line.slice(0, eq).trim().toLowerCase();
    var val = line.slice(eq + 1).trim();

    if (section === "interface") {
      if (key === "privatekey") {
        cfg.privateKeyB64 = val;
        cfg.privateKey = decodeKey32(val, "PrivateKey");
      } else if (key === "address") {
        var addrs = splitCSV(val);
        for (var a = 0; a < addrs.length; a++) {
          cfg.addresses.push(addrs[a]);
          var ipOnly = addrs[a].split("/")[0].trim();
          if (!cfg.ipv4 && isIPv4(ipOnly)) cfg.ipv4 = ipOnly;
        }
      } else if (key === "dns") {
        var dnsList = splitCSV(val);
        for (var d = 0; d < dnsList.length; d++) {
          // FRITZ!Box setzt oft "DNS = 192.168.178.1, fritz.box" -> nur IPv4 merken
          if (isIPv4(dnsList[d])) cfg.dns.push(dnsList[d]);
        }
      } else if (key === "mtu") {
        var mtu = parseInt(val, 10);
        if (isNaN(mtu) || mtu < 576 || mtu > 1500) {
          throw new Error("Zeile " + (i + 1) + ": Ungültige MTU " + val);
        }
        cfg.mtu = mtu;
      }
    } else if (section === "peer") {
      if (key === "publickey") {
        cfg.publicKeyB64 = val;
        cfg.publicKey = decodeKey32(val, "PublicKey");
      } else if (key === "presharedkey") {
        if (val) cfg.presharedKey = decodeKey32(val, "PresharedKey");
      } else if (key === "allowedips") {
        var aips = splitCSV(val);
        for (var p = 0; p < aips.length; p++) cfg.allowedIPs.push(aips[p]);
      } else if (key === "endpoint") {
        cfg.endpoint = parseEndpoint(val);
      } else if (key === "persistentkeepalive") {
        var ka = parseInt(val, 10);
        if (isNaN(ka) || ka < 0 || ka > 65535) {
          throw new Error("Zeile " + (i + 1) + ": Ungültiger PersistentKeepalive " + val);
        }
        cfg.persistentKeepalive = ka;
      }
    } else {
      throw new Error("Zeile " + (i + 1) + ": Eintrag außerhalb eines Abschnitts.");
    }
  }

  if (!cfg.privateKey) throw new Error("PrivateKey fehlt im Abschnitt [Interface].");
  if (!cfg.ipv4) throw new Error("Es wird eine IPv4-Adresse in Address= benötigt.");
  if (!cfg.publicKey) throw new Error("PublicKey fehlt im Abschnitt [Peer].");
  if (!cfg.endpoint) throw new Error("Endpoint fehlt im Abschnitt [Peer].");
  if (!cfg.dns.length) cfg.dns.push("1.1.1.1");
  if (!cfg.allowedIPs.length) cfg.allowedIPs.push("0.0.0.0/0");
  if (!cfg.presharedKey) cfg.presharedKey = wgCrypto.bufAlloc(32);

  return cfg;
}

module.exports = {
  parseWGConfig: parseWGConfig,
  isIPv4: isIPv4
};
