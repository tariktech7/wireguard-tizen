/*
 * Local HTTP/HTTPS (CONNECT) Proxy and SOCKS5 Proxy backed by WireGuard NetStack
 * Strict ES5 / Node.js v4.4.3 compatible.
 * Includes live telemetry counters to verify whether TV apps actually route through the proxy.
 */
"use strict";

var http = require("http");
var net = require("net");
var urlMod = require("url");
var c = require("./crypto");

function createStats() {
  return {
    httpHits: 0,
    connectHits: 0,
    socksHits: 0,
    errors: 0,
    // Bytes crossing the local proxy stream boundary, since service start.
    bytesRelayed: 0,
    bytesUp: 0,
    bytesDown: 0,
    lastTarget: "",
    lastError: ""
  };
}

// Incoming proxy handshakes and locally generated error replies are excluded.
// HTTP is observed at the origin-facing boundary after request header rewriting.
function countUp(stats, n) {
  stats.bytesUp += n;
  stats.bytesRelayed += n;
}

function countDown(stats, n) {
  stats.bytesDown += n;
  stats.bytesRelayed += n;
}

function splitHostPort(authority, defaultPort) {
  var s = (authority || "").trim();
  if (s.charAt(0) === "[") {
    var end = s.indexOf("]:");
    if (end >= 0) return { host: s.slice(1, end), port: parseInt(s.slice(end + 2), 10) };
    return { host: s.slice(1, s.length - 1), port: defaultPort };
  }
  var idx = s.lastIndexOf(":");
  if (idx < 0) return { host: s, port: defaultPort };
  return {
    host: s.slice(0, idx),
    port: parseInt(s.slice(idx + 1), 10) || defaultPort
  };
}

function createHTTPProxy(netstack, stats) {
  stats = stats || createStats();

  var server = http.createServer(function (req, res) {
    stats.httpHits += 1;
    var parsed = urlMod.parse(req.url);
    var host = parsed.hostname;
    var port = parseInt(parsed.port, 10) || 80;
    stats.lastTarget = (host || "?") + ":" + port;

    if (!host) {
      stats.errors += 1;
      stats.lastError = "Ungültige Proxy-Anfrage";
      res.writeHead(400);
      res.end("Ungültige Proxy-Anfrage");
      return;
    }

    netstack.connectTCP(host, port, function (err, upstream) {
      if (err) {
        stats.errors += 1;
        stats.lastError = err.message;
        res.writeHead(502);
        res.end("WireGuard-Tunnel nicht erreichbar: " + err.message);
        return;
      }

      var reqPath = parsed.path || "/";
      var rawReq = req.method + " " + reqPath + " HTTP/1.1\r\n";
      var hasHost = false;
      for (var k in req.headers) {
        if (!req.headers.hasOwnProperty(k)) continue;
        var kl = k.toLowerCase();
        if (kl === "proxy-connection") continue;
        if (kl === "host") hasHost = true;
        rawReq += k + ": " + req.headers[k] + "\r\n";
      }
      if (!hasHost) rawReq += "Host: " + (parsed.host || host) + "\r\n";
      rawReq += "Connection: close\r\n\r\n";

      upstream.write(rawReq);
      countUp(stats, Buffer.byteLength(rawReq, "utf8"));
      var rawRes = res.socket || res.connection;
      if (rawRes) {
        req.on("data", function (ch) { countUp(stats, ch.length); });
        upstream.on("data", function (ch) { countDown(stats, ch.length); });
        req.pipe(upstream);
        upstream.pipe(rawRes);
        upstream.on("end", function () {
          try { rawRes.end(); } catch (e) {}
        });
        upstream.on("error", function (upErr) {
          stats.errors += 1;
          stats.lastError = upErr.message;
          try { rawRes.destroy(); } catch (e) {}
        });
        rawRes.on("error", function () {
          upstream.destroy();
        });
      } else {
        upstream.destroy();
      }
    });
  });

  server.on("connect", function (req, clientSocket, head) {
    stats.connectHits += 1;
    var hp = splitHostPort(req.url, 443);
    stats.lastTarget = hp.host + ":" + hp.port;

    netstack.connectTCP(hp.host, hp.port, function (err, upstream) {
      if (err) {
        stats.errors += 1;
        stats.lastError = hp.host + ": " + err.message;
        try {
          clientSocket.write("HTTP/1.1 502 Bad Gateway\r\n\r\n" + err.message);
          clientSocket.end();
        } catch (e) {}
        return;
      }
      try {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      } catch (e) {
        upstream.destroy();
        return;
      }
      if (head && head.length > 0) {
        upstream.write(head);
        countUp(stats, head.length);
      }
      clientSocket.on("data", function (ch) { countUp(stats, ch.length); });
      upstream.on("data", function (ch) { countDown(stats, ch.length); });
      clientSocket.pipe(upstream);
      upstream.pipe(clientSocket);

      clientSocket.on("error", function () { upstream.destroy(); });
      upstream.on("error", function (upErr) {
        stats.errors += 1;
        stats.lastError = upErr.message;
        try { clientSocket.destroy(); } catch (e) {}
      });
      clientSocket.on("close", function () { upstream.destroy(); });
    });
  });

  return server;
}

function createSOCKS5Proxy(netstack, stats) {
  stats = stats || createStats();

  return net.createServer(function (client) {
    stats.socksHits += 1;
    var stage = 0;
    var buf = c.bufAlloc(0);
    var upstream = null;

    function onData(chunk) {
      if (stage === 2) return;
      buf = c.bufConcat([buf, chunk]);

      if (stage === 0) {
        if (buf.length < 2) return;
        var nmethods = buf[1];
        if (buf.length < 2 + nmethods) return;
        if (buf[0] !== 0x05) { client.destroy(); return; }
        buf = buf.slice(2 + nmethods);
        stage = 1;
        client.write(c.bufFrom([0x05, 0x00]));
      }

      if (stage === 1) {
        if (buf.length < 4) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x01) {
          client.end(c.bufFrom([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          return;
        }
        var atyp = buf[3];
        var host = "";
        var pos = 4;
        if (atyp === 0x01) {
          if (buf.length < pos + 4 + 2) return;
          host = buf[pos] + "." + buf[pos + 1] + "." + buf[pos + 2] + "." + buf[pos + 3];
          pos += 4;
        } else if (atyp === 0x03) {
          if (buf.length < pos + 1) return;
          var dlen = buf[pos];
          if (buf.length < pos + 1 + dlen + 2) return;
          host = buf.slice(pos + 1, pos + 1 + dlen).toString("ascii");
          pos += 1 + dlen;
        } else {
          stats.errors += 1;
          stats.lastError = "SOCKS5 IPv6-Ziel noch nicht unterstützt";
          client.end(c.bufFrom([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          return;
        }
        var port = buf.readUInt16BE(pos);
        var leftover = buf.slice(pos + 2);
        stats.lastTarget = host + ":" + port;
        stage = 2;
        client.removeListener("data", onData);

        netstack.connectTCP(host, port, function (err, up) {
          if (err) {
            stats.errors += 1;
            stats.lastError = err.message;
            try { client.end(c.bufFrom([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch (e) {}
            return;
          }
          upstream = up;
          client.write(c.bufFrom([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          if (leftover.length > 0) {
            upstream.write(leftover);
            countUp(stats, leftover.length);
          }
          client.on("data", function (ch) { countUp(stats, ch.length); });
          upstream.on("data", function (ch) { countDown(stats, ch.length); });
          client.pipe(upstream);
          upstream.pipe(client);
          upstream.on("error", function () { try { client.destroy(); } catch (e) {} });
        });
      }
    }

    client.on("data", onData);
    client.on("error", function () { if (upstream) upstream.destroy(); });
    client.on("close", function () { if (upstream) upstream.destroy(); });
  });
}

module.exports = {
  createStats: createStats,
  createHTTPProxy: createHTTPProxy,
  createSOCKS5Proxy: createSOCKS5Proxy
};
