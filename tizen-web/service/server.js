/*
 * WireGuard TV — Service Runtime (strict ES5 / Node.js v4.4.3+)
 * Loaded by service/index.js bootloader (either packaged or from verified GitHub auto-update).
 */
"use strict";

var http = require("http");
var https = require("https");
var fs = require("fs");
var os = require("os");
var path = require("path");
var urlMod = require("url");
var c = require("./crypto");
var configMod = require("./config");
var wgMod = require("./wg");
var netstackMod = require("./netstack");
var proxyMod = require("./proxy");

var API_PORT = parseInt(process.env.WG_API_PORT || "8787", 10);
var HTTP_PROXY_PORT = parseInt(process.env.WG_HTTP_PROXY_PORT || "8080", 10);
var SOCKS_PROXY_PORT = parseInt(process.env.WG_SOCKS_PROXY_PORT || "1080", 10);
var CHECK_IP_URL = process.env.WG_CHECK_IP_URL || "http://api.ipify.org/?format=json";

var bridge = null;
var dataDir = __dirname;
var started = false;
var apiServer = null;
var httpProxyServer = null;
var socksProxyServer = null;
var wgClient = null;
var netstack = null;
var proxyStats = proxyMod.createStats();
// Public freshness metadata, independent of pairing credentials or profile names.
var trafficServiceEpoch = "";
var trafficGeneration = 0;
var proxyDiag = safeProxyDiag(null);
var setupToken = "";
var profiles = [];
var activeId = "";
var autoTimer = null;
var proxyResetPending = false;
var companionHtmlCache = "";

// Older signed UIs post opaque Samsung readbacks and exception strings. Keep
// the legacy response shape, but never retain data that could contain credentials.
function safeProxyDiag(body) {
  var d = { available: null, methodTried: "", before: null, after: null, error: "" };
  if (!body) return d;
  var results = ["tunnel-unavailable", "not-changed", "not-confirmed", "local-confirmed", "empty"];
  if (results.indexOf(body.result) !== -1) return { result: body.result };
  if (typeof body.available === "boolean") {
    d.available = body.available;
    d.methodTried = body.available ? "setProxyserverInfo" : "none";
  }
  if (body.error === "API missing" || body.error === "signage apis not supported") {
    d.error = body.error;
  } else if (body.error) {
    d.error = "proxy-operation-failed";
  }
  return d;
}

function ensureDir(dir) {
  if (fs.existsSync(dir)) return;
  var parent = path.dirname(dir);
  if (parent && parent !== dir) ensureDir(parent);
  fs.mkdirSync(dir);
}

function profilesFile() {
  return path.join(dataDir, "wg-profiles.json");
}

function loadProfiles() {
  try {
    var raw = fs.readFileSync(profilesFile(), "utf8");
    var parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) profiles = parsed;
  } catch (e) {
    profiles = [];
  }
}

function saveProfiles() {
  ensureDir(dataDir);
  fs.writeFileSync(profilesFile(), JSON.stringify(profiles, null, 2), { mode: parseInt("600", 8) });
}

function loadCompanionHtml() {
  if (companionHtmlCache) return companionHtmlCache;
  try {
    var cp = (bridge && bridge.getCompanionPath) ? bridge.getCompanionPath() : path.join(__dirname, "companion.html");
    companionHtmlCache = fs.readFileSync(cp, "utf8");
  } catch (e) {
    companionHtmlCache = "<!doctype html><html><body><h1>companion.html nicht gefunden</h1></body></html>";
  }
  return companionHtmlCache;
}

function detectLocalIP() {
  var fallback = "127.0.0.1";
  var ifaces;
  // Restricted runtimes may deny enumeration; a status poll must not kill the service.
  try { ifaces = os.networkInterfaces(); } catch (e) { return fallback; }
  for (var name in ifaces) {
    if (!ifaces.hasOwnProperty(name)) continue;
    var addrs = ifaces[name] || [];
    for (var i = 0; i < addrs.length; i++) {
      var a = addrs[i];
      if (!a || a.internal) continue;
      if (a.family === "IPv4" || a.family === 4) {
        if (/^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a.address)) {
          return a.address;
        }
        fallback = a.address;
      }
    }
  }
  return fallback;
}

function toPublicProfile(p) {
  return {
    id: p.id,
    name: p.name,
    endpoint: p.endpoint,
    addresses: p.addresses,
    createdAt: p.createdAt
  };
}

function listPublicProfiles() {
  var out = [];
  for (var i = 0; i < profiles.length; i++) out.push(toPublicProfile(profiles[i]));
  return out;
}

function findProfile(id) {
  for (var i = 0; i < profiles.length; i++) {
    if (profiles[i].id === id) return profiles[i];
  }
  return null;
}

function isLoopbackAddr(remoteAddr) {
  if (!remoteAddr) return false;
  return remoteAddr === "127.0.0.1" || remoteAddr === "::1" || remoteAddr === "::ffff:127.0.0.1";
}

function isAuthorized(req, parsedUrl) {
  if (isLoopbackAddr(req.socket && req.socket.remoteAddress)) return true;
  var tok = req.headers["x-setup-token"] || (parsedUrl.query && parsedUrl.query.token) || "";
  return Boolean(tok) && tok === setupToken;
}

function sendJSON(res, status, obj) {
  var body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, X-Setup-Token",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function readJsonBody(req, maxBytes, cb) {
  var chunks = [];
  var size = 0;
  var aborted = false;
  req.on("data", function (chunk) {
    if (aborted) return;
    size += chunk.length;
    if (size > maxBytes) {
      aborted = true;
      cb(new Error("Anfrage zu groß"));
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", function () {
    if (aborted) return;
    var text = c.bufConcat(chunks).toString("utf8");
    if (!text) { cb(null, {}); return; }
    try {
      cb(null, JSON.parse(text));
    } catch (e) {
      cb(new Error("Ungültiges JSON: " + e.message));
    }
  });
  req.on("error", function (err) {
    if (!aborted) { aborted = true; cb(err); }
  });
}

function cancelAutoDisconnect() {
  if (autoTimer) {
    clearTimeout(autoTimer);
    autoTimer = null;
  }
}

function disconnectTunnel() {
  cancelAutoDisconnect();
  if (netstack) netstack.reset();
  if (wgClient) wgClient.disconnect();
  activeId = "";
}

function connectProfile(prof, cb) {
  var cfg;
  try {
    cfg = configMod.parseWGConfig(prof.rawConf);
  } catch (e) {
    cb(e);
    return;
  }
  cancelAutoDisconnect();
  proxyResetPending = false;
  netstack.reset();
  netstack.configure(cfg);
  trafficGeneration += 1;
  activeId = prof.id;
  wgClient.connect(cfg, function (err) {
    if (err) {
      activeId = "";
      cb(err);
      return;
    }
    cb(null);
  });
}

function performTunnelIpCheck(cb) {
  if (!wgClient.session) {
    cb(new Error("WireGuard-Handshake noch nicht abgeschlossen."));
    return;
  }
  var parsed = urlMod.parse(CHECK_IP_URL);
  var isHttps = parsed.protocol === "https:";
  var host = parsed.hostname;
  var port = parseInt(parsed.port, 10) || (isHttps ? 443 : 80);
  var reqPath = parsed.path || "/";

  var finished = false;
  function done(err, ip) {
    if (finished) return;
    finished = true;
    cb(err, ip);
  }

  var timeout = setTimeout(function () {
    done(new Error("IP-Check Timeout im WireGuard-Tunnel."));
  }, 12000);

  netstack.connectTCP(host, port, function (err, wgSock) {
    if (err) {
      clearTimeout(timeout);
      done(err);
      return;
    }

    var opts = {
      hostname: host,
      port: port,
      path: reqPath,
      method: "GET",
      headers: { "Host": parsed.host || host, "Connection": "close" },
      createConnection: function () { return wgSock; }
    };

    var mod = isHttps ? https : http;
    var req = mod.request(opts, function (resp) {
      var chunks = [];
      resp.on("data", function (ch) { chunks.push(ch); });
      resp.on("end", function () {
        clearTimeout(timeout);
        var txt = c.bufConcat(chunks).toString("utf8").trim();
        try {
          var j = JSON.parse(txt);
          if (j && j.ip) { done(null, j.ip); return; }
        } catch (e) {}
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(txt)) {
          done(null, txt);
        } else {
          done(new Error("Unerwartete Antwort vom IP-Check-Dienst: " + txt.slice(0, 80)));
        }
      });
    });
    req.on("error", function (reqErr) {
      clearTimeout(timeout);
      done(reqErr);
    });
    req.end();
  });
}

function handleApiRequest(req, res) {
  var parsed = urlMod.parse(req.url, true);
  var pathname = parsed.pathname || "/";

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, X-Setup-Token",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS"
    });
    res.end();
    return;
  }

  if (pathname === "/" && req.method === "GET") {
    var qs = parsed.search || "";
    res.writeHead(302, { "Location": "/setup" + qs });
    res.end();
    return;
  }

  if (pathname === "/setup" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(loadCompanionHtml());
    return;
  }

  if (pathname === "/api/ui/bundle" && req.method === "GET") {
    var uiBundle = (bridge && bridge.getActiveUiBundle) ? bridge.getActiveUiBundle() : null;
    if (!uiBundle) {
      sendJSON(res, 204, {});
      return;
    }
    sendJSON(res, 200, uiBundle);
    return;
  }

  if (pathname === "/api/update/status" && req.method === "GET") {
    sendJSON(res, 200, bridge.getUpdateStatus());
    return;
  }

  if (pathname === "/api/update/check" && req.method === "POST") {
    if (!isAuthorized(req, parsed)) { sendJSON(res, 401, { error: "Nicht autorisiert" }); return; }
    bridge.checkForUpdates(function (err, st) {
      if (err) { sendJSON(res, 502, { error: err.message, status: st }); return; }
      sendJSON(res, 200, st);
    });
    return;
  }

  if (pathname === "/api/update/install" && req.method === "POST") {
    if (!isAuthorized(req, parsed)) { sendJSON(res, 401, { error: "Nicht autorisiert" }); return; }
    bridge.installAvailableUpdate(function (err, result) {
      if (err) { sendJSON(res, 400, { error: err.message }); return; }
      sendJSON(res, 200, result);
    });
    return;
  }

  if (pathname === "/api/status" && req.method === "GET") {
    var st = wgClient.getStatus();
    var upd = bridge.getUpdateStatus();
    var tvIp = detectLocalIP();
    sendJSON(res, 200, {
      state: st.state,
      activeId: activeId,
      endpoint: st.endpoint,
      peerIp: st.peerIp,
      peerFamily: st.peerFamily,
      tvHasIPv6: st.tvHasIPv6,
      lastError: st.lastError,
      trafficServiceEpoch: trafficServiceEpoch,
      trafficEpoch: trafficServiceEpoch + ":" + trafficGeneration,
      trafficSampleMs: Math.floor(process.uptime() * 1000),
      rxBytes: st.rxBytes,
      txBytes: st.txBytes,
      handshake: st.handshake,
      httpProxy: "127.0.0.1:" + HTTP_PROXY_PORT,
      socksProxy: "127.0.0.1:" + SOCKS_PROXY_PORT,
      proxyStats: proxyStats,
      proxyDiag: proxyDiag,
      tvIp: tvIp,
      setupUrl: "http://" + tvIp + ":" + API_PORT + "/setup?token=" + setupToken,
      setupToken: setupToken,
      profileCount: profiles.length,
      proxyResetPending: proxyResetPending,
      nodeVersion: process.version,
      version: upd.runningVersion,
      build: upd.runningBuild,
      fromUpdate: upd.fromUpdate,
      updateAvailable: upd.available
    });
    return;
  }

  if (pathname === "/api/profiles" && req.method === "GET") {
    sendJSON(res, 200, { profiles: listPublicProfiles() });
    return;
  }

  if (pathname === "/api/profiles" && req.method === "POST") {
    if (!isAuthorized(req, parsed)) {
      sendJSON(res, 401, { error: "Ungültiges Setup-Token. Bitte QR-Code am Fernseher erneut scannen." });
      return;
    }
    readJsonBody(req, 65536, function (err, body) {
      if (err) { sendJSON(res, 400, { error: err.message }); return; }
      var cfg;
      try {
        cfg = configMod.parseWGConfig(body.conf || "");
      } catch (parseErr) {
        sendJSON(res, 400, { error: parseErr.message });
        return;
      }
      var name = String(body.name || "").trim() || ("FRITZ!Box (" + cfg.endpoint.raw + ")");
      var prof = {
        id: c.randomBytes(4).toString("hex"),
        name: name,
        endpoint: cfg.endpoint.raw,
        addresses: cfg.addresses.join(", "),
        createdAt: new Date().toISOString(),
        rawConf: String(body.conf)
      };
      profiles.unshift(prof);
      try {
        saveProfiles();
      } catch (saveErr) {
        sendJSON(res, 500, { error: "Speichern fehlgeschlagen: " + saveErr.message });
        return;
      }

      if (body.activate) {
        connectProfile(prof, function (connErr) {
          if (connErr) {
            sendJSON(res, 200, {
              profile: toPublicProfile(prof),
              warning: "Gespeichert, aber Verbindung fehlgeschlagen: " + connErr.message
            });
            return;
          }
          sendJSON(res, 201, { profile: toPublicProfile(prof) });
        });
        return;
      }
      sendJSON(res, 201, { profile: toPublicProfile(prof) });
    });
    return;
  }

  if (pathname.indexOf("/api/profiles/") === 0) {
    if (!isAuthorized(req, parsed)) {
      sendJSON(res, 401, { error: "Nicht autorisiert" });
      return;
    }
    var rest = pathname.slice("/api/profiles/".length).split("/").filter(Boolean);
    if (!rest.length) { sendJSON(res, 404, { error: "Nicht gefunden" }); return; }
    var id = decodeURIComponent(rest[0]);

    if (rest.length === 2 && rest[1] === "activate" && req.method === "POST") {
      var target = findProfile(id);
      if (!target) { sendJSON(res, 404, { error: "Profil nicht gefunden" }); return; }
      // The Netflix shortcut must not reset a tunnel activated by another client
      // between the TV's status sample and this request. Manual switching is unchanged.
      if (parsed.query.ifIdle === "1") {
        var current = wgClient.getStatus().state;
        if (current !== "disconnected" && current !== "error") {
          sendJSON(res, 409, { error: "Eine Tunnelverbindung ist bereits aktiv oder wird aufgebaut." });
          return;
        }
      }
      connectProfile(target, function (connErr) {
        if (connErr) { sendJSON(res, 502, { error: connErr.message }); return; }
        sendJSON(res, 200, { ok: true, activeId: target.id });
      });
      return;
    }

    if (rest.length === 1 && req.method === "DELETE") {
      var idx = -1;
      for (var i = 0; i < profiles.length; i++) {
        if (profiles[i].id === id) { idx = i; break; }
      }
      if (idx < 0) { sendJSON(res, 404, { error: "Profil nicht gefunden" }); return; }
      profiles.splice(idx, 1);
      try { saveProfiles(); } catch (e) {}
      if (activeId === id) disconnectTunnel();
      sendJSON(res, 200, { ok: true });
      return;
    }
  }

  if (pathname === "/api/disconnect" && req.method === "POST") {
    if (!isAuthorized(req, parsed)) { sendJSON(res, 401, { error: "Nicht autorisiert" }); return; }
    disconnectTunnel();
    proxyResetPending = false;
    sendJSON(res, 200, { ok: true });
    return;
  }

  if (pathname === "/api/auto-disconnect" && req.method === "POST") {
    if (!isAuthorized(req, parsed)) { sendJSON(res, 401, { error: "Nicht autorisiert" }); return; }
    readJsonBody(req, 1024, function (err, body) {
      if (err) { sendJSON(res, 400, { error: err.message }); return; }
      var secs = parseInt(body.seconds, 10);
      if (isNaN(secs) || secs < 1 || secs > 600) secs = 90;
      cancelAutoDisconnect();
      autoTimer = setTimeout(function () {
        autoTimer = null;
        disconnectTunnel();
        proxyResetPending = true;
      }, secs * 1000);
      sendJSON(res, 200, { ok: true, disconnectInSeconds: secs });
    });
    return;
  }

  if (pathname === "/api/proxy-reset-ack" && req.method === "POST") {
    if (!isAuthorized(req, parsed)) { sendJSON(res, 401, { error: "Nicht autorisiert" }); return; }
    proxyResetPending = false;
    sendJSON(res, 200, { ok: true });
    return;
  }

  if (pathname === "/api/proxy-diag" && req.method === "POST") {
    if (!isAuthorized(req, parsed)) { sendJSON(res, 401, { error: "Nicht autorisiert" }); return; }
    readJsonBody(req, 4096, function (err, body) {
      if (err || !body || typeof body !== "object" || Array.isArray(body)) {
        sendJSON(res, 400, { error: "Ungültige Proxy-Diagnose" });
        return;
      }
      proxyDiag = safeProxyDiag(body);
      sendJSON(res, 200, { ok: true });
    });
    return;
  }

  if (pathname === "/api/check-ip" && req.method === "GET") {
    performTunnelIpCheck(function (err, ip) {
      if (err) { sendJSON(res, 502, { error: err.message }); return; }
      sendJSON(res, 200, { ip: ip });
    });
    return;
  }

  sendJSON(res, 404, { error: "Unbekannter Pfad" });
}

function start(apiBridge, onReady) {
  if (started) return;
  started = true;
  bridge = apiBridge;
  dataDir = bridge.getDataDir();
  trafficServiceEpoch = String(Date.now()) + "-" + String(trafficGeneration + 1);
  trafficGeneration += 1;
  wgClient = new wgMod.WireGuardClient();
  netstack = new netstackMod.NetStack(wgClient);
  proxyStats = proxyMod.createStats();
  proxyDiag = safeProxyDiag(null);
  setupToken = c.randomBytes(6).toString("hex");
  profiles = [];
  activeId = "";
  companionHtmlCache = "";
  loadProfiles();
  loadCompanionHtml();

  var readyCount = 0;
  function markBound() {
    readyCount += 1;
    if (readyCount === 3 && onReady) onReady();
  }

  apiServer = http.createServer(handleApiRequest);
  apiServer.listen(API_PORT, "0.0.0.0", function () {
    console.log("[WG-Service] Setup- & Status-API auf 0.0.0.0:" + API_PORT);
    markBound();
  });

  httpProxyServer = proxyMod.createHTTPProxy(netstack, proxyStats);
  httpProxyServer.listen(HTTP_PROXY_PORT, "127.0.0.1", function () {
    console.log("[WG-Service] HTTP/HTTPS-Proxy auf 127.0.0.1:" + HTTP_PROXY_PORT);
    markBound();
  });

  socksProxyServer = proxyMod.createSOCKS5Proxy(netstack, proxyStats);
  socksProxyServer.listen(SOCKS_PROXY_PORT, "127.0.0.1", function () {
    console.log("[WG-Service] SOCKS5-Proxy auf 127.0.0.1:" + SOCKS_PROXY_PORT);
    markBound();
  });
}

function stop() {
  started = false;
  disconnectTunnel();
  if (apiServer) { try { apiServer.close(); } catch (e) {} apiServer = null; }
  if (httpProxyServer) { try { httpProxyServer.close(); } catch (e) {} httpProxyServer = null; }
  if (socksProxyServer) { try { socksProxyServer.close(); } catch (e) {} socksProxyServer = null; }
}

module.exports = {
  start: start,
  stop: stop
};
