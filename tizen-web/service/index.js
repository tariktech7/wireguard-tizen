/*
 * WireGuard TV — Permanent Tizen Web Service Bootloader (strict ES5 / Node 4.4+)
 *
 * Security & Auto-Update Model (matches Dado Player Tizen update pattern):
 *   - Verifies ECDSA P-256 / SHA-256 signatures against embedded update-key.pem
 *   - Prefix: "WireGuard Tizen update v1\n" + payload JSON string
 *   - Loads verified <DATA_DIR>/live-service/server.js if newer build & matching compatibility
 *   - Automatic rollback: if updated server.js throws on start, marks build blocked
 *     and falls back cleanly to the packaged ./server.js inside the .wgt.
 */
"use strict";

var crypto = require("crypto");
var fs = require("fs");
var path = require("path");
var http = require("http");
var https = require("https");

var PACKAGED_VERSION = "1.2.0";
var PACKAGED_BUILD = 5;
var COMPATIBILITY = computeCompatibility();
var GITHUB_REPO = "tariktech7/wireguard-tizen";
var UPDATE_BRANCH = "tizen-updates";
var UPDATE_FILE = "wg-tizen-update.json";
var GITHUB_REF_API = "https://api.github.com/repos/" + GITHUB_REPO + "/git/refs/heads/" + UPDATE_BRANCH;
var UPDATE_URL = process.env.WG_UPDATE_URL ||
  "https://raw.githubusercontent.com/" + GITHUB_REPO + "/" + UPDATE_BRANCH + "/" + UPDATE_FILE;
var SIGNATURE_PREFIX = "WireGuard Tizen update v1\n";
var MAX_ENVELOPE_BYTES = 900000;
var ALLOWED_SERVICE_FILES = [
  "crypto.js", "config.js", "wg.js", "netstack.js", "proxy.js", "server.js", "companion.html"
];

var DATA_DIR = process.env.WG_DATA_DIR || resolveDataDir();
var LIVE_DIR = path.join(DATA_DIR, "live-service");
var STATE_FILE = path.join(DATA_DIR, "update-state.json");
var LIVE_UI_FILE = path.join(DATA_DIR, "live-ui.json");
var PUBLIC_KEY_PEM = readPublicKey();

var activeServer = null;
var activeMeta = {
  version: PACKAGED_VERSION,
  build: PACKAGED_BUILD,
  fromUpdate: false
};
var updateState = loadUpdateState();
var availableUpdate = null;
var lastCheckAt = 0;
var lastUpdateError = "";
var isChecking = false;
var isInstalling = false;
var autoCheckTimer = null;

function ensureDir(dir) {
  if (fs.existsSync(dir)) return;
  var parent = path.dirname(dir);
  if (parent && parent !== dir) ensureDir(parent);
  fs.mkdirSync(dir);
}

function resolveDataDir() {
  var candidates = [];
  if (process.env.HOME) candidates.push(path.join(process.env.HOME, ".wg-tizen"));
  candidates.push(path.join(__dirname, "..", "data"));
  candidates.push("/tmp/wg-tizen");
  candidates.push(__dirname);
  for (var i = 0; i < candidates.length; i++) {
    try {
      ensureDir(candidates[i]);
      return candidates[i];
    } catch (e) {}
  }
  return __dirname;
}

function readPublicKey() {
  try {
    return fs.readFileSync(path.join(__dirname, "update-key.pem"), "utf8");
  } catch (e) {
    return "";
  }
}

function computeCompatibility() {
  try {
    var cfg = fs.readFileSync(path.join(__dirname, "..", "config.xml"));
    var loader = fs.readFileSync(__filename);
    var h = crypto.createHash("sha256");
    h.update(cfg);
    h.update(loader);
    return h.digest("hex");
  } catch (e) {
    return "fallback";
  }
}

function loadUpdateState() {
  try {
    return JSON.parse(fs.readFileSync(STATE_FILE, "utf8")) || {};
  } catch (e) {
    return {};
  }
}

function saveUpdateState(st) {
  updateState = st || {};
  try {
    ensureDir(DATA_DIR);
    fs.writeFileSync(STATE_FILE, JSON.stringify(updateState, null, 2), { mode: parseInt("600", 8) });
  } catch (e) {}
}

function verifyEnvelope(envelope) {
  if (!PUBLIC_KEY_PEM) throw new Error("Update-Signaturschlüssel fehlt im Paket.");
  if (!envelope || typeof envelope.payload !== "string" || typeof envelope.signature !== "string") {
    throw new Error("Ungültiges Update-Format.");
  }
  if (envelope.payload.length > MAX_ENVELOPE_BYTES) {
    throw new Error("Update-Paket zu groß.");
  }
  var verifier = crypto.createVerify("SHA256");
  verifier.update(SIGNATURE_PREFIX + envelope.payload);
  var sigBuf = typeof Buffer.from === "function"
    ? Buffer.from(envelope.signature, "base64")
    : new Buffer(envelope.signature, "base64");
  if (!verifier.verify(PUBLIC_KEY_PEM, sigBuf)) {
    throw new Error("Ungültige Update-Signatur! Abgelehnt.");
  }
  var bundle = JSON.parse(envelope.payload);
  if (!bundle || typeof bundle.build !== "number" || bundle.build < 1 || !bundle.version || !bundle.compatibility) {
    throw new Error("Update-Metadaten unvollständig.");
  }
  if (typeof bundle.service !== "object" || !bundle.service || typeof bundle.ui !== "object" || !bundle.ui) {
    throw new Error("Update-Inhalte fehlen.");
  }
  return bundle;
}

function fetchUrl(urlStr, redirectsLeft, cb) {
  var isHttps = urlStr.indexOf("https://") === 0;
  var mod = isHttps ? https : http;
  var parsed;
  try {
    parsed = require("url").parse(urlStr);
  } catch (e) {
    cb(e);
    return;
  }
  var reqOpts = {
    hostname: parsed.hostname,
    port: parsed.port || (isHttps ? 443 : 80),
    path: parsed.path || "/",
    method: "GET",
    headers: {
      "User-Agent": "WireGuardTV-Tizen/" + PACKAGED_VERSION,
      "Accept": "application/json",
      "Cache-Control": "no-cache"
    }
  };
  var req = mod.request(reqOpts, function (res) {
    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
      res.resume();
      fetchUrl(res.headers.location, redirectsLeft - 1, cb);
      return;
    }
    if (res.statusCode !== 200) {
      res.resume();
      cb(new Error("GitHub HTTP " + res.statusCode));
      return;
    }
    var chunks = [];
    var total = 0;
    res.on("data", function (ch) {
      total += ch.length;
      if (total > MAX_ENVELOPE_BYTES) {
        req.abort();
        cb(new Error("Update-Antwort überschreitet Maximalgröße."));
        return;
      }
      chunks.push(ch);
    });
    res.on("end", function () {
      cb(null, Buffer.concat(chunks).toString("utf8"));
    });
  });
  req.setTimeout(12000, function () {
    req.abort();
    cb(new Error("Zeitüberschreitung beim Abrufen von GitHub."));
  });
  req.on("error", function (err) {
    cb(new Error("GitHub nicht erreichbar: " + err.message));
  });
  req.end();
}

function resolveLatestUpdateUrl(cb) {
  // Custom URL override (e.g. local tests) skips GitHub ref API
  if (process.env.WG_UPDATE_URL) {
    cb(UPDATE_URL);
    return;
  }
  var refApi = process.env.WG_GITHUB_REF_API || GITHUB_REF_API;
  fetchUrl(refApi, 2, function (err, raw) {
    if (!err && raw) {
      try {
        var refObj = JSON.parse(raw);
        var sha = refObj && refObj.object && refObj.object.sha;
        if (typeof sha === "string" && /^[a-f0-9]{40}$/i.test(sha)) {
          cb("https://raw.githubusercontent.com/" + GITHUB_REPO + "/" + sha + "/" + UPDATE_FILE);
          return;
        }
      } catch (e) {}
    }
    // Fallback to branch URL if GitHub API is unreachable or rate-limited
    cb(UPDATE_URL + (UPDATE_URL.indexOf("?") >= 0 ? "&" : "?") + "t=" + Date.now());
  });
}

function getUpdateStatus() {
  return {
    installedVersion: PACKAGED_VERSION,
    installedBuild: PACKAGED_BUILD,
    runningVersion: activeMeta.version,
    runningBuild: activeMeta.build,
    fromUpdate: activeMeta.fromUpdate,
    compatibility: COMPATIBILITY,
    updateUrl: UPDATE_URL,
    checking: isChecking,
    installing: isInstalling,
    lastCheckAt: lastCheckAt,
    lastError: lastUpdateError,
    blockedBuild: updateState.blocked || 0,
    available: availableUpdate ? {
      version: availableUpdate.version,
      build: availableUpdate.build,
      notes: availableUpdate.notes || ""
    } : null
  };
}

function checkForUpdates(cb) {
  if (isChecking) {
    if (cb) cb(null, getUpdateStatus());
    return;
  }
  isChecking = true;
  lastUpdateError = "";

  resolveLatestUpdateUrl(function (url) {
    fetchUrl(url, 3, function (err, raw) {
      isChecking = false;
      lastCheckAt = Date.now();
      if (err) {
        lastUpdateError = err.message;
        if (cb) cb(err, getUpdateStatus());
        return;
      }
      var bundle;
      try {
        var envelope = JSON.parse(raw);
        bundle = verifyEnvelope(envelope);
        bundle._rawEnvelope = envelope;
      } catch (verifyErr) {
        lastUpdateError = verifyErr.message;
        if (cb) cb(verifyErr, getUpdateStatus());
        return;
      }

      if (bundle.compatibility !== COMPATIBILITY && bundle.compatibility !== "*") {
        availableUpdate = null;
        lastUpdateError = "Neues WGT-Paket über Apps2Samsung erforderlich (Kompatibilität geändert).";
        if (cb) cb(null, getUpdateStatus());
        return;
      }
      var blocked = updateState.blocked || 0;
      if (bundle.build > activeMeta.build && bundle.build > blocked) {
        availableUpdate = bundle;
      } else {
        availableUpdate = null;
      }
      if (cb) cb(null, getUpdateStatus());
    });
  });
}

function writeVerifiedBundleToDisk(bundle) {
  ensureDir(LIVE_DIR);
  for (var i = 0; i < ALLOWED_SERVICE_FILES.length; i++) {
    var fname = ALLOWED_SERVICE_FILES[i];
    if (typeof bundle.service[fname] !== "string") {
      throw new Error("Update-Datei fehlt: service/" + fname);
    }
    fs.writeFileSync(path.join(LIVE_DIR, fname), bundle.service[fname], "utf8");
  }
  if (typeof bundle.ui.script !== "string" || typeof bundle.ui.css !== "string" || typeof bundle.ui.qrcode !== "string") {
    throw new Error("UI-Dateien im Update fehlen.");
  }
  fs.writeFileSync(LIVE_UI_FILE, JSON.stringify({
    version: bundle.version,
    build: bundle.build,
    css: bundle.ui.css,
    qrcode: bundle.ui.qrcode,
    script: bundle.ui.script
  }), "utf8");
  saveUpdateState({
    installedBundle: bundle._rawEnvelope,
    blocked: updateState.blocked || 0,
    attempting: bundle.build
  });
}

function clearLiveModuleCache() {
  var hasOwn = Object.prototype.hasOwnProperty;
  for (var k in require.cache) {
    if (hasOwn.call(require.cache, k)) {
      if (k.indexOf(LIVE_DIR) === 0 || k.indexOf(path.join(__dirname, "server.js")) === 0) {
        delete require.cache[k];
      }
    }
  }
}

function loadServerInstance(useLive) {
  clearLiveModuleCache();
  var serverPath = useLive ? path.join(LIVE_DIR, "server.js") : path.join(__dirname, "server.js");
  var mod = require(serverPath);
  if (!mod || typeof mod.start !== "function" || typeof mod.stop !== "function") {
    throw new Error("Ungültiges server.js Modul");
  }
  return mod;
}

function bootActiveServer(onStarted) {
  var useLive = false;
  var chosenMeta = { version: PACKAGED_VERSION, build: PACKAGED_BUILD, fromUpdate: false };

  if (updateState.installedBundle) {
    try {
      var b = verifyEnvelope(updateState.installedBundle);
      var blocked = updateState.blocked || 0;
      if (b.build > PACKAGED_BUILD && (b.compatibility === COMPATIBILITY || b.compatibility === "*") && b.build > blocked) {
        if (updateState.attempting === b.build) {
          // Previous attempt crashed before marking healthy -> rollback!
          saveUpdateState({ blocked: b.build });
          lastUpdateError = "Update Build " + b.build + " zurückgerollt (Startfehler).";
        } else {
          saveUpdateState({
            installedBundle: updateState.installedBundle,
            blocked: blocked,
            attempting: b.build
          });
          useLive = true;
          chosenMeta = { version: b.version, build: b.build, fromUpdate: true };
        }
      }
    } catch (e) {
      saveUpdateState({ blocked: updateState.blocked || 0 });
    }
  }

  var apiBridge = {
    getUpdateStatus: getUpdateStatus,
    checkForUpdates: checkForUpdates,
    installAvailableUpdate: installAvailableUpdate,
    getActiveUiBundle: getActiveUiBundle,
    getDataDir: function () { return DATA_DIR; },
    getCompanionPath: function () {
      var p = useLive ? path.join(LIVE_DIR, "companion.html") : path.join(__dirname, "companion.html");
      return p;
    }
  };

  try {
    activeServer = loadServerInstance(useLive);
    activeMeta = chosenMeta;
    activeServer.start(apiBridge, function () {
      if (useLive) {
        saveUpdateState({
          installedBundle: updateState.installedBundle,
          blocked: updateState.blocked || 0
        });
      }
      if (onStarted) onStarted();
    });
  } catch (err) {
    if (useLive) {
      // Immediate rollback to packaged code
      saveUpdateState({ blocked: chosenMeta.build });
      lastUpdateError = "Update Build " + chosenMeta.build + " fehlgeschlagen, Fallback aktiv: " + err.message;
      activeServer = loadServerInstance(false);
      activeMeta = { version: PACKAGED_VERSION, build: PACKAGED_BUILD, fromUpdate: false };
      apiBridge.getCompanionPath = function () { return path.join(__dirname, "companion.html"); };
      activeServer.start(apiBridge, onStarted);
    } else {
      throw err;
    }
  }
}

function getActiveUiBundle() {
  if (!activeMeta.fromUpdate) return null;
  try {
    var obj = JSON.parse(fs.readFileSync(LIVE_UI_FILE, "utf8"));
    if (obj && obj.build === activeMeta.build) return obj;
  } catch (e) {}
  return null;
}

function installAvailableUpdate(cb) {
  if (isInstalling) {
    if (cb) cb(new Error("Update wird bereits installiert."));
    return;
  }
  function doInstall(bundle) {
    if (!bundle) {
      if (cb) cb(new Error("Kein neues Update verfügbar."));
      return;
    }
    isInstalling = true;
    try {
      writeVerifiedBundleToDisk(bundle);
      availableUpdate = null;
      // Clear attempting before controlled reload so bootloader treats this as fresh start
      saveUpdateState({
        installedBundle: bundle._rawEnvelope,
        blocked: updateState.blocked || 0
      });
      if (cb) cb(null, { ok: true, reloading: true, version: bundle.version, build: bundle.build });
      setTimeout(function () {
        if (activeServer) {
          try { activeServer.stop(); } catch (e) {}
          activeServer = null;
        }
        isInstalling = false;
        bootActiveServer();
      }, 300);
    } catch (err) {
      isInstalling = false;
      lastUpdateError = "Update-Installation fehlgeschlagen: " + err.message;
      if (cb) cb(err);
    }
  }

  if (availableUpdate) {
    doInstall(availableUpdate);
  } else {
    checkForUpdates(function (err) {
      if (err) { if (cb) cb(err); return; }
      doInstall(availableUpdate);
    });
  }
}

function startLifecycle() {
  if (activeServer) return;
  bootActiveServer();
  if (!autoCheckTimer && process.env.WG_DISABLE_AUTO_UPDATE !== "1") {
    autoCheckTimer = setTimeout(function () {
      checkForUpdates(function (err, st) {
        if (!err && st && st.available) {
          installAvailableUpdate();
        }
      });
    }, 8000);
  }
}

function stopLifecycle() {
  if (autoCheckTimer) {
    clearTimeout(autoCheckTimer);
    autoCheckTimer = null;
  }
  if (activeServer) {
    try { activeServer.stop(); } catch (e) {}
    activeServer = null;
  }
}

module.exports = {
  onStart: function () { startLifecycle(); },
  onRequest: function () { startLifecycle(); },
  onStop: function () { stopLifecycle(); },
  _start: startLifecycle,
  _stop: stopLifecycle,
  _getMeta: function () { return activeMeta; },
  _getCompat: function () { return COMPATIBILITY; }
};

if (require.main === module) {
  startLifecycle();
}
