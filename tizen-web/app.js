(function () {
  "use strict";

  // Legacy packaged boot can inject app.js twice on XHR error + readyState 4.
  // Never start a second poller or bind remote buttons twice on one document.
  if (window.__wgTvRoutingUiReady) {
    if (window.wgTvBoot && typeof window.wgTvBoot.ready === "function") window.wgTvBoot.ready();
    return;
  }

  var API_BASE = "http://127.0.0.1:8787";
  var SERVICE_APP_ID = "wgtizen001.WGService";

  var state = {
    daemonOnline: false,
    vpnState: "disconnected",
    activeId: "",
    setupUrl: "http://127.0.0.1:8787/setup?token=start",
    setupToken: "—",
    httpProxy: "127.0.0.1:8080",
    socksProxy: "127.0.0.1:1080",
    ownedProxyAddr: "",
    proxyNote: "Nur Apps mit Proxy-Einstellung können den lokalen Proxy nutzen.",
    relayBytes: null,
    relayRate: null,
    routeHelpOpen: false,
    lastSelectedId: "",
    resetAckBusy: false,
    resetNeedsManual: false,
    ipCheckId: 0,
    profiles: [],
    serviceLaunchTried: false,
    updateAvailable: null,
    versionText: "v1.1.0"
  };

  var el = {
    badge: document.getElementById("daemonBadge"),
    versionTag: document.getElementById("versionTag"),
    ring: document.getElementById("statusRing"),
    label: document.getElementById("statusLabel"),
    detail: document.getElementById("statusDetail"),
    handshake: document.getElementById("metricHandshake"),
    rx: document.getElementById("metricRx"),
    tx: document.getElementById("metricTx"),
    ip: document.getElementById("metricIp"),
    btnUpdate: document.getElementById("btnUpdate"),
    btnToggle: document.getElementById("btnToggle"),
    btnCheckIp: document.getElementById("btnCheckIp"),
    btnNetflix: document.getElementById("btnNetflix"),
    btnProxy: document.getElementById("btnProxy"),
    btnRefresh: document.getElementById("btnRefresh"),
    proxyInfo: document.getElementById("proxyInfo"),
    httpProxyAddr: document.getElementById("httpProxyAddr"),
    socksProxyAddr: document.getElementById("socksProxyAddr"),
    qrCanvas: document.getElementById("qrCanvas"),
    setupUrlText: document.getElementById("setupUrlText"),
    setupTokenText: document.getElementById("setupTokenText"),
    profilesList: document.getElementById("profilesList"),
    toast: document.getElementById("toast")
  };

  function toast(msg) {
    el.toast.textContent = msg;
  }

  var lastSample = null;
  var statusBusy = false, profileBusy = false, pollGeneration = 0;
  var lastProfilePoll = null, lastProfileCount = null;

  function nowMs() {
    return window.performance && typeof window.performance.now === "function"
      ? window.performance.now() : Date.now();
  }

  function count(n) {
    return typeof n === "number" && isFinite(n) && n >= 0 &&
      n <= 9007199254740991 && Math.floor(n) === n ? n : null;
  }

  function formatBytes(v) {
    if (typeof v !== "number" || !isFinite(v) || v < 0) return "—";
    var units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    var unit = 0;
    while (v >= 1024 && unit < units.length - 1) { v /= 1024; unit++; }
    return v.toFixed(unit > 1 ? 2 : (unit || (v !== Math.floor(v) ? 1 : 0))) + " " + units[unit];
  }

  function rateText(value) { return value === null ? "—" : formatBytes(value) + "/s"; }

  function trafficSample(d) {
    var connected = d.state === "connected";
    var serviceTime = count(d.trafficSampleMs), localTime = nowMs();
    var sample = {
      connected: connected, profile: d.activeId || "", epoch: d.trafficEpoch || "",
      service: d.trafficServiceEpoch || "", clock: serviceTime !== null ? "service" : "local",
      t: serviceTime !== null ? serviceTime : localTime, local: localTime,
      rx: connected ? count(d.rxBytes) : null, tx: connected ? count(d.txBytes) : null,
      relay: d.proxyStats ? count(d.proxyStats.bytesRelayed) : null
    };
    var p = lastSample;
    var dt = p ? sample.t - p.t : 0, wall = p ? localTime - p.local : 0;
    var fresh = p && sample.clock === p.clock && dt > 0 && dt <= 4000 &&
      wall >= 0 && wall <= 4000;
    function rate(key, same) {
      if (!fresh || !same || sample[key] === null || p[key] === null || sample[key] < p[key]) return null;
      return (sample[key] - p[key]) * 1000 / dt;
    }
    // An older installed service has no generation IDs. Its totals are still
    // useful, but a reconnect to the same profile or a service restart can
    // otherwise create believable but wrong rates.
    var sameTunnel = connected && p && p.connected && sample.epoch && sample.epoch === p.epoch &&
      sample.profile === p.profile && !(p.rx !== null && sample.rx !== null && sample.rx < p.rx) &&
      !(p.tx !== null && sample.tx !== null && sample.tx < p.tx);
    el.rx.textContent = sample.rx === null ? "—" : formatBytes(sample.rx) + " · " + rateText(rate("rx", sameTunnel));
    el.tx.textContent = sample.tx === null ? "—" : formatBytes(sample.tx) + " · " + rateText(rate("tx", sameTunnel));
    state.relayBytes = sample.relay;
    state.relayRate = rate("relay", p && sample.service && sample.service === p.service);
    lastSample = sample;
  }

  function formatHandshake(unixSec) {
    if (!unixSec) return "—";
    var age = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
    if (age < 60) return "vor " + age + " s";
    if (age < 3600) return "vor " + Math.floor(age / 60) + " min";
    return "vor " + Math.floor(age / 3600) + " h";
  }

  function xhrJSON(method, path, body, cb) {
    var xhr = new XMLHttpRequest(), done = false;
    function finish(err, data) {
      if (done) return;
      done = true;
      cb(err, data);
    }
    xhr.open(method, API_BASE + path, true);
    xhr.timeout = path === "/api/status" ? 3000 : 15000;
    xhr.setRequestHeader("Content-Type", "application/json");
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) return;
      if (xhr.status === 0) {
        finish(new Error("Dienst nicht erreichbar"));
        return;
      }
      var data = {};
      try { data = JSON.parse(xhr.responseText || "{}"); } catch (e) { finish(new Error("Ungültige Dienstantwort")); return; }
      if (xhr.status >= 200 && xhr.status < 300) finish(null, data);
      else finish(new Error(data.error || ("HTTP " + xhr.status)), data);
    };
    xhr.ontimeout = function () { finish(new Error("Zeitüberschreitung")); };
    xhr.onerror = function () { finish(new Error("Dienst nicht erreichbar")); };
    xhr.send(body ? JSON.stringify(body) : null);
  }

  function startBackgroundService() {
    if (state.serviceLaunchTried) return;
    if (!window.tizen || !window.tizen.application || !window.tizen.ApplicationControl) {
      return;
    }
    state.serviceLaunchTried = true;
    try {
      var appCtrl = new window.tizen.ApplicationControl(
        "http://tizen.org/appcontrol/operation/service",
        null, null, null, null
      );
      toast("Starte WireGuard-Hintergrunddienst…");
      window.tizen.application.launchAppControl(
        appCtrl,
        SERVICE_APP_ID,
        function () {
          toast("Hintergrunddienst gestartet. Verbinde…");
          setTimeout(refreshAll, 800);
          setTimeout(refreshAll, 2000);
        },
        function (err) {
          if (typeof window.tizen.application.launch === "function") {
            try {
              window.tizen.application.launch(
                SERVICE_APP_ID,
                function () {
                  toast("Hintergrunddienst gestartet. Verbinde…");
                  setTimeout(refreshAll, 800);
                },
                function () {
                  toast("Service-Start fehlgeschlagen (" + (err.message || err.name) + "). Wurde die .wgt mit Partner-Zertifikat signiert?");
                }
              );
              return;
            } catch (e2) {}
          }
          toast("Service-Start fehlgeschlagen (" + (err.message || err.name) + "). Wurde die .wgt mit Partner-Zertifikat signiert?");
        }
      );
    } catch (e) {
      toast("Service-Start Fehler: " + e.message);
    }
  }

  var lastQrText = "";
  function renderQR() {
    if (window.SimpleQR && state.setupUrl !== lastQrText) {
      lastQrText = state.setupUrl;
      window.SimpleQR.renderToCanvas(el.qrCanvas, state.setupUrl);
    }
    el.setupUrlText.textContent = state.setupUrl;
    el.setupTokenText.textContent = state.setupToken;
  }

  function renderStatus() {
    if (state.daemonOnline) {
      el.badge.textContent = "Dienst aktiv";
      el.badge.className = "badge online";
    } else {
      el.badge.textContent = "Starte Dienst…";
      el.badge.className = "badge offline";
    }

    if (el.versionTag) {
      el.versionTag.textContent = state.versionText;
    }

    if (state.updateAvailable) {
      el.btnUpdate.textContent = "Update v" + state.updateAvailable.version + " installieren";
      el.btnUpdate.className = "btn small primary focusable";
    } else {
      el.btnUpdate.textContent = "Updates prüfen";
      el.btnUpdate.className = "btn small focusable";
    }

    el.ring.className = "status-ring " + state.vpnState;
    if (state.vpnState === "connected") {
      el.label.textContent = "App-Tunnel verbunden";
      el.btnToggle.textContent = "Trennen";
      el.btnToggle.className = "btn danger focusable";
    } else if (state.vpnState === "connecting") {
      el.label.textContent = "App-Tunnel verbindet…";
      el.btnToggle.textContent = "Trennen";
      el.btnToggle.className = "btn danger focusable";
    } else if (state.vpnState === "unknown") {
      el.label.textContent = "Status unbekannt";
      el.btnToggle.textContent = "Dienst starten";
      el.btnToggle.className = "btn primary focusable";
    } else if (state.vpnState === "error") {
      el.label.textContent = "Fehler";
      el.btnToggle.textContent = "Erneut verbinden";
      el.btnToggle.className = "btn primary focusable";
    } else {
      el.label.textContent = "Getrennt";
      el.btnToggle.textContent = "Verbinden";
      el.btnToggle.className = "btn primary focusable";
    }

    el.httpProxyAddr.textContent = state.httpProxy;
    el.socksProxyAddr.textContent = state.socksProxy;
    el.btnProxy.textContent = state.ownedProxyAddr ? "Proxy zurücksetzen" : "B2B-Proxy setzen";
    // Existing signed UI updates run inside the installed widget's original HTML.
    el.btnNetflix.textContent = "VPN verbinden & Netflix öffnen";
    el.btnCheckIp.textContent = "Tunnel-IP prüfen";
    var stats = state.relayBytes === null ? "keine Messung" : formatBytes(state.relayBytes) + " · " + rateText(state.relayRate);
    el.proxyInfo.textContent = (state.routeHelpOpen
      ? "Für die Netflix-App auf diesem TV: VPN am Router vor dem TV einrichten. "
      : "Kein geräteweites VPN. ") + state.proxyNote + " Proxy-Nutzdaten (alle Clients): " + stats + " (seit Dienststart).";

    // Keep current focus outline intact after class updates
    if (currentFocused && currentFocused.classList) {
      currentFocused.classList.add("is-focused");
    }
  }

  function renderProfiles() {
    var prevFocusId = currentFocused ? currentFocused.getAttribute("data-focus-id") : null;
    el.profilesList.innerHTML = "";
    if (!state.profiles.length) {
      var empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "Noch keine Profile gespeichert. Scanne den QR-Code mit dem Handy.";
      el.profilesList.appendChild(empty);
      return;
    }

    for (var i = 0; i < state.profiles.length; i++) {
      (function (p) {
        var card = document.createElement("div");
        card.className = "profile-card" + (p.id === state.activeId ? " active" : "");

        var name = document.createElement("div");
        name.className = "profile-name";
        name.textContent = p.name;

        var meta = document.createElement("div");
        meta.className = "profile-meta";
        meta.textContent = p.endpoint + (p.addresses ? " · " + p.addresses : "");

        var actions = document.createElement("div");
        actions.className = "profile-actions";

        var actBtn = document.createElement("button");
        actBtn.className = "btn small focusable";
        actBtn.setAttribute("data-focus", "");
        actBtn.setAttribute("data-focus-id", "act-" + p.id);
        actBtn.textContent = p.id === state.activeId ? "Aktiv" : "Aktivieren";
        actBtn.addEventListener("click", function () { activateProfile(p.id, p.name); });

        var delBtn = document.createElement("button");
        delBtn.className = "btn small danger focusable";
        delBtn.setAttribute("data-focus", "");
        delBtn.setAttribute("data-focus-id", "del-" + p.id);
        delBtn.textContent = "Löschen";
        delBtn.addEventListener("click", function () { deleteProfile(p.id, p.name); });

        actions.appendChild(actBtn);
        actions.appendChild(delBtn);
        card.appendChild(name);
        card.appendChild(meta);
        card.appendChild(actions);
        el.profilesList.appendChild(card);

        if (prevFocusId === "act-" + p.id) setFocus(actBtn);
        if (prevFocusId === "del-" + p.id) setFocus(delBtn);
      })(state.profiles[i]);
    }
  }

  // Samsung documents both proxy APIs for B2B displays, not consumer TVs.
  // Readbacks are opaque and may contain credentials. Never display or transmit them.
  // Refuse to alter an existing/unknown proxy; never assume a matching proxy is ours.
  function readProxyState(api, addr) {
    if (!api || typeof api.getProxyserverInfo !== "function" ||
        typeof api.setProxyserverInfo !== "function") return "unavailable";
    try {
      var value = api.getProxyserverInfo();
      if (typeof value !== "string") return "unverified";
      if (value === "") return "empty";
      if (value === addr || value === "http://" + addr || value === "http://" + addr + "/") return "local";
      return "other";
    } catch (e) {
      // Only classify a known platform refusal. Never expose the raw exception.
      return e && (e.name === "NotSupportedError" || /signage apis? not supported/i.test(String(e.message || "")))
        ? "unavailable" : "unverified";
    }
  }

  function reportProxyResult(result) {
    xhrJSON("POST", "/api/proxy-diag", { result: result }, function () {});
  }

  function proxyNotice(message, result) {
    state.proxyNote = message;
    toast(message);
    renderStatus();
    reportProxyResult(result);
  }

  function applySystemProxy(knownBefore) {
    var api = window.webapis && window.webapis.network;
    var addr = state.httpProxy;
    var match = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(addr);
    if (!match || +match[1] > 65535 || !state.daemonOnline || state.vpnState !== "connected") {
      proxyNotice("Zuerst den lokalen App-Tunnel verbinden.", "tunnel-unavailable");
      return;
    }
    var before = typeof knownBefore === "string" ? knownBefore : readProxyState(api, addr);
    if (before !== "empty") {
      proxyNotice(before === "unavailable"
        ? "Die B2B-Proxy-Einstellung ist auf diesem TV nicht verfügbar."
        : before === "unverified" ? "Proxy-API nicht prüfbar. TV-Einstellungen bleiben unverändert."
        : "Vorhandene oder unbekannte Proxy-Einstellung bleibt unverändert.", "not-changed");
      return;
    }
    try {
      api.setProxyserverInfo("", "", "127.0.0.1", match[1]);
    } catch (e) {
      proxyNotice("Der TV hat die Proxy-Einstellung nicht bestätigt. Bitte TV-Einstellungen prüfen.", "not-confirmed");
      return;
    }
    if (readProxyState(api, addr) !== "local") {
      proxyNotice("Proxy nicht bestätigt. Bitte die Netzwerkeinstellungen am TV prüfen.", "not-confirmed");
      return;
    }
    state.ownedProxyAddr = addr;
    proxyNotice("Lokaler Proxy eingestellt. Ob eine andere App ihn nutzt, ist unbekannt.", "local-confirmed");
    return true;
  }

  function clearSystemProxy() {
    if (!state.ownedProxyAddr) return true;
    var api = window.webapis && window.webapis.network;
    var current = readProxyState(api, state.ownedProxyAddr);
    if (current === "empty") {
      state.ownedProxyAddr = "";
      proxyNotice("Kein System-Proxy eingestellt.", "empty");
      return true;
    }
    if (current !== "local") {
      if (current === "other") state.ownedProxyAddr = "";
      proxyNotice("Proxy nicht zurückgesetzt. Bitte die Netzwerkeinstellungen am TV prüfen.", "not-changed");
      return false;
    }
    try {
      api.setProxyserverInfo("", "", "", "");
    } catch (e) {
      proxyNotice("Zurücksetzen nicht bestätigt. Bitte TV-Einstellungen prüfen.", "not-confirmed");
      return false;
    }
    if (readProxyState(api, state.ownedProxyAddr) !== "empty") {
      proxyNotice("Zurücksetzen nicht bestätigt. Bitte TV-Einstellungen prüfen.", "not-confirmed");
      return false;
    }
    state.ownedProxyAddr = "";
    proxyNotice("Eigener System-Proxy zurückgesetzt.", "empty");
    return true;
  }

  function toggleSystemProxy() {
    if (state.ownedProxyAddr) {
      // A failed timed cleanup is retried only by an explicit button press.
      if (clearSystemProxy() || !state.ownedProxyAddr) state.resetNeedsManual = false;
    } else applySystemProxy();
  }

  function clearTraffic() {
    lastSample = null;
    state.relayBytes = null;
    state.relayRate = null;
    el.rx.textContent = el.tx.textContent = "—";
  }

  function invalidatePoll() {
    pollGeneration++;
    state.ipCheckId++;
    clearTraffic();
    el.ip.textContent = "—";
  }

  function refreshAll(periodic) {
    if (document.hidden === true) return;
    checkNetflixDeadline();
    var force = periodic !== true;
    if (force || lastProfilePoll === null || nowMs() - lastProfilePoll >= 10000) refreshProfiles();
    if (statusBusy) return;
    statusBusy = true;
    var generation = pollGeneration;
    xhrJSON("GET", "/api/status", null, function (err, d) {
      statusBusy = false;
      if (document.hidden === true) return;
      if (generation !== pollGeneration) { refreshAll(true); return; }
      if (!err && (!d || typeof d.state !== "string")) err = new Error("Status nicht verfügbar");
      if (err) {
        state.daemonOnline = false;
        state.vpnState = "unknown";
        state.ipCheckId++;
        clearTraffic();
        el.handshake.textContent = el.ip.textContent = "—";
        el.detail.textContent = "Warte auf WireGuard-Dienst (127.0.0.1:8787)…";
        renderStatus();
        renderQR();
        startBackgroundService();
        advanceNetflixFlow();
        return;
      }

      state.daemonOnline = true;
      if (state.vpnState !== d.state || state.activeId !== (d.activeId || "")) {
        state.ipCheckId++;
        el.ip.textContent = "—";
      }
      var changedActive = state.activeId !== (d.activeId || "");
      state.vpnState = d.state;
      state.activeId = d.activeId || "";
      if (state.activeId) state.lastSelectedId = state.activeId;
      state.httpProxy = d.httpProxy || "127.0.0.1:8080";
      state.socksProxy = d.socksProxy || "127.0.0.1:1080";
      state.setupUrl = d.setupUrl || state.setupUrl;
      state.setupToken = d.setupToken || state.setupToken;
      state.updateAvailable = d.updateAvailable || null;
      if (d.version) {
        state.versionText = "v" + d.version + (d.build ? " (B" + d.build + ")" : "");
      }

      var famLabel = d.peerFamily === 6 ? " [IPv6]" : (d.peerFamily === 4 ? " [IPv4]" : "");
      el.detail.textContent = d.lastError
        ? d.lastError
        : (d.endpoint ? "Peer: " + d.endpoint + famLabel : "Kein aktiver WireGuard-Tunnel");
      el.handshake.textContent = formatHandshake(d.handshake);
      trafficSample(d);
      if (changedActive && state.profiles.length) renderProfiles();
      var n = count(d.profileCount);
      if (n !== null && lastProfileCount !== null && n !== lastProfileCount) refreshProfiles();
      lastProfileCount = n;

      // A timer from an older UI may still be pending. Do not clear a proxy
      // unless this instance installed and positively verified it.
      if (!d.proxyResetPending) state.resetNeedsManual = false;
      if (d.proxyResetPending && !state.resetAckBusy && !state.resetNeedsManual) {
        if (!state.ownedProxyAddr) state.proxyNote = "Alter Timer beendet. Bestehende TV-Proxy-Einstellungen bitte am TV prüfen.";
        else if (!clearSystemProxy() && state.ownedProxyAddr) {
          state.resetNeedsManual = true;
          state.proxyNote = "Proxy-Rücksetzung offen. Mit „Proxy zurücksetzen“ erneut prüfen.";
        }
        if (!state.resetNeedsManual) {
          state.resetAckBusy = true;
          xhrJSON("POST", "/api/proxy-reset-ack", {}, function () { state.resetAckBusy = false; });
        }
      }

      renderStatus();
      renderQR();
      advanceNetflixFlow();
    });
  }

  function refreshProfiles() {
    if (profileBusy || document.hidden === true) return;
    profileBusy = true;
    lastProfilePoll = nowMs();
    var generation = pollGeneration;
    xhrJSON("GET", "/api/profiles", null, function (err, d) {
      profileBusy = false;
      if (document.hidden === true) return;
      if (generation !== pollGeneration) { refreshProfiles(); return; }
      if (!err && d && Array.isArray(d.profiles)) {
        var changed = JSON.stringify(d.profiles) !== JSON.stringify(state.profiles);
        state.profiles = d.profiles;
        if (changed) renderProfiles();
      }
    });
  }

  function handleUpdateButton() {
    if (!state.daemonOnline) {
      toast("Hintergrunddienst läuft nicht.");
      return;
    }
    if (state.updateAvailable) {
      toast("Installiere Update v" + state.updateAvailable.version + "…");
      xhrJSON("POST", "/api/update/install", {}, function (err) {
        if (err) {
          toast("Update fehlgeschlagen: " + err.message);
          return;
        }
        toast("Update installiert! Starte Oberfläche neu…");
        setTimeout(function () { location.reload(); }, 1800);
      });
      return;
    }
    toast("Suche auf GitHub nach Updates…");
    xhrJSON("POST", "/api/update/check", {}, function (err, st) {
      if (err) {
        toast("Update-Prüfung fehlgeschlagen: " + err.message);
        return;
      }
      if (st && st.available) {
        state.updateAvailable = st.available;
        renderStatus();
        toast("Update v" + st.available.version + " gefunden — installiere direkt…");
        xhrJSON("POST", "/api/update/install", {}, function (instErr) {
          if (instErr) {
            toast("Update fehlgeschlagen: " + instErr.message);
            return;
          }
          toast("Update v" + st.available.version + " installiert! Starte neu…");
          setTimeout(function () { location.reload(); }, 1800);
        });
      } else if (st && st.lastError) {
        toast(st.lastError);
      } else {
        toast("Du nutzt bereits die neueste Version (" + state.versionText + ").");
      }
    });
  }

  function activateProfile(id, name) {
    if (!state.daemonOnline) { toast("Hintergrunddienst läuft noch nicht."); return; }
    state.lastSelectedId = id;
    toast("Verbinde mit „" + name + "“…");
    xhrJSON("POST", "/api/profiles/" + encodeURIComponent(id) + "/activate", {}, function (err) {
      if (err) toast("Fehler: " + err.message);
      else toast("Handshake gestartet für „" + name + "“…");
      if (!err) invalidatePoll();
      refreshAll();
    });
  }

  function deleteProfile(id, name) {
    if (!state.daemonOnline) return;
    xhrJSON("DELETE", "/api/profiles/" + encodeURIComponent(id), null, function (err) {
      if (err) toast("Fehler: " + err.message);
      else { invalidatePoll(); toast("Profil „" + name + "“ gelöscht."); }
      refreshAll();
    });
  }

  function toggleConnection() {
    if (!state.daemonOnline) {
      startBackgroundService();
      toast("Dienst wird gestartet — bitte kurz warten.");
      return;
    }
    if (state.vpnState === "connected" || state.vpnState === "connecting") {
      xhrJSON("POST", "/api/disconnect", {}, function (err) {
        if (err) { toast("Fehler: " + err.message); return; }
        invalidatePoll();
        if (!state.ownedProxyAddr || clearSystemProxy()) toast("WireGuard-Tunnel getrennt.");
        refreshAll();
      });
    } else if (state.profiles.length > 0) {
      activateProfile(state.profiles[0].id, state.profiles[0].name);
    } else {
      toast("Bitte zuerst ein FRITZ!Box-Profil per QR-Code senden.");
    }
  }

  function checkIp() {
    if (!state.daemonOnline) { toast("Hintergrunddienst läuft nicht."); return; }
    if (state.vpnState !== "connected") { toast("Zuerst den App-Tunnel verbinden."); return; }
    var checkId = ++state.ipCheckId;
    toast("Prüfe öffentliche IP durch den App-Tunnel…");
    xhrJSON("GET", "/api/check-ip", null, function (err, d) {
      if (checkId !== state.ipCheckId) return;
      if (err) {
        el.ip.textContent = "Fehler";
        toast("IP-Check fehlgeschlagen: " + err.message);
        return;
      }
      el.ip.textContent = d.ip || "—";
      toast("Ausgangs-IP dieses App-Tunnels: " + d.ip + " (kein Test anderer TV-Apps).");
    });
  }

  // Explicit Netflix workflow. A handshake or a verified local HTTP proxy
  // is never proof of Netflix routing; no implicit fallback or timed disconnect.
  var netflixFlow = null, netflixActivationBusy = false, netflixDialog = null;

  function makeNetflixDialog() {
    if (netflixDialog) return netflixDialog;
    var overlay = document.createElement("div");
    overlay.id = "netflixDialog";
    overlay.className = "netflix-dialog";
    overlay.style.display = "none";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-labelledby", "netflixDialogTitle");
    var box = document.createElement("div");
    box.className = "netflix-dialog-card";
    var title = document.createElement("h2");
    title.id = "netflixDialogTitle";
    title.textContent = "Netflix öffnen";
    var msg = document.createElement("p");
    msg.id = "netflixDialogMessage";
    msg.setAttribute("aria-live", "polite");
    var actions = document.createElement("div");
    actions.className = "netflix-dialog-actions";
    var cancel = document.createElement("button");
    cancel.id = "btnNetflixCancel";
    cancel.className = "btn focusable";
    cancel.textContent = "Abbrechen";
    cancel.addEventListener("click", closeNetflixDialog);
    var proceed = document.createElement("button");
    proceed.id = "btnNetflixContinue";
    proceed.className = "btn focusable";
    proceed.textContent = "Netflix trotzdem öffnen";
    proceed.addEventListener("click", function () {
      if (netflixFlow && netflixFlow.phase === "warning") launchNetflix(netflixFlow);
    });
    box.appendChild(title);
    box.appendChild(msg);
    actions.appendChild(cancel);
    actions.appendChild(proceed);
    box.appendChild(actions);
    overlay.appendChild(box);
    var app = document.querySelector && document.querySelector(".app");
    (app || document.body).appendChild(overlay);
    netflixDialog = { overlay: overlay, message: msg, cancel: cancel, proceed: proceed };
    return netflixDialog;
  }

  function showNetflixDialog(message, allowContinue) {
    var dialog = makeNetflixDialog();
    dialog.overlay.style.display = "flex";
    dialog.message.textContent = message;
    dialog.proceed.style.display = allowContinue ? "" : "none";
    dialog.proceed.disabled = !allowContinue;
    // Safe default: an extra OK press cannot accidentally open a possibly
    // unprotected route. The user must explicitly move to Continue.
    setFocus(dialog.cancel);
  }

  function closeNetflixDialog() {
    netflixFlow = null;
    if (netflixDialog) netflixDialog.overlay.style.display = "none";
    if (document.hidden !== true) setFocus(el.btnNetflix);
  }

  function netflixWarning(reason) {
    if (!netflixFlow) return;
    netflixFlow.phase = "warning";
    state.proxyNote = reason;
    renderStatus();
    showNetflixDialog(reason + " VPN für Netflix nicht bestätigt. Netflix kann über das normale TV-Netzwerk laufen. Für einen TV-weiten VPN-Weg ist ein VPN-Gateway nötig.", true);
  }

  function launchNetflix(flow) {
    if (netflixFlow !== flow || flow.phase === "launching" || document.hidden === true) return;
    flow.phase = "launching";
    showNetflixDialog("Netflix wird geöffnet. Ob Netflix den VPN nutzt, ist nicht bestätigt.", false);
    var app = window.tizen && window.tizen.application;
    function failed() {
      if (netflixFlow !== flow) return;
      closeNetflixDialog();
      state.proxyNote = "Automatischer Netflix-Start fehlgeschlagen. Bitte Netflix am TV öffnen; VPN für Netflix nicht bestätigt.";
      renderStatus();
      toast(state.proxyNote);
    }
    if (!app || typeof app.launch !== "function") { failed(); return; }
    try {
      app.launch("org.tizen.netflix-app", function () {
        if (netflixFlow !== flow) return;
        closeNetflixDialog();
        state.proxyNote = "Netflix gestartet; VPN für Netflix nicht bestätigt.";
        renderStatus();
        toast("Netflix geöffnet. App-Tunnel wird nicht automatisch getrennt.");
      }, failed);
    } catch (e) { failed(); }
  }

  function tryNetflixProxy(flow) {
    var addr = state.httpProxy, api = window.webapis && window.webapis.network;
    if (!/^127\.0\.0\.1:([1-9][0-9]{0,4})$/.test(addr) || +addr.split(":")[1] > 65535) {
      netflixWarning("Lokale Proxy-Adresse nicht bestätigt."); return;
    }
    var before = readProxyState(api, addr);
    if (before === "local") {
      // Existing settings may belong to another process; never take ownership.
      state.proxyNote = "Lokaler Proxy eingetragen; Netflix-Nutzung nicht nachgewiesen.";
      renderStatus();
      launchNetflix(flow);
    } else if (before === "empty") {
      if (applySystemProxy(before)) {
        state.proxyNote = "Lokaler Proxy eingestellt; Netflix-Nutzung nicht nachgewiesen.";
        renderStatus();
        launchNetflix(flow);
      } else netflixWarning(state.proxyNote);
    } else netflixWarning(before === "unavailable"
      ? "B2B-Proxy auf diesem TV nicht unterstützt."
      : before === "unverified" ? "B2B-Proxy nicht prüfbar."
      : "Bestehender TV-Proxy unverändert; lokaler Proxy nicht bestätigt.");
  }

  function checkNetflixDeadline() {
    if (!netflixFlow || netflixFlow.phase === "warning" || netflixFlow.phase === "launching") return;
    if (nowMs() >= netflixFlow.deadline) netflixWarning("App-Tunnel innerhalb von 20 Sekunden nicht bestätigt.");
  }

  function advanceNetflixFlow() {
    var flow = netflixFlow;
    if (!flow || flow.phase === "warning" || flow.phase === "launching" || flow.phase === "activate") return;
    checkNetflixDeadline();
    if (flow.phase === "warning") return;
    if (!state.daemonOnline) {
      netflixWarning("WireGuard-Dienst nicht erreichbar."); return;
    }
    if (state.vpnState === "connected") {
      if (flow.targetId && state.activeId !== flow.targetId) {
        netflixWarning("Das aktive Profil hat sich geändert. Bitte erneut prüfen."); return;
      }
      tryNetflixProxy(flow); return;
    }
    if (state.vpnState === "connecting") {
      if (!flow.targetId) flow.targetId = state.activeId;
      if (flow.targetId && state.activeId !== flow.targetId) {
        netflixWarning("Das aktive Profil hat sich geändert. Bitte erneut prüfen."); return;
      }
      flow.phase = "wait";
      return;
    }
    if (flow.phase === "wait") {
      netflixWarning("Der App-Tunnel konnte nicht bestätigt werden."); return;
    }
    if (netflixActivationBusy) {
      netflixWarning("Eine Profilverbindung wird bereits bearbeitet. Bitte später erneut prüfen."); return;
    }
    if (profileBusy) return;
    var selected = null, preferred = state.activeId || state.lastSelectedId;
    for (var i = 0; i < state.profiles.length; i++) {
      if (state.profiles[i].id === preferred) selected = state.profiles[i];
    }
    if (!selected && state.profiles.length === 1) selected = state.profiles[0];
    if (!selected || !selected.id) {
      netflixWarning(state.profiles.length
        ? "Bitte zuerst das gewünschte WireGuard-Profil auswählen."
        : "Kein WireGuard-Profil vorhanden. Bitte zuerst per QR-Code einrichten.");
      return;
    }
    flow.targetId = selected.id;
    flow.phase = "activate";
    netflixActivationBusy = true;
    showNetflixDialog("App-Tunnel wird verbunden… Der Netflix-Netzwerkweg wird danach separat geprüft.", false);
    pollGeneration++;
    xhrJSON("POST", "/api/profiles/" + encodeURIComponent(selected.id) + "/activate?ifIdle=1", {}, function (err) {
      netflixActivationBusy = false;
      if (netflixFlow !== flow || flow.phase !== "activate") return;
      if (err) { netflixWarning("Verbindungsversuch zum App-Tunnel fehlgeschlagen."); return; }
      state.lastSelectedId = selected.id;
      flow.phase = "wait";
      invalidatePoll();
      refreshAll(true);
    });
  }

  function beginNetflixFlow() {
    if (netflixFlow) return;
    state.routeHelpOpen = true;
    netflixFlow = { phase: "fresh", deadline: nowMs() + 20000, targetId: "" };
    showNetflixDialog("Prüfe App-Tunnel und Verbindungsweg…", false);
    // Do not re-use an in-flight status snapshot from before this explicit
    // action. The existing single-flight status loop will take a fresh sample.
    pollGeneration++;
    refreshAll();
  }

  // =====================================================================
  // Echte 2D-Spatial-D-Pad-Navigation (Hoch/Runter/Links/Rechts nach Position!)
  // =====================================================================
  var currentFocused = null;

  function getFocusables() {
    if (netflixFlow && netflixDialog) return netflixFlow.phase === "warning"
      ? [netflixDialog.cancel, netflixDialog.proceed] : [netflixDialog.cancel];
    var nodes = document.querySelectorAll("[data-focus]");
    var list = [];
    for (var i = 0; i < nodes.length; i++) {
      var r = nodes[i].getBoundingClientRect();
      if (r.width > 0 && r.height > 0) list.push(nodes[i]);
    }
    return list;
  }

  function setFocus(node) {
    if (!node) return;
    var all = document.querySelectorAll(".is-focused");
    for (var i = 0; i < all.length; i++) all[i].classList.remove("is-focused");
    currentFocused = node;
    node.classList.add("is-focused");
    if (typeof node.focus === "function") {
      try { node.focus(); } catch (e) {}
    }
    if (typeof node.scrollIntoView === "function" && el.profilesList.contains(node)) {
      try { node.scrollIntoView(false); } catch (e2) {}
    }
  }

  function moveFocusSpatial(dir) {
    var list = getFocusables();
    if (!list.length) return;
    if (!currentFocused || list.indexOf(currentFocused) < 0) {
      setFocus(list[0]);
      return;
    }

    var cur = currentFocused.getBoundingClientRect();
    var cx = cur.left + cur.width / 2;
    var cy = cur.top + cur.height / 2;
    var best = null;
    var bestScore = Infinity;

    for (var i = 0; i < list.length; i++) {
      var cand = list[i];
      if (cand === currentFocused) continue;
      var r = cand.getBoundingClientRect();
      var tx = r.left + r.width / 2;
      var ty = r.top + r.height / 2;
      var dx = tx - cx;
      var dy = ty - cy;
      var primary = 0;
      var secondary = 0;

      if (dir === "left") {
        if (dx >= -6) continue;
        primary = -dx;
        secondary = Math.abs(dy);
      } else if (dir === "right") {
        if (dx <= 6) continue;
        primary = dx;
        secondary = Math.abs(dy);
      } else if (dir === "up") {
        if (dy >= -6) continue;
        primary = -dy;
        secondary = Math.abs(dx);
      } else if (dir === "down") {
        if (dy <= 6) continue;
        primary = dy;
        secondary = Math.abs(dx);
      }

      // Strongly prefer aligned rows/columns so Down stays in column and Right moves sideways
      var score = primary + secondary * 2.6;
      if (score < bestScore) {
        bestScore = score;
        best = cand;
      }
    }

    if (best) setFocus(best);
  }

  document.addEventListener("keydown", function (ev) {
    var code = ev.keyCode;
    if (netflixFlow && (code === 10009 || code === 27)) {
      ev.preventDefault(); closeNetflixDialog(); return;
    }
    if (netflixFlow && code === 9) {
      ev.preventDefault();
      if (netflixFlow.phase === "warning") setFocus(currentFocused === netflixDialog.cancel
        ? netflixDialog.proceed : netflixDialog.cancel);
      return;
    }
    if (code === 37) { ev.preventDefault(); moveFocusSpatial("left"); }
    else if (code === 38) { ev.preventDefault(); moveFocusSpatial("up"); }
    else if (code === 39) { ev.preventDefault(); moveFocusSpatial("right"); }
    else if (code === 40) { ev.preventDefault(); moveFocusSpatial("down"); }
    else if (code === 13) {
      // OK activates a native button by default as well; dispatch exactly one click.
      ev.preventDefault();
      if (!ev.repeat && currentFocused) currentFocused.click();
    } else if (code === 10009) {
      if (window.tizen && window.tizen.application) {
        window.tizen.application.getCurrentApplication().exit();
      }
    }
  });

  el.btnUpdate.addEventListener("click", handleUpdateButton);
  el.btnToggle.addEventListener("click", toggleConnection);
  el.btnCheckIp.addEventListener("click", checkIp);
  el.btnNetflix.addEventListener("click", beginNetflixFlow);
  el.btnProxy.addEventListener("click", toggleSystemProxy);
  el.btnRefresh.addEventListener("click", function () {
    toast("Aktualisiere…");
    refreshAll();
  });

  // Some devices expose a 720p CSS viewport. Fit the existing 1080p canvas
  // as a unit so the gateway hint and status remain visible by remote control.
  function fitViewport() {
    if (!document.querySelector || !window.innerWidth || !window.innerHeight) return;
    var app = document.querySelector(".app");
    if (!app) return;
    var scale = Math.min(1, window.innerWidth / 1920, window.innerHeight / 1080);
    app.style.transformOrigin = "top left";
    app.style.transform = "scale(" + scale + ")";
  }
  // Same labels when signed UI code runs inside older packaged HTML.
  if (el.rx.previousElementSibling) el.rx.previousElementSibling.textContent = "WG-Transport · Empfang";
  if (el.tx.previousElementSibling) el.tx.previousElementSibling.textContent = "WG-Transport · Versand";
  var proxyTitle = document.querySelector && document.querySelector(".proxy-title");
  if (proxyTitle) proxyTitle.textContent = "Lokaler Proxy";
  fitViewport();
  if (window.addEventListener) window.addEventListener("resize", fitViewport);
  renderStatus();
  renderQR();
  setFocus(el.btnToggle);
  refreshAll();
  setInterval(function () { refreshAll(true); }, 1000);
  document.addEventListener("visibilitychange", function () {
    if (document.hidden === true && netflixFlow) closeNetflixDialog();
    invalidatePoll();
    if (document.hidden !== true) {
      if (netflixDialog && (currentFocused === netflixDialog.cancel || currentFocused === netflixDialog.proceed)) setFocus(el.btnNetflix);
      renderStatus(); refreshAll();
    }
  });

  window.__wgTvRoutingUiReady = true;
  if (window.wgTvBoot && typeof window.wgTvBoot.ready === "function") {
    window.wgTvBoot.ready();
  }
})();
