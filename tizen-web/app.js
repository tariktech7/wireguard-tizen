(function () {
  "use strict";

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
    proxyApplied: false,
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

  function formatBytes(n) {
    var v = Number(n || 0);
    if (v < 1024) return v + " B";
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + " KB";
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(2) + " MB";
    return (v / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }

  function formatHandshake(unixSec) {
    if (!unixSec) return "—";
    var age = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
    if (age < 60) return "vor " + age + " s";
    if (age < 3600) return "vor " + Math.floor(age / 60) + " min";
    return "vor " + Math.floor(age / 3600) + " h";
  }

  function xhrJSON(method, path, body, cb) {
    var xhr = new XMLHttpRequest();
    xhr.open(method, API_BASE + path, true);
    xhr.timeout = 15000;
    xhr.setRequestHeader("Content-Type", "application/json");
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) return;
      if (xhr.status === 0) {
        cb(new Error("Dienst nicht erreichbar"));
        return;
      }
      var data = {};
      try { data = JSON.parse(xhr.responseText || "{}"); } catch (e) { data = {}; }
      if (xhr.status >= 200 && xhr.status < 300) cb(null, data);
      else cb(new Error(data.error || ("HTTP " + xhr.status)), data);
    };
    xhr.ontimeout = function () { cb(new Error("Zeitüberschreitung")); };
    xhr.onerror = function () { cb(new Error("Dienst nicht erreichbar")); };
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
      el.label.textContent = "Verbunden";
      el.btnToggle.textContent = "Trennen";
      el.btnToggle.className = "btn danger focusable";
    } else if (state.vpnState === "connecting") {
      el.label.textContent = "Verbindet…";
      el.btnToggle.textContent = "Trennen";
      el.btnToggle.className = "btn danger focusable";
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
    el.btnProxy.textContent = state.proxyApplied ? "Proxy zurücksetzen" : "Proxy setzen";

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

  function clearSystemProxy(cb) {
    var netApi = window.webapis && window.webapis.network;
    if (netApi && typeof netApi.setProxyserverInfo === "function") {
      try { netApi.setProxyserverInfo("", "", "", ""); } catch (e) {}
    }
    state.proxyApplied = false;
    el.proxyInfo.textContent = "System-Proxy zurückgesetzt.";
    renderStatus();
    if (cb) cb();
  }

  function reportProxyDiag(diag) {
    xhrJSON("POST", "/api/proxy-diag", diag, function () {});
  }

  function readProxyInfoSafe(netApi) {
    if (!netApi || typeof netApi.getProxyserverInfo !== "function") return null;
    try { return netApi.getProxyserverInfo(); } catch (e) { return "ERR: " + (e.message || e); }
  }

  function applySystemProxy() {
    var netApi = window.webapis && window.webapis.network;
    if (!netApi || typeof netApi.setProxyserverInfo !== "function") {
      el.proxyInfo.textContent = "webapis.network.setProxyserverInfo auf diesem Gerät nicht verfügbar.";
      toast("System-Proxy API nur auf echtem Samsung Tizen TV verfügbar.");
      reportProxyDiag({ available: false, methodTried: "none", before: null, after: null, error: "API missing" });
      return false;
    }
    var before = readProxyInfoSafe(netApi);
    var parts = state.httpProxy.split(":");
    var host = parts[0] || "127.0.0.1";
    var port = parts[1] || "8080";
    // Laut Samsung-Doku erwartet url das "http://"-Schema
    var urlWithScheme = host.indexOf("http://") === 0 ? host : ("http://" + host);
    try {
      netApi.setProxyserverInfo("", "", urlWithScheme, port);
      var after = readProxyInfoSafe(netApi);
      state.proxyApplied = true;
      el.proxyInfo.textContent = "Proxy gesetzt (" + urlWithScheme + ":" + port + "). Treffer-Zähler prüfen!";
      toast("System-Proxy aktiviert (" + urlWithScheme + ":" + port + ").");
      reportProxyDiag({ available: true, methodTried: urlWithScheme + ":" + port, before: before, after: after, error: "" });
      renderStatus();
      return true;
    } catch (e) {
      el.proxyInfo.textContent = "API-Fehler: " + (e.message || e.code || e);
      toast("System-Proxy konnte nicht gesetzt werden.");
      reportProxyDiag({ available: true, methodTried: urlWithScheme + ":" + port, before: before, after: null, error: String(e.message || e.code || e) });
      return false;
    }
  }

  function toggleSystemProxy() {
    if (!state.proxyApplied) applySystemProxy();
    else clearSystemProxy(function () { toast("System-Proxy zurückgesetzt."); });
  }

  function refreshAll() {
    xhrJSON("GET", "/api/status", null, function (err, d) {
      if (err) {
        state.daemonOnline = false;
        el.detail.textContent = "Warte auf WireGuard-Dienst (127.0.0.1:8787)…";
        renderStatus();
        renderQR();
        startBackgroundService();
        return;
      }

      state.daemonOnline = true;
      state.vpnState = d.state || "disconnected";
      state.activeId = d.activeId || "";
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
      el.rx.textContent = formatBytes(d.rxBytes);
      el.tx.textContent = formatBytes(d.txBytes);

      if (d.proxyStats && (d.proxyStats.httpHits || d.proxyStats.connectHits || d.proxyStats.socksHits || d.proxyStats.errors)) {
        el.proxyInfo.textContent = "Proxy-Treffer: " + d.proxyStats.httpHits + " HTTP / " +
          d.proxyStats.connectHits + " HTTPS / " + d.proxyStats.socksHits + " SOCKS" +
          (d.proxyStats.errors ? (" · Fehler: " + d.proxyStats.errors) : "");
      }

      if (d.proxyResetPending) {
        clearSystemProxy(function () {
          xhrJSON("POST", "/api/proxy-reset-ack", {}, function () {});
          toast("Auto-Trennung abgeschlossen: Tunnel & Proxy zurückgesetzt.");
        });
      }

      renderStatus();
      renderQR();
    });

    xhrJSON("GET", "/api/profiles", null, function (err, d) {
      if (!err && d && d.profiles) {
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
    toast("Verbinde mit „" + name + "“…");
    xhrJSON("POST", "/api/profiles/" + encodeURIComponent(id) + "/activate", {}, function (err) {
      if (err) toast("Fehler: " + err.message);
      else toast("Handshake gestartet für „" + name + "“…");
      setTimeout(refreshAll, 700);
    });
  }

  function deleteProfile(id, name) {
    if (!state.daemonOnline) return;
    xhrJSON("DELETE", "/api/profiles/" + encodeURIComponent(id), null, function (err) {
      if (err) toast("Fehler: " + err.message);
      else toast("Profil „" + name + "“ gelöscht.");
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
        if (state.proxyApplied) clearSystemProxy();
        toast("WireGuard-Tunnel getrennt.");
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
    toast("Prüfe öffentliche IP durch den WireGuard-Tunnel…");
    xhrJSON("GET", "/api/check-ip", null, function (err, d) {
      if (err) {
        el.ip.textContent = "Fehler";
        toast("IP-Check fehlgeschlagen: " + err.message);
        return;
      }
      el.ip.textContent = d.ip || "—";
      toast("Tunnel-Ausgangs-IP: " + d.ip);
    });
  }

  function waitForHandshake(maxWaitMs, cb) {
    var deadline = Date.now() + maxWaitMs;
    function poll() {
      xhrJSON("GET", "/api/status", null, function (err, d) {
        if (!err && d && d.state === "connected") { cb(null); return; }
        if (Date.now() >= deadline) { cb(new Error("WireGuard-Handshake Timeout")); return; }
        setTimeout(poll, 700);
      });
    }
    poll();
  }

  function updateNetflix() {
    if (!state.daemonOnline) { toast("Hintergrunddienst läuft nicht."); return; }
    if (!state.profiles.length) { toast("Bitte zuerst ein FRITZ!Box-Profil per QR-Code senden."); return; }
    var target = state.profiles[0];
    for (var i = 0; i < state.profiles.length; i++) {
      if (state.profiles[i].id === state.activeId) { target = state.profiles[i]; break; }
    }

    toast("1/4 Verbinde mit „" + target.name + "“…");
    xhrJSON("POST", "/api/profiles/" + encodeURIComponent(target.id) + "/activate", {}, function (err) {
      if (err) { toast("Netflix-Check-in abgebrochen: " + err.message); return; }
      waitForHandshake(15000, function (hsErr) {
        if (hsErr) { toast("Netflix-Check-in abgebrochen: " + hsErr.message); return; }
        toast("2/4 Prüfe Heimnetz-IP durch den Tunnel…");
        xhrJSON("GET", "/api/check-ip", null, function (ipErr, ipData) {
          if (ipErr) {
            toast("Warnung: IP-Check fehlgeschlagen (" + ipErr.message + ")");
          } else {
            el.ip.textContent = ipData.ip || "—";
            toast("3/4 Heim-IP aktiv (" + ipData.ip + "). Setze 90-s-Timer…");
          }
          if (!state.proxyApplied) applySystemProxy();
          xhrJSON("POST", "/api/auto-disconnect", { seconds: 90 }, function () {
            refreshAll();
            if (window.tizen && window.tizen.application && typeof window.tizen.application.launch === "function") {
              toast("4/4 Öffne Netflix (Tunnel trennt automatisch nach 90 s)…");
              try {
                window.tizen.application.launch(
                  "org.tizen.netflix-app",
                  function () { toast("Netflix gestartet. VPN trennt nach 90 s automatisch."); },
                  function (lErr) { toast("Netflix konnte nicht gestartet werden: " + (lErr.message || lErr)); }
                );
              } catch (e) {
                toast("Netflix-Start fehlgeschlagen: " + e.message);
              }
            } else {
              toast("Tunnel & 90-s-Timer aktiv (Netflix-Start nur am TV verfügbar).");
            }
          });
        });
      });
    });
  }

  // =====================================================================
  // Echte 2D-Spatial-D-Pad-Navigation (Hoch/Runter/Links/Rechts nach Position!)
  // =====================================================================
  var currentFocused = null;

  function getFocusables() {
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
    if (code === 37) { ev.preventDefault(); moveFocusSpatial("left"); }
    else if (code === 38) { ev.preventDefault(); moveFocusSpatial("up"); }
    else if (code === 39) { ev.preventDefault(); moveFocusSpatial("right"); }
    else if (code === 40) { ev.preventDefault(); moveFocusSpatial("down"); }
    else if (code === 13) {
      if (currentFocused) currentFocused.click();
    } else if (code === 10009) {
      if (window.tizen && window.tizen.application) {
        window.tizen.application.getCurrentApplication().exit();
      }
    }
  });

  el.btnUpdate.addEventListener("click", handleUpdateButton);
  el.btnToggle.addEventListener("click", toggleConnection);
  el.btnCheckIp.addEventListener("click", checkIp);
  el.btnNetflix.addEventListener("click", updateNetflix);
  el.btnProxy.addEventListener("click", toggleSystemProxy);
  el.btnRefresh.addEventListener("click", function () {
    toast("Aktualisiere…");
    refreshAll();
  });

  renderStatus();
  renderQR();
  setFocus(el.btnToggle);
  refreshAll();
  setInterval(refreshAll, 3000);

  if (window.wgTvBoot && typeof window.wgTvBoot.ready === "function") {
    window.wgTvBoot.ready();
  }
})();
