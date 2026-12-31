/*
 * WireGuard TV UI Bootloader (strict ES5 / Chromium 63)
 * Checks if the local Tizen Web Service has a newer signed UI bundle active.
 * If yes -> injects updated CSS, qrcode.js & app.js (with crash-rollback to packaged files).
 * If no / offline -> loads packaged qrcode.js & app.js directly.
 */
(function () {
  "use strict";

  var API_BASE = "http://127.0.0.1:8787";
  var bootResponseHandled = false, packagedStarted = false;

  function loadScriptSrc(src, cb) {
    var s = document.createElement("script");
    s.src = src;
    s.onload = function () { if (cb) cb(null); };
    s.onerror = function () { if (cb) cb(new Error("Script konnte nicht geladen werden: " + src)); };
    document.body.appendChild(s);
  }

  function loadPackaged() {
    if (packagedStarted) return;
    packagedStarted = true;
    loadScriptSrc("qrcode.js", function () {
      loadScriptSrc("app.js");
    });
  }

  function onBundleUnavailable() {
    if (bootResponseHandled) return;
    bootResponseHandled = true;
    loadPackaged();
  }

  function loadUpdatedBundle(bundle) {
    var styleEl = document.createElement("style");
    styleEl.textContent = bundle.css;
    document.head.appendChild(styleEl);
    var pkgCss = document.getElementById("packaged-css");
    if (pkgCss) pkgCss.disabled = true;

    window.wgTvBoot = {
      version: bundle.version,
      build: bundle.build,
      fromUpdate: true,
      ready: function () {}
    };

    var rolledBack = false;
    function rollback() {
      if (rolledBack) return;
      rolledBack = true;
      if (pkgCss) pkgCss.disabled = false;
      try { document.head.removeChild(styleEl); } catch (e) {}
      window.wgTvBoot.fromUpdate = false;
      loadPackaged();
    }

    var timer = setTimeout(rollback, 8000);
    window.wgTvBoot.ready = function () {
      clearTimeout(timer);
      window.removeEventListener("error", onErr);
    };
    function onErr() {
      clearTimeout(timer);
      window.removeEventListener("error", onErr);
      rollback();
    }
    window.addEventListener("error", onErr);

    try {
      var qFn = new Function(bundle.qrcode);
      qFn.call(window);
      var aFn = new Function(bundle.script);
      aFn.call(window);
    } catch (e) {
      onErr();
    }
  }

  try {
    var xhr = new XMLHttpRequest();
    xhr.open("GET", API_BASE + "/api/ui/bundle", true);
    xhr.timeout = 1200;
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4 || bootResponseHandled) return;
      bootResponseHandled = true;
      if (xhr.status === 200) {
        try {
          var data = JSON.parse(xhr.responseText || "{}");
          if (data && data.script && data.css && data.qrcode) {
            loadUpdatedBundle(data);
            return;
          }
        } catch (e) {}
      }
      loadPackaged();
    };
    xhr.ontimeout = onBundleUnavailable;
    xhr.onerror = onBundleUnavailable;
    xhr.send();
  } catch (e) {
    onBundleUnavailable();
  }
})();
