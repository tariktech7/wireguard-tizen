"use strict";

// Exercise both real HTTP endpoints with a fresh data dir and ephemeral,
// loopback-only sockets. Never load a TV or a user's connection profile.
const assert = require("assert");
const fs = require("fs");
const http = require("http");
const net = require("net");
const os = require("os");
const path = require("path");
const server = require("../tizen-web/service/server");

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wg-proxy-diag-"));
  const orig = net.Server.prototype.listen;
  const interfaces = os.networkInterfaces;
  os.networkInterfaces = () => ({});
  let api;
  net.Server.prototype.listen = function (port, host, cb) {
    if (host === "0.0.0.0") api = this;
    return orig.call(this, 0, "127.0.0.1", cb);
  };
  try {
    await new Promise(resolve => server.start({
      getDataDir: () => dir,
      getUpdateStatus: () => ({ runningVersion: "fixture" })
    }, resolve));
    net.Server.prototype.listen = orig;
    function req(method, endpoint, input) {
      return new Promise((resolve, reject) => {
        const r = http.request({
          host: "127.0.0.1", port: api.address().port, method, path: endpoint,
          headers: {"Content-Type": "application/json"}, agent: false
        }, res => {
          let body = "";
          res.setEncoding("utf8").on("data", chunk => { body += chunk; });
          res.on("end", () => resolve({status: res.statusCode, data: JSON.parse(body)}));
        });
        r.on("error", reject);
        r.end(input === undefined ? undefined : JSON.stringify(input));
      });
    }
    const post = input => req("POST", "/api/proxy-diag", input);
    const status = async () => (await req("GET", "/api/status")).data;
    const secret = "PRIVATE_FIXTURE_ONLY";
    const raw = "http://fixture:" + secret + "@proxy.invalid/";
    assert.strictEqual((await post({
      available: true, methodTried: raw, before: raw, after: { password: secret },
      credentials: secret, error: "error " + raw
    })).status, 200);
    const old = await status();
    assert.deepStrictEqual(old.proxyDiag, {
      available: true, methodTried: "setProxyserverInfo", before: null, after: null,
      error: "proxy-operation-failed"
    });
    assert(!JSON.stringify(old).includes(secret));
    for (const result of ["tunnel-unavailable", "not-changed", "not-confirmed", "local-confirmed", "empty"]) {
      assert.strictEqual((await post({result, before: raw, error: secret})).status, 200);
      assert.deepStrictEqual((await status()).proxyDiag, {result});
    }
    assert.strictEqual((await post({ available: false, error: "API missing" })).status, 200);
    assert.deepStrictEqual((await status()).proxyDiag, {
      available: false, methodTried: "none", before: null, after: null, error: "API missing"
    });
    assert.strictEqual((await post({result: secret})).status, 200);
    assert(!JSON.stringify((await status()).proxyDiag).includes(secret));
    assert.strictEqual((await post([secret])).status, 400);
    console.log("[PASS] Proxy diagnostics: legacy redaction, allowed results, invalid input");
  } finally {
    net.Server.prototype.listen = orig;
    os.networkInterfaces = interfaces;
    server.stop();
    fs.rmSync(dir, {recursive: true, force: true});
  }
}
main().catch(e => { console.error(e); process.exitCode = 1; });
