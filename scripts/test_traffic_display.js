"use strict";

// Offline contract checks for the real TV script. No generated traffic and no
// browser APIs capable of changing the TV or its network are supplied.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const ui = path.join(__dirname, "..", "tizen-web");
const app = fs.readFileSync(process.env.WG_UI_TEST_SOURCE || path.join(ui, "app.js"), "utf8");
const index = fs.readFileSync(path.join(ui, "index.html"), "utf8");
const legacyIds = ("packaged-css versionTag btnUpdate daemonBadge statusRing statusDot statusLabel " +
  "statusDetail metricHandshake metricRx metricTx metricIp btnToggle btnCheckIp btnNetflix proxyInfo " +
  "btnProxy httpProxyAddr socksProxyAddr qrCanvas setupUrlText setupTokenText btnRefresh profilesList toast").split(" ");

function harness(ids, hasPerformance) {
  let now = 1000, hidden = false;
  const requests = [], intervals = new Map(), pending = [], handlers = {};
  class E {
    constructor() { this.textContent = ""; this.style = {}; this.classList = {add() {}, remove() {}}; }
    addEventListener() {} setAttribute() {} getAttribute() { return null; }
    appendChild() {} focus() {} getBoundingClientRect() { return {top:0,left:0,width:0,height:0}; }
  }
  const dom = new Map(ids.map(id => [id, new E()]));
  const document = {
    get hidden() { return hidden; }, get visibilityState() { return hidden ? "hidden" : "visible"; },
    getElementById: id => dom.get(id) || null, querySelector: () => null, querySelectorAll: () => [],
    createElement: () => new E(), addEventListener(type, cb) { handlers[type] = cb; }
  };
  class Xhr {
    open(method, uri) { this.endpoint = new URL(uri).pathname; }
    setRequestHeader() {}
    send() { requests.push(this.endpoint); pending.push(this); }
    abort() { if (pending.includes(this)) pending.splice(pending.indexOf(this), 1); }
  }
  const Clock = class extends Date { static now() { return 1700000000000 + now; } };
  const performance = hasPerformance ? {now: () => now} : undefined;
  let nextId = 0;
  vm.runInNewContext(app, {window:{performance, addEventListener() {}}, document, performance,
    Date:Clock, XMLHttpRequest:Xhr, setTimeout() { return ++nextId; }, clearTimeout() {},
    setInterval(f, ms) { const id=++nextId; intervals.set(id, {f, ms}); return id; },
    clearInterval(id) { intervals.delete(id); }
  }, {filename:"app.js",timeout:2000});
  function outstanding(uri) { return pending.filter(r => r.endpoint === uri).length; }
  function finish(uri, code, data) {
    const i = pending.findIndex(r => r.endpoint === uri);
    assert.notEqual(i, -1, "Request was not issued: " + uri);
    const r = pending.splice(i, 1)[0];
    r.readyState = 4; r.status = code; r.responseText = JSON.stringify(data);
    r.onreadystatechange();
  }
  function tick(timeMs) { now = timeMs; for (const {f} of Array.from(intervals.values())) f(); }
  function sample(timeMs, data = {}, code = 200) {
    now = timeMs;
    if (!outstanding("/api/status")) tick(timeMs);
    assert.equal(outstanding("/api/status"), 1, "Exactly one status request expected");
    finish("/api/status", code, Object.assign({state:"connected",activeId:"A",trafficEpoch:"service:1",trafficServiceEpoch:"service",
      trafficSampleMs:timeMs,rxBytes:0,txBytes:0,proxyStats:{bytesRelayed:0},profileCount:0}, data));
    while (outstanding("/api/profiles")) finish("/api/profiles", 200, {profiles:[]});
  }
  return {dom, requests, pending, intervals, tick, sample, outstanding,
    visibility(isHidden) { hidden=isHidden; if (handlers.visibilitychange) handlers.visibilitychange(); }};
}

// Parse numeric quantities shown to the user, not the underlying raw DTO.
// Distinguish a missing rate from 0 B/s; forbid decimal prefixes for binary units.
function metric(h, id) {
  const value = h.dom.get(id).textContent;
  assert.doesNotMatch(value, /(?:\d|\s)(?:KB|MB|GB|TB)\b/, "Binary scale needs IEC labels: " + value);
  const items = [...value.matchAll(/(-?\d+(?:[.,]\d+)?)\s*(B|KiB|MiB|GiB|TiB)(\/s)?\b/g)];
  const base = {B:1,KiB:1024,MiB:1024**2,GiB:1024**3,TiB:1024**4};
  const get = rate => items.filter(m => Boolean(m[3]) === rate)
    .map(m => Number(m[1].replace(",", ".")) * base[m[2]]);
  return {totals:get(false), rates:get(true), value};
}
function expect(h, id, total, rate) {
  const m=metric(h,id);
  assert.deepEqual(m.totals, total===null ? [] : [total], id + " total: " + m.value);
  assert.deepEqual(m.rates, rate===null ? [] : [rate], id + " rate: " + m.value);
}

const scopes = [
  ["packaged UI", [...index.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]), true],
  ["installed build-5 IDs / OTA JS, Date.now fallback", legacyIds, false]
];
for (const [label, ids, perf] of scopes) {
  const h = harness(ids,perf);
  assert.deepEqual(Array.from(h.intervals.values(), x=>x.ms), [1000], "One 1-second poll");
  h.sample(1000);
  expect(h,"metricRx",0,null); expect(h,"metricTx",0,null); expect(h,"proxyInfo",0,null);
  assert.match(h.dom.get("proxyInfo").textContent, /Proxy-Nutzdaten \(alle Clients\)/);

  // The UI's local clock and authoritative counter clock advance by different
  // amounts; the 3 KiB sample was collected over two seconds, not one.
  h.sample(2000,{trafficSampleMs:3000,rxBytes:3072,txBytes:1536,proxyStats:{bytesRelayed:1024}});
  expect(h,"metricRx",3072,1536); expect(h,"metricTx",1536,768); expect(h,"proxyInfo",1024,512);
  h.sample(3000,{trafficSampleMs:4000,rxBytes:3072,txBytes:1536,proxyStats:{bytesRelayed:1024}});
  expect(h,"metricRx",3072,0); expect(h,"metricTx",1536,0); expect(h,"proxyInfo",1024,0);

  // Same profile, NEW tunnel. New totals can exceed old ones; no invented rate.
  h.sample(4000,{trafficEpoch:"service:2",trafficSampleMs:5000,rxBytes:1024**2,txBytes:4*1024**3,proxyStats:{bytesRelayed:1536}});
  expect(h,"metricRx",1024**2,null); expect(h,"metricTx",4*1024**3,null); expect(h,"proxyInfo",1536,512);
  h.sample(5000,{trafficEpoch:"service:2",trafficSampleMs:6000,rxBytes:256,txBytes:0});
  expect(h,"metricRx",256,null); expect(h,"metricTx",0,null);
  assert.equal(h.requests.filter(r => r==="/api/profiles").length,1,"Do not poll the profile list at 1 Hz");

  for (const [i,invalid] of [null, -2, "512"].entries()) {
    h.sample(6000+i*1000,{rxBytes:invalid,txBytes:invalid,proxyStats:{bytesRelayed:invalid}});
    for (const id of ["metricRx","metricTx","proxyInfo"]) expect(h,id,null,null);
  }
  h.sample(9000,{rxBytes:4096,txBytes:4096}); expect(h,"metricRx",4096,null);
  h.sample(20000,{rxBytes:8192,txBytes:8192}); expect(h,"metricRx",8192,null); // stale gap

  h.tick(21000); h.tick(22000); h.tick(23000);
  assert.equal(h.outstanding("/api/status"),1,"Slow service must not accumulate status requests");
  const xhr=h.pending.find(r=>r.endpoint==="/api/status");
  assert.ok(xhr.timeout>0 && xhr.timeout<=4000, "Slow status call must be bounded");
  h.pending.splice(h.pending.indexOf(xhr),1);
  xhr.ontimeout();
  for (const id of ["metricRx","metricTx","proxyInfo"]) expect(h,id,null,null);
  h.tick(24000);
  assert.equal(h.outstanding("/api/status"),1,"Timeout must free the next polling slot");
  // A stale readyState event after timeout must not reinstall obsolete counters.
  xhr.readyState=4; xhr.status=200;
  xhr.responseText=JSON.stringify({state:"connected",rxBytes:999,txBytes:999});
  xhr.onreadystatechange();
  for (const id of ["metricRx","metricTx","proxyInfo"]) expect(h,id,null,null);
  h.sample(24500,{rxBytes:512,txBytes:32}); expect(h,"metricRx",512,null);

  h.visibility(true); h.tick(25500);
  assert.equal(h.outstanding("/api/status"),0,"No 1 Hz loop when the TV app is hidden");
  h.visibility(false);
  assert.equal(h.outstanding("/api/status"),1,"Resume samples immediately");
  h.sample(26500,{state:"disconnected",rxBytes:8192,txBytes:1024});
  expect(h,"metricRx",null,null); expect(h,"metricTx",null,null);
  h.sample(27500,{activeId:"B",rxBytes:512,txBytes:32});
  expect(h,"metricRx",512,null); expect(h,"metricTx",32,null);
  h.sample(28500,{},503);
  for (const id of ["metricRx","metricTx","proxyInfo"]) expect(h,id,null,null);

  // Old server without stable epochs: show reliable totals, never guess a rate.
  const older=harness(ids,perf);
  older.sample(1000,{trafficServiceEpoch:undefined,trafficEpoch:undefined,trafficSampleMs:undefined});
  older.sample(2500,{trafficServiceEpoch:undefined,trafficEpoch:undefined,trafficSampleMs:undefined,rxBytes:1536,txBytes:384});
  expect(older,"metricRx",1536,null); expect(older,"metricTx",384,null);
  // Epoch-aware service without an uptime field: use actual elapsed local time.
  const fallback=harness(ids,perf);
  fallback.sample(1000,{trafficSampleMs:undefined});
  fallback.sample(2500,{trafficSampleMs:undefined,rxBytes:1536,txBytes:384});
  expect(fallback,"metricRx",1536,1024); expect(fallback,"metricTx",384,256);
  console.log("PASS: traffic display and foreground polling: " + label);
}
