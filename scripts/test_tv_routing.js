"use strict";

// Deterministic UI contract tests. Execute the real bundled app.js, including
// startup and bound button handlers, against a minimal, virtual TV DOM and
// Samsung/XHR mocks. No sockets, real TV, real profiles or credentials.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = path.join(__dirname, "..");
const app = fs.readFileSync(process.env.WG_UI_TEST_SOURCE || path.join(root, "tizen-web", "app.js"), "utf8");
const index = fs.readFileSync(path.join(root, "tizen-web", "index.html"), "utf8");
// Signed OTA UI updates retain the installed HTML. Freeze the complete original
// element-ID contract of build 5 (4e7e058), including its legacy button text,
// rather than relying on git history being available in a shallow CI checkout.
const legacyIds = ("packaged-css versionTag btnUpdate daemonBadge statusRing statusDot statusLabel " +
  "statusDetail metricHandshake metricRx metricTx metricIp btnToggle btnCheckIp btnNetflix proxyInfo " +
  "btnProxy httpProxyAddr socksProxyAddr qrCanvas setupUrlText setupTokenText btnRefresh profilesList toast").split(" ");
const legacyHtml = legacyIds.map(id => '<div id="' + id + '">' +
  (id === "btnNetflix" ? "Netflix aktualisieren (Experimentell)" :
  id === "btnCheckIp" ? "Heim-IP prüfen" : "") + "</div>").join("\n");

const secret = "SYNTHETIC_PROXY_SECRET_FOR_TEST_ONLY";
const externalProxy = "http://fixture:" + secret + "@proxy.invalid:8888";

class Element {
  constructor() {
    this.handlers = {};
    this.attrs = {};
    this.children = [];
    this.parentNode = null;
    this.style = {};
    this.textContent = "";
    this.classList = { add() {}, remove() {} };
  }
  set innerHTML(value) { for(const child of this.children) child.parentNode=null; this.children = []; }
  appendChild(el) { this.children.push(el); el.parentNode=this; return el; }
  removeChild(el) { this.children=this.children.filter(child=>child!==el); el.parentNode=null; return el; }
  contains(el) { return this===el || this.children.some(child=>child.contains(el)); }
  setAttribute(name, val) { this.attrs[name] = val; if(name==="id") this.id=val; }
  getAttribute(name) { return this.attrs[name] || null; }
  addEventListener(name, callback) { this.handlers[name] = callback; }
  click() {
    if (this.disabled || this.hidden || this.style.display==="none") return;
    assert.equal(typeof this.handlers.click, "function", "Button must have real registered click handler");
    this.handlers.click();
  }
}

function boot(html, opts = {}) {
  const elements = {};
  for (const match of html.matchAll(/\bid="([^"]+)"/g)) {
    const el = elements[match[1]] = new Element();
    const text = html.slice(match.index).match(/^[^>]*>([^<]*)</);
    if (text) el.textContent = text[1];
  }
  const status = Object.assign({
    state: "connected", activeId: "fixture", peerFamily: 6,
    endpoint: "fixture.invalid:51820", rxBytes: 1536, txBytes: 1216,
    proxyStats: { httpHits: 0, connectHits: 0, socksHits: 0, bytesRelayed: 0 }
  }, opts.status);
  const calls = [], writes = [], launches = [], intervals = [], timeouts = [], pending = [];
  let readCount = 0, readValue = opts.readValue === undefined ? "" : opts.readValue;
  let readError = opts.readError, writeError = opts.writeError;
  let ignoreWrites = !!opts.ignoreWrites, statusCode = 200;
  const handlers = {}, allElements = Object.values(elements), body = new Element();
  for(const [id,el] of Object.entries(elements)) {el.id=id;body.appendChild(el);}
  let browserFocus = null, now=0;
  let launchError=opts.launchError, activationError=opts.activationError, delayStatus=false;
  const pendingStatus=[];
  // Minimal synthetic spatial layout, used only to exercise the real D-pad
  // handler. Actual visual layout remains the responsibility of browser QA.
  const navigationPositions = {"btnToggle":0,"btnProxy":100,"act-fixture":200,"btnNetflixCancel":0,"btnNetflixContinue":100};
  function enableNavigation(el, id) {
    el.getBoundingClientRect = function () {
      const x = navigationPositions[id || el.id || el.getAttribute("data-focus-id")];
      return x === undefined || el.hidden || el.style.display==="none" ? {left:0,top:0,width:0,height:0} : {left:x,top:0,width:40,height:30};
    };
    el.focus = function () { browserFocus = el; };
    return el;
  }
  for (const [id,el] of Object.entries(elements)) enableNavigation(el,id);
  function getElement(id) { return allElements.find(el=>el.id===id && body.contains(el)) || null; }
  const document = {
    body,
    getElementById: getElement,
    createElement: () => { const el=enableNavigation(new Element()); allElements.push(el); return el; },
    querySelectorAll: selector => selector === "[data-focus]" && opts.navigation
      ? allElements.filter(el=>body.contains(el)&&el.getBoundingClientRect().width>0)
      : [],
    addEventListener(name, callback) { handlers[name]=callback; }
  };
  const proxyApi = {
    getProxyserverInfo() { readCount++; if (readError) throw readError; return readValue; },
    setProxyserverInfo(id, pass, host, port) {
      writes.push([id, pass, host, port]);
      if (writeError) throw writeError;
      if (!ignoreWrites) readValue = host ? host + ":" + port : "";
    }
  };
  if (opts.noGetter) delete proxyApi.getProxyserverInfo;
  if (opts.noSetter) delete proxyApi.setProxyserverInfo;
  const window = {
    webapis: opts.noApi ? undefined : {network: proxyApi},
    performance: { now:()=>now },
    tizen: opts.noTizen ? undefined : {application: {
      launch(id, success, failure) {
        launches.push(id); if(launchError){ if(failure)failure(launchError); } else if(success)success();
      }
    }}
  };

  function finish(xhr, code, payload) {
    xhr.readyState = 4;
    xhr.status = code;
    xhr.responseText = JSON.stringify(payload);
    xhr.onreadystatechange();
  }
  class Xhr {
    open(method, url) {
      this.method = method;
      const parsed = new URL(url);
      this.endpoint = parsed.pathname;
      this.query = parsed.search;
      assert.equal(parsed.origin, "http://127.0.0.1:8787");
    }
    setRequestHeader() {}
    send(body) {
      const endpoint = this.endpoint;
      calls.push({ method:this.method, endpoint, query:this.query, body: body ? JSON.parse(body) : null });
      if (endpoint === "/api/check-ip" && opts.delayIp) { pending.push(this); return; }
      if (endpoint === "/api/status" && delayStatus) {
        pendingStatus.push({xhr:this,code:statusCode,data:JSON.parse(JSON.stringify(status))});return;
      }
      let response = {}, code = 200;
      if (endpoint === "/api/status") { response = status; code = statusCode; }
      else if (endpoint === "/api/profiles") response = { profiles: opts.profiles || [{id:"fixture",name:"Test profile"}] };
      else if (endpoint === "/api/check-ip") response = {ip:"192.0.2.1"};
      else if (endpoint.endsWith("/activate") && this.method==="POST") {
        if (opts.concurrentConnect && this.query==="?ifIdle=1") {
          status.state="connected";status.activeId="other";
          code=409;response={error:"existing tunnel active"};
        }
        else if (activationError) {code=502;response={error:activationError};}
        else {status.activeId=decodeURIComponent(endpoint.split("/")[3]);if(opts.activationState)status.state=opts.activationState;response={ok:true,activeId:status.activeId};}
      }
      else if (endpoint === "/api/proxy-reset-ack") status.proxyResetPending = false;
      else if (endpoint === "/api/disconnect") status.state = "disconnected";
      finish(this, code, response);
    }
  }
  vm.runInNewContext(app, {window, document, XMLHttpRequest:Xhr, Date,
    setInterval(fn, ms) { intervals.push({fn, ms}); },
    setTimeout(fn, ms) { const t={fn,ms,due:now+ms,ran:false};timeouts.push(t);return t; },
    clearTimeout(id) { if(id)id.ran=true; }
  }, {filename:"app.js",timeout:2000});
  assert.equal(intervals.length, 1, "Real startup must register a status poll");
  function resetCapture() { calls.length = writes.length = launches.length = timeouts.length = 0; readCount = 0; }
  function text(id) { const el=getElement(id);return el?el.textContent:""; }
  function poll(ms=1000) { now+=ms;intervals[0].fn(); }
  function advance(ms) {now+=ms;for(const t of timeouts)if(!t.ran&&t.due<=now){t.ran=true;t.fn();}}
  function click(id) {const el=getElement(id);assert(el,"Missing real UI element "+id);el.click();}
  function key(keyCode, repeat=false) {
    let prevented=false;
    assert.equal(typeof handlers.keydown,"function","Real startup must register a D-pad handler");
    handlers.keydown({keyCode,repeat,preventDefault(){prevented=true;}});
    // Browser's default Enter action independently clicks the active button.
    // Model it to catch the previous accidental double activation.
    if (keyCode === 13 && !prevented && browserFocus) browserFocus.click();
    return prevented;
  }
  function noLeak() {
    const visible = allElements.map(el=>el.textContent).join(" ");
    assert(!JSON.stringify(calls).includes(secret), "proxy credential leaked to API");
    assert(!visible.includes(secret), "proxy credential leaked to UI");
  }
  function exactRequest(method, endpoint) {
    return calls.filter(c => c.method === method && c.endpoint === endpoint);
  }
  return { elements,status,calls,writes,launches,timeouts,pending,resetCapture,text,poll,advance,click,key,noLeak,exactRequest,getElement,
    reads:()=>readCount, setRead: value=>{readValue=value;}, setReadError: e=>{readError=e;},
    setWriteError: e=>{writeError=e;}, setIgnoreWrites: b=>{ignoreWrites=b;}, setStatusCode: code=>{statusCode=code;},
    completeIp:()=>finish(pending.shift(),200,{ip:"192.0.2.1"}),
    setDelayStatus:b=>{delayStatus=b;}, pendingStatus,
    completeStatus:()=>{const p=pendingStatus.shift();finish(p.xhr,p.code,p.data);},
    visibility:hidden=>{document.hidden=hidden;handlers.visibilitychange();}

  };
}
let passed = 0;
function test(name, fn) {
  fn(); passed++;
  console.log("[PASS] " + name);
}

function noAutomaticTeardown(h) {
  assert.equal(h.exactRequest("POST","/api/auto-disconnect").length,0,"never schedule timed disconnect");
  assert.equal(h.exactRequest("POST","/api/disconnect").length,0,"never disconnect active session");
  assert.equal(h.timeouts.filter(t=>t.ms===90000).length,0,"no hidden 90-second timer");
}
function dialogVisible(h) {
  const d=h.getElement("netflixDialog");
  return !!d && d.style.display!=="none";
}
function warning(h, notice) {
  assert(dialogVisible(h),"warning requires a real visible modal");
  assert.equal(h.getElement("btnNetflixContinue").disabled,false,"explicit fallback available only after warning");
  assert.match(h.text("netflixDialogMessage"),notice);
  assert.match(h.text("netflixDialogMessage"),/VPN für Netflix nicht bestätigt/);
  assert.match(h.text("netflixDialogMessage"),/normale TV-Netzwerk/);
}
function launchUnverified(h) {
  assert.deepEqual(h.launches,["org.tizen.netflix-app"],"exactly one external launch");
  assert(!dialogVisible(h),"close dialog after confirmed launch");
  assert.match(h.text("proxyInfo"),/VPN für Netflix nicht bestätigt/);
  noAutomaticTeardown(h);h.noLeak();
}

for (const [markup, html] of [["current",index],["legacy build 5",legacyHtml]]) {
  for (const scenario of [
    ["no network API",{noApi:true},/nicht unterstützt/i,0],
    ["missing getter",{noGetter:true},/nicht unterstützt/i,0],
    ["missing setter",{noSetter:true},/nicht unterstützt/i,0],
    ["signage refuses getter",{readError:new Error("signage apis not supported " + secret)},/nicht unterstützt/i,0],
    ["getter throws unclassified",{readError:new Error(secret)},/nicht prüfbar/i,0],
    ["foreign readback",{readValue:externalProxy},/TV-Proxy unverändert/i,0],
    ["opaque readback",{readValue:{user:"fixture",password:secret}},/nicht prüfbar/i,0],
    ["setter throws",{writeError:new Error(secret)},/nicht bestätigt/i,1],
    ["setter readback mismatch",{ignoreWrites:true},/nicht bestätigt/i,1],
  ]) {
    const [name,opts,notice,writeCount]=scenario;
    test(markup+": "+name+" requires explicit unverified launch",()=>{
      const h=boot(html,opts);
      assert.match(h.text("statusLabel"),/App-Tunnel verbunden/);
      assert.match(h.text("btnNetflix"),/Netflix öffnen/);
      assert.match(h.text("proxyInfo"),/Kein geräteweites VPN.*0 B/);
      assert.deepEqual(h.writes,[]);
      assert.deepEqual(h.launches,[]);
      h.resetCapture();
      h.click("btnNetflix");h.click("btnNetflix");
      warning(h,notice);
      assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,0,"reuse active session");
      assert.equal(h.exactRequest("GET","/api/check-ip").length,0);
      assert.equal(h.exactRequest("GET","/api/status").length,1,"refresh connection once on explicit action");
      assert.equal(h.writes.length,writeCount);
      assert.deepEqual(h.launches,[]);
      noAutomaticTeardown(h);h.noLeak();
      h.poll();h.poll();
      warning(h,notice);
      assert.match(h.text("proxyInfo"),/VPN am Router.*Proxy-Nutzdaten.*0 B/);
      assert.match(h.text("proxyInfo"),notice);
      assert.match(h.text("statusLabel"),/App-Tunnel verbunden/);
      assert.equal(h.writes.length,writeCount,"polling must not repeat proxy setter");
      h.click("btnNetflixContinue");
      launchUnverified(h);
      assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,0);
    });
  }
  test(markup+": supported empty proxy is written and verified before launch",()=>{
    const h=boot(html);h.resetCapture();h.click("btnNetflix");
    assert.deepEqual(h.writes,[["","","127.0.0.1","8080"]]);
    assert.equal(h.reads(),2,"readback before and after the write");
    assert.deepEqual(h.exactRequest("POST","/api/proxy-diag")[0].body,{result:"local-confirmed"});
    assert.match(h.text("btnProxy"),/zurücksetzen/);
    launchUnverified(h);
    assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,0);
    h.poll();assert.equal(h.launches.length,1);
  });
  test(markup+": existing exact local proxy is reused without claiming ownership",()=>{
    const h=boot(html,{readValue:"http://127.0.0.1:8080/"});
    h.resetCapture();h.click("btnNetflix");
    assert.deepEqual(h.writes,[]);
    assert.match(h.text("btnProxy"),/B2B-Proxy setzen/);
    launchUnverified(h);
  });
}
test("warning defaults to cancel; held OK cannot confirm; D-pad explicitly selects fallback",()=>{
  const h=boot(index,{noApi:true,navigation:true});h.click("btnNetflix");
  warning(h,/nicht unterstützt/);
  assert(h.key(13,true));assert.deepEqual(h.launches,[],"held OK must not open");
  assert(h.key(13));assert(!dialogVisible(h));assert.deepEqual(h.launches,[],"fresh OK defaults to cancel");
  h.poll();assert.deepEqual(h.launches,[]);
  h.click("btnNetflix");assert(h.key(39));assert(h.key(13,true));assert.deepEqual(h.launches,[]);
  assert(h.key(13));launchUnverified(h);
});
test("existing connecting session is not activated again; waits for actual connected status",()=>{
  const h=boot(index,{status:{state:"connecting"}});h.resetCapture();
  h.click("btnNetflix");h.click("btnNetflix");h.poll();
  assert(dialogVisible(h));assert(h.getElement("btnNetflixContinue").disabled);
  assert.deepEqual(h.writes,[]);assert.deepEqual(h.launches,[]);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,0);
  h.status.state="connected";h.poll();
  launchUnverified(h);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,0);
});
test("disconnected sole profile activates exactly once, then waits for handshake",()=>{
  const h=boot(index,{status:{state:"disconnected",activeId:""},activationState:"connecting"});
  h.resetCapture();h.click("btnNetflix");h.click("btnNetflix");h.poll();
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,1);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate")[0].query,"?ifIdle=1","never replace a concurrently activated session");
  assert.deepEqual(h.writes,[]);assert.deepEqual(h.launches,[]);assert(h.getElement("btnNetflixContinue").disabled);
  h.status.state="connected";h.poll();launchUnverified(h);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,1);
});
test("concurrent connection is protected by idle-only activation guard",()=>{
  const h=boot(index,{status:{state:"disconnected",activeId:""},concurrentConnect:true});
  h.resetCapture();h.click("btnNetflix");warning(h,/Verbindungsversuch.*fehlgeschlagen/);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,1);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate")[0].query,"?ifIdle=1");
  h.poll();assert.equal(h.status.activeId,"other");assert.equal(h.status.state,"connected");
  assert.deepEqual(h.launches,[]);assert.deepEqual(h.writes,[]);noAutomaticTeardown(h);
});
test("ambiguous profile choice is not guessed",()=>{
  const h=boot(index,{status:{state:"disconnected",activeId:""},profiles:[{id:"a",name:"A"},{id:"b",name:"B"}]});
  h.resetCapture();h.click("btnNetflix");warning(h,/gewünschte WireGuard-Profil auswählen/);
  assert(h.calls.every(c=>c.method==="GET"));assert.deepEqual(h.writes,[]);assert.deepEqual(h.launches,[]);
});
test("missing profile warns and never creates connection",()=>{
  const h=boot(index,{status:{state:"disconnected",activeId:""},profiles:[]});
  h.resetCapture();h.click("btnNetflix");warning(h,/Kein WireGuard-Profil vorhanden/);
  assert(h.calls.every(c=>c.method==="GET"));assert.deepEqual(h.launches,[]);
});
test("activation failure remains explicit and reveals no raw error",()=>{
  const h=boot(index,{status:{state:"disconnected",activeId:""},activationError:secret});
  h.resetCapture();h.click("btnNetflix");warning(h,/Verbindungsversuch.*fehlgeschlagen/);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,1);
  assert.deepEqual(h.writes,[]);assert.deepEqual(h.launches,[]);h.noLeak();noAutomaticTeardown(h);
});
test("connection wait deadline never launches just because handshake arrives later",()=>{
  const h=boot(index,{status:{state:"connecting"}});
  h.resetCapture();h.click("btnNetflix");h.poll(20001);warning(h,/20 Sekunden nicht bestätigt/);
  h.status.state="connected";h.poll();assert.deepEqual(h.launches,[]);assert.deepEqual(h.writes,[]);
  h.click("btnNetflixCancel");h.poll();assert.deepEqual(h.launches,[]);noAutomaticTeardown(h);
});
test("unexpected active profile switch prevents automatic launch",()=>{
  const h=boot(index,{status:{state:"connecting"}});
  h.resetCapture();h.click("btnNetflix");h.status.state="connected";h.status.activeId="other";h.poll();
  warning(h,/aktive Profil hat sich geändert/);assert.deepEqual(h.launches,[]);assert.deepEqual(h.writes,[]);
});
test("cancel while fresh status request pending invalidates delayed response",()=>{
  const h=boot(index);h.resetCapture();h.setDelayStatus(true);h.click("btnNetflix");
  assert.equal(h.pendingStatus.length,1);assert(h.getElement("btnNetflixContinue").disabled);
  h.click("btnNetflixCancel");h.setDelayStatus(false);h.completeStatus();
  assert(!dialogVisible(h));assert.deepEqual(h.writes,[]);assert.deepEqual(h.launches,[]);
  noAutomaticTeardown(h);
});
test("hidden widget cancels in-progress connection workflow without disconnecting",()=>{
  const h=boot(index,{status:{state:"connecting"}});
  h.resetCapture();h.click("btnNetflix");h.visibility(true);h.status.state="connected";h.visibility(false);
  assert(!dialogVisible(h));assert.deepEqual(h.writes,[]);assert.deepEqual(h.launches,[]);
  noAutomaticTeardown(h);
});
test("unsupported native launch is reported without exposing raw error",()=>{
  const h=boot(index,{launchError:new Error(secret)});h.resetCapture();h.click("btnNetflix");
  assert.deepEqual(h.launches,["org.tizen.netflix-app"]);assert(!dialogVisible(h));
  assert.match(h.text("proxyInfo"),/Netflix-Start fehlgeschlagen.*VPN für Netflix nicht bestätigt/);
  noAutomaticTeardown(h);h.noLeak();
});
test("missing tizen launch API gives manual action without false start success",()=>{
  const h=boot(index,{noTizen:true});h.resetCapture();h.click("btnNetflix");
  assert.deepEqual(h.launches,[]);assert(!dialogVisible(h));
  assert.match(h.text("proxyInfo"),/Netflix-Start fehlgeschlagen.*VPN für Netflix nicht bestätigt/);
  noAutomaticTeardown(h);
});
test("proxy traffic is not a Netflix assertion",()=>{
  const h=boot(index,{noApi:true,status:{proxyStats:{httpHits:10,connectHits:99,socksHits:1,bytesRelayed:2*1024*1024}}});
  h.click("btnNetflix");h.poll();
  assert.match(h.text("proxyInfo"),/Proxy-Nutzdaten \(alle Clients\): 2\.00 MiB/);
  assert.match(h.text("proxyInfo"),/VPN am Router/);warning(h,/nicht unterstützt/);
  assert.deepEqual(h.launches,[]);
});

test("unknown counters are not reported as zero", () => {
  const h=boot(legacyHtml,{status:{proxyStats:undefined}});
  assert.match(h.text("proxyInfo"),/keine Messung/);
  h.click("btnNetflix");h.poll();
  assert.match(h.text("proxyInfo"),/keine Messung/);
});

test("only explicit IP check tests app tunnel", () => {
  const h=boot(index);h.resetCapture();h.click("btnCheckIp");
  assert.deepEqual(h.calls.map(c=>[c.method,c.endpoint]),[["GET","/api/check-ip"]]);
  assert.match(h.text("toast"),/Ausgangs-IP dieses App-Tunnels.*kein Test anderer TV-Apps/);
  assert.equal(h.text("metricIp"),"192.0.2.1");
});

test("stale asynchronous IP check cannot restore disconnected IP", () => {
  const h=boot(index,{delayIp:true});h.click("btnCheckIp");
  assert.equal(h.pending.length,1);
  h.status.state="disconnected";h.poll();h.completeIp();
  assert.equal(h.text("metricIp"),"—");
  assert.doesNotMatch(h.text("statusLabel"),/verbunden/);
});

test("direct IP probe refuses disconnected tunnel", () => {
  const h=boot(index,{status:{state:"disconnected"}});
  h.resetCapture();h.click("btnCheckIp");assert.deepEqual(h.calls,[]);
  assert.match(h.text("toast"),/App-Tunnel verbinden/);
});

test("unreachable daemon clears stale metrics and scope", () => {
  const h=boot(index);h.click("btnCheckIp");h.setStatusCode(0);h.poll();
  assert.match(h.text("statusLabel"),/Status unbekannt/);
  assert.equal(h.text("metricRx"),"—");
  assert.equal(h.text("metricTx"),"—");
  assert.equal(h.text("metricIp"),"—");
  assert.match(h.text("proxyInfo"),/keine Messung/);
});

for (const [name, readValue] of [["foreign",externalProxy],["already local","127.0.0.1:8080"],["opaque",{password:secret}]]) {
  test("explicit proxy button does not overwrite " + name + " settings", () => {
    const h=boot(index,{readValue});h.resetCapture();h.click("btnProxy");
    assert.deepEqual(h.writes,[]);
    assert.equal(h.exactRequest("POST","/api/proxy-diag").length,1);
    assert.deepEqual(h.exactRequest("POST","/api/proxy-diag")[0].body,{result:"not-changed"});
    assert.doesNotMatch(h.text("btnProxy"),/zurücksetzen/);
    h.noLeak();
  });
}

test("explicit successful proxy write is verified without claiming Netflix", () => {
  const h=boot(index);h.resetCapture();h.click("btnProxy");
  assert.deepEqual(h.writes,[["","","127.0.0.1","8080"]]);
  assert.equal(h.reads(),2);
  assert.match(h.text("btnProxy"),/zurücksetzen/);
  assert.match(h.text("proxyInfo"),/Ob eine andere App ihn nutzt, ist unbekannt/);
  assert.deepEqual(h.exactRequest("POST","/api/proxy-diag")[0].body,{result:"local-confirmed"});
  h.click("btnNetflix");h.poll();
  assert.equal(h.writes.length,1); launchUnverified(h);
  assert.equal(h.timeouts.length,0);
  h.click("btnProxy");
  assert.deepEqual(h.writes.at(-1),["","","",""]);
  assert.match(h.text("btnProxy"),/B2B-Proxy setzen/);
});

test("nonthrowing proxy setter whose value does not change never confirms success", () => {
  const h=boot(index,{ignoreWrites:true});h.resetCapture();h.click("btnProxy");
  assert.equal(h.writes.length,1);assert.equal(h.reads(),2);
  assert.match(h.text("proxyInfo"),/Proxy nicht bestätigt/);
  assert.match(h.text("btnProxy"),/B2B-Proxy setzen/);
  assert.deepEqual(h.exactRequest("POST","/api/proxy-diag")[0].body,{result:"not-confirmed"});
});

test("throwing manual setter reports generic failure, never raw exception", () => {
  const h=boot(index,{writeError:new Error(secret)});h.resetCapture();h.click("btnProxy");
  assert.equal(h.writes.length,1);
  assert.match(h.text("proxyInfo"),/nicht bestätigt/);
  assert.match(h.text("btnProxy"),/B2B-Proxy setzen/);
  h.noLeak();
});

test("legacy pending cleanup without ownership never touches TV proxy", () => {
  const h=boot(legacyHtml,{status:{proxyResetPending:true},readValue:externalProxy});
  assert.deepEqual(h.writes,[]);
  assert.equal(h.exactRequest("POST","/api/proxy-reset-ack").length,1);
  assert.match(h.text("proxyInfo"),/Alter Timer beendet.*am TV prüfen/);
  h.noLeak();
});

test("owned pending cleanup failure is not acknowledged or retried automatically", () => {
  const h=boot(index);h.click("btnProxy");h.resetCapture();
  h.status.proxyResetPending=true;h.setWriteError(new Error(secret));
  h.poll();h.poll();h.poll();
  assert.equal(h.writes.length,1,"cleanup setter should not repeat after failure");
  assert.equal(h.exactRequest("POST","/api/proxy-reset-ack").length,0,"cleanup failure must not ack");
  assert.match(h.text("proxyInfo"),/Proxy-Rücksetzung offen/);
  assert.match(h.text("btnProxy"),/zurücksetzen/);h.noLeak();
  h.setWriteError(null);h.click("btnProxy");
  assert.equal(h.writes.length,2);
  assert.match(h.text("btnProxy"),/B2B-Proxy setzen/);
  h.poll();
  assert.equal(h.exactRequest("POST","/api/proxy-reset-ack").length,1,"confirmed manual cleanup allows ack");
});

test("changed external proxy is not overwritten during owned manual cleanup", () => {
  const h=boot(index);h.click("btnProxy");h.resetCapture();h.setRead(externalProxy);h.click("btnProxy");
  assert.deepEqual(h.writes,[]);
  assert.match(h.text("proxyInfo"),/Proxy nicht zurückgesetzt/);
  assert.match(h.text("btnProxy"),/B2B-Proxy setzen/);h.noLeak();
});

test("D-pad OK prevents native duplicate click and held activation; profile navigation works", () => {
  const h=boot(index,{navigation:true});
  h.resetCapture();
  assert.equal(h.key(39),true,"Right arrow should move focus from toggle to proxy");
  const prevented=h.key(13);
  assert.deepEqual(h.writes,[["","","127.0.0.1","8080"]],"a single OK must set proxy exactly once");
  assert.equal(prevented,true,"default Enter click must be canceled");
  assert.match(h.text("btnProxy"),/zurücksetzen/);
  assert.equal(h.key(13,true),true);
  assert.equal(h.key(13,true),true);
  assert.equal(h.writes.length,1,"held OK must not toggle the proxy again");
  assert.equal(h.exactRequest("POST","/api/proxy-diag").length,1);
  assert.equal(h.key(39),true,"Right arrow should navigate onward to the profile button");
  assert.equal(h.key(13),true);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,1);
  assert.equal(h.writes.length,1);
  assert.equal(h.key(13,true),true);
  assert.equal(h.exactRequest("POST","/api/profiles/fixture/activate").length,1,"held OK must not reactivate profile");
});

console.log(passed + " UI routing regression cases passed.");
