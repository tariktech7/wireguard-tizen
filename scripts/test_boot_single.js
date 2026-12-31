"use strict";
// Isolated VM probes; no device access or network requests.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const read = f => fs.readFileSync(path.join(__dirname, "..", "tizen-web", f), "utf8");
const boot = read("boot.js"), app = read("app.js");

function probeBoot(status, script, events) {
  const scripts = [], styles = [];
  const win = { addEventListener() {}, removeEventListener() {} };
  const pkg = {disabled:false};
  const doc = { createElement:() => ({}), getElementById:() => pkg,
    body:{appendChild(s) { scripts.push(s.src); if (s.onload) s.onload(); }},
    head:{appendChild(s) { styles.push(s); }, removeChild(s) { styles.splice(styles.indexOf(s),1); }} };
  class Xhr {
    open() {}
    send() {
      this.readyState = 4;
      this.status = status;
      this.responseText = JSON.stringify({script, qrcode:"void 0;", css:"body{}"});
      events.forEach(e => this[e]());
    }
  }
  vm.runInNewContext(boot, {window:win, document:doc, XMLHttpRequest:Xhr, setTimeout:() => 1, clearTimeout() {}});
  return {scripts, win, styles, pkg};
}
const pair = ["qrcode.js","app.js"];
["onerror","ontimeout"].forEach(event => {
  [["onreadystatechange",event],[event,"onreadystatechange"]].forEach(sequence => {
    assert.deepEqual(probeBoot(0,"",sequence).scripts, pair);
  });
});
const ok = probeBoot(200,"this.started=1; this.wgTvBoot.ready();",["onreadystatechange","onreadystatechange","ontimeout"]);
assert.equal(ok.win.started,1); assert.equal(ok.styles.length,1); assert.equal(ok.pkg.disabled,true); assert.deepEqual(ok.scripts,[]);
const rolled = probeBoot(200,"throw Error('startup');",["onreadystatechange","onerror"]);
assert.equal(rolled.win.wgTvBoot.fromUpdate,false); assert.equal(rolled.styles.length,0); assert.equal(rolled.pkg.disabled,false); assert.deepEqual(rolled.scripts,pair);

// Older installed bootloaders can execute the same app.js twice on an error.
// Check the real app's initial polling, listener and timer side effects.
let intervals = 0, requests = 0, listeners = 0;
const elem = {style:{},classList:{add(){},remove(){}},addEventListener(){listeners++;},getAttribute(){return null;},focus(){}};
const document = {getElementById:() => elem,querySelector:() => null,querySelectorAll:() => [],addEventListener(){listeners++;}};
class PendingXhr { open() {} setRequestHeader() {} send(){requests++;} }
const context = vm.createContext({window:{addEventListener(){listeners++;}}, document, XMLHttpRequest:PendingXhr,
  console, setTimeout:() => 1, clearTimeout() {}, setInterval(){intervals++;return 1;}});
vm.runInContext(app,context);
assert.equal(intervals,1); assert.ok(requests>0); assert.ok(listeners>0);
const first = [intervals,requests,listeners];
vm.runInContext(app,context);
assert.deepEqual([intervals,requests,listeners],first);
console.log("PASS: single boot on timeout/error, OTA load and rollback, and legacy duplicate app.js load");
