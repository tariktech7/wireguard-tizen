// Run the actual inline phone UI with a deterministic clock; no TV, pairing data or LAN calls.
'use strict';
const assert = require('assert').strict;
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const html = fs.readFileSync(path.join(__dirname, '../tizen-web/service/companion.html'), 'utf8');
const elements = {}, events = {}, timers = new Map(), requests = [];
let now = 0, nextTimer = 1;
function element() {
  return {textContent:'', className:'', value:'', children:[], addEventListener(){}, appendChild(e){ this.children.push(e); }};
}
for (const id of html.matchAll(/\bid="([^"]+)"/g)) elements[id[1]] = element();
const doc = {hidden:false, getElementById(id){ assert(elements[id], id); return elements[id]; }, createElement:element,
  addEventListener(event, fn){ events[event] = fn; }};
class XHR {
  open(method, url) {this.method=method; this.url=url; this.headers={};}
  setRequestHeader(k,v){this.headers[k]=v;}
  send(body){assert.equal(body, null); requests.push(this);}
  complete(json, status=200) {this.readyState=4; this.status=status; this.responseText=JSON.stringify(json); this.onreadystatechange();}
}
vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], {
  document:doc, location:{search:'?token=test-only-token'}, XMLHttpRequest:XHR, Date:{now:()=>now},
  setInterval(fn, ms){assert.equal(ms,1000); const id=nextTimer++; timers.set(id,fn); return id;},
  clearInterval(id){timers.delete(id);}, setTimeout(){ throw Error('Unexpected delayed work'); }
});
function statusCalls() { return requests.filter(x=>x.url==='/api/status'); }
function profileCalls() { return requests.filter(x=>x.url==='/api/profiles'); }
function latest(){return statusCalls()[statusCalls().length-1];}
function tick(){now+=1000; [...timers.values()].forEach(fn=>fn());}
function visible(value){doc.hidden=!value; events.visibilitychange();}
const sample={state:'connected', activeId:'demo', profileCount:0, rxBytes:1536, txBytes:0, proxyStats:{bytesRelayed:1048576}, endpoint:'test-only-host', setupToken:'test-only-token'};
assert.equal(statusCalls().length,1); tick(); tick(); assert.equal(statusCalls().length,1);
assert.equal(latest().timeout,4000);
latest().complete(sample);
assert.match(elements.wireStats.textContent,/empfangen 1,5 KiB · gesendet 0 B/);
assert.match(elements.relayStats.textContent,/1,0 MiB/);
assert.match(elements.statusText.textContent,/App-Tunnel verbunden/);
assert(!Object.values(elements).some(e=>e.textContent.includes('test-only')));
assert.match(html,/Kein Zähler für den gesamten Fernseher/);
assert.match(html,/<meta name="referrer" content="no-referrer">/);
assert.equal(profileCalls().length,1); profileCalls()[0].complete({profiles:[]});
for(let i=0;i<4;i++){tick(); latest().complete(sample);} assert.equal(profileCalls().length,1);
// An obsolete completion after return to the foreground cannot render or double-schedule.
tick(); const stale=latest(); visible(false); assert.equal(timers.size,0);
const before=statusCalls().length; tick(); assert.equal(statusCalls().length,before);
visible(true); assert.equal(statusCalls().length,before); stale.complete({...sample,rxBytes:999});
assert.equal(statusCalls().length,before+1); assert.match(elements.wireStats.textContent,/keine aktuelle/);
const fresh=latest(); stale.onerror(); assert.equal(statusCalls().length,before+1);
fresh.complete({state:'connected',rxBytes:-1,txBytes:0,proxyStats:{bytesRelayed:null}});
assert.match(elements.wireStats.textContent,/empfangen keine Messung · gesendet 0 B/);
assert.match(elements.relayStats.textContent,/keine Messung/);
if(profileCalls().length>1) profileCalls()[1].complete({profiles:[]});
tick(); const offline=latest(); offline.ontimeout(); offline.complete(sample);
assert.match(elements.statusText.textContent,/nicht verfügbar/);
assert.match(elements.wireStats.textContent,/keine aktuelle/);
assert.match(elements.disconnectBtn.className,/hidden/);
tick(); latest().complete({state:'bad',rxBytes:0,txBytes:0});
assert.match(elements.statusText.textContent,/nicht verfügbar/);
for (const req of requests) {assert.equal(req.method,'GET'); assert.equal(req.headers['X-Setup-Token'],'test-only-token'); assert(!req.url.includes('token'));}
console.log('PASS: companion 1 s single-flight polling, profile caching, visibility races, scoped totals, missing data, offline state and no token in URLs/rendering');
