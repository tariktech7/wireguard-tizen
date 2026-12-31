// Local functional checks: no TV, VPN peer, files, real destinations or keys needed.
"use strict";
const assert = require("node:assert/strict");
const net = require("node:net");
const proxy = require("../tizen-web/service/proxy");
const WireGuardClient = require("../tizen-web/service/wg").WireGuardClient;
const loopback = "127.0.0.1";

function checkTransport() {
  const wg = new WireGuardClient();
  wg.peerIp = loopback;
  wg.peerPort = 12345;
  const frame = Buffer.alloc(96);
  const cbs = [];
  let sock = { send: (b, off, len, port, ip, cb) => cbs.push(cb) };
  assert.equal(wg.sendRaw(frame, true), false);
  wg.socket = sock;
  assert.equal(wg.sendRaw(frame, true), true);
  assert.equal(wg.txBytes, 0, "queued but not yet accepted by socket");
  cbs.shift()(null);
  assert.equal(wg.txBytes, frame.length);
  wg.sendRaw(frame); // handshake/control, not transport data
  cbs.shift()(null);
  wg.sendRaw(frame, true);
  cbs.shift()(new Error("send failed"));
  assert.equal(wg.txBytes, frame.length, "do not count control or rejected UDP sends");
  wg.sendRaw(frame, true);
  wg.socket = { send: () => { throw new Error("sync failure"); } };
  cbs.shift()(null);
  assert.equal(wg.sendRaw(frame, true), false);
  assert.equal(wg.txBytes, frame.length, "ignore stale socket and synchronous failures");
}

function listen(srv) {
  return new Promise((ok, fail) => {
    srv.once("error", fail);
    srv.listen(0, loopback, () => { srv.removeListener("error", fail); ok(srv.address().port); });
  });
}
function close(srv) { return new Promise(resolve => srv.close(resolve)); }

async function runProxyCase(stats, test) {
  const data = Buffer.alloc(test.bodyLength || 0, 0x61);
  const reply = Buffer.from(test.reply);
  let seen = Buffer.alloc(0);
  let target = null;
  let responseSent = false;
  const accepted = [];
  const origin = net.createServer({allowHalfOpen: true}, socket => {
    accepted.push(socket);
    socket.on("data", chunk => {
      seen = Buffer.concat([seen, chunk]);
      let start = 0;
      if (test.type === "http") {
        const head = seen.indexOf("\r\n\r\n");
        if (head < 0) return;
        start = head + 4;
      }
      if (!responseSent && seen.length - start === data.length) {
        responseSent = true;
        socket.end(reply);
      }
    });
  });
  const originPort = await listen(origin);
  const stack = { connectTCP: (host, port, cb) => {
    target = host + ":" + port;
    const upstream = net.createConnection(originPort, loopback, () => cb(null, upstream));
    accepted.push(upstream);
  }};
  const server = test.type === "socks" ? proxy.createSOCKS5Proxy(stack, stats) : proxy.createHTTPProxy(stack, stats);
  const proxyPort = await listen(server);
  const up0 = stats.bytesUp, down0 = stats.bytesDown;
  const chunks = [];
  try {
    await new Promise((ok, fail) => {
      const sock = net.createConnection(proxyPort, loopback, () => {
        let header;
        if (test.type === "http") {
          header = Buffer.from("POST http://fixture.test/path?q=1 HTTP/1.1\r\nHost: fixture.test\r\nContent-Length: " + data.length + "\r\nProxy-Connection: keep-alive\r\n\r\n");
        } else if (test.type === "connect") {
          header = Buffer.from("CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n");
        } else {
          header = Buffer.concat([Buffer.from([5,1,0, 5,1,0,3,12]), Buffer.from("fixture.test"), Buffer.from([1,187])]);
        }
        sock.write(Buffer.concat([header, data]));
      });
      accepted.push(sock);
      sock.setTimeout(3000, () => sock.destroy(new Error("loopback timed out: " + test.type)));
      sock.on("error", fail);
      sock.on("data", ch => chunks.push(ch));
      sock.on("end", ok);
    });
    const output = Buffer.concat(chunks);
    const prefix = test.type === "connect" ? Buffer.from("HTTP/1.1 200 Connection Established\r\n\r\n") :
      test.type === "socks" ? Buffer.from([5,0,5,0,0,1,0,0,0,0,0,0]) : Buffer.alloc(0);
    assert.deepEqual(output, Buffer.concat([prefix, reply]));
    if (test.type === "http") {
      const h = seen.subarray(0, seen.indexOf("\r\n\r\n")+4).toString();
      assert.match(h, /^POST \/path\?q=1 HTTP\/1.1\r\n/);
      assert.doesNotMatch(h, /proxy-connection/i);
      assert.deepEqual(seen.subarray(h.length), data);
    } else assert.deepEqual(seen, data);
    assert.equal(target, test.type === "http" ? "fixture.test:80" : test.type === "socks" ? "fixture.test:443" : "::1:443");
    assert.equal(stats.bytesUp - up0, seen.length, test.type + " origin-facing upload bytes");
    assert.equal(stats.bytesDown - down0, reply.length, test.type + " origin-facing download bytes");
    assert.equal(stats.bytesRelayed, stats.bytesUp + stats.bytesDown);
  } finally {
    accepted.forEach(s => s.destroy());
    await Promise.all([close(server),close(origin)]);
  }
}

async function checkFailure(stats) {
  const snapshot = [stats.bytesUp, stats.bytesDown, stats.bytesRelayed];
  const server = proxy.createHTTPProxy({ connectTCP: (_host, _port, cb) => cb(new Error("test fixture offline")) }, stats);
  const p = await listen(server);
  try {
    await new Promise((ok, fail) => {
      const sock = net.createConnection(p, loopback, () => sock.write("CONNECT fixture.test:443 HTTP/1.1\r\n\r\n"));
      let output = "";
      sock.on("data", buf => { output += buf; });
      sock.on("end", () => { try { assert.match(output, /502 Bad Gateway/); ok(); } catch(e) { fail(e); }});
      sock.on("error", fail);
    });
    assert.equal(stats.errors, 1);
    assert.deepEqual([stats.bytesUp, stats.bytesDown, stats.bytesRelayed], snapshot, "local 502 is not forwarded traffic");
  } finally { await close(server); }
}

(async function () {
  checkTransport();
  const stats = proxy.createStats();
  assert.deepEqual([stats.bytesUp, stats.bytesDown, stats.bytesRelayed], [0,0,0]);
  await runProxyCase(stats, {type:"http", bodyLength:96*1024, reply:"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG"});
  await runProxyCase(stats, {type:"connect", bodyLength:128, reply:"tls-reply"});
  await runProxyCase(stats, {type:"socks", bodyLength:97, reply:"socks-reply"});
  await checkFailure(stats);
  assert.deepEqual([stats.httpHits,stats.connectHits,stats.socksHits], [1,2,1]);
  console.log("PASS: UDP TX completions/errors/stale sockets + exact HTTP/CONNECT/SOCKS5 stream totals and directions.");
})().catch(err => { console.error(err); process.exitCode = 1; });
