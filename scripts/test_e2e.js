/*
 * Full End-to-End Test Suite for WireGuard TV (.wgt)
 * Verifies:
 *   1. Strict ES5 / Node 4.4.3 / Chromium 63 syntax compatibility
 *   2. RFC 7693 BLAKE2s, RFC 7748 X25519, RFC 8439 ChaCha20-Poly1305 & native Node crypto interop
 *   3. FRITZ!Box WireGuard .conf parser
 *   4. QR-Code exact payload decode (Version 1-6, ECC L, Mask 0)
 *   5. Live end-to-end WireGuard Noise_IKpsk2 handshake against an INDEPENDENT peer (native Node crypto)
 *      + DNS-over-WireGuard + TCP 3-way handshake + HTTP /api/check-ip
 *      + HTTP Proxy (127.0.0.1:18080) + SOCKS5 Proxy (127.0.0.1:11080)
 *      + Auto-Disconnect + proxyResetPending flag
 */
"use strict";

const assert = require("assert");
const crypto = require("crypto");
const dgram = require("dgram");
const fs = require("fs");
const http = require("http");
const net = require("net");
const os = require("os");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
const WGT_DIR = path.join(ROOT, "tizen-web");
const wgCrypto = require(path.join(WGT_DIR, "service", "crypto.js"));
const wgConfig = require(path.join(WGT_DIR, "service", "config.js"));
const nsMod = require(path.join(WGT_DIR, "service", "netstack.js"));

function stripCommentsAndStrings(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/[^\n]*/g, "")
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''");
}

function testES5Compatibility() {
  const files = [
    path.join(WGT_DIR, "boot.js"),
    path.join(WGT_DIR, "qrcode.js"),
    path.join(WGT_DIR, "app.js"),
    path.join(WGT_DIR, "service", "crypto.js"),
    path.join(WGT_DIR, "service", "config.js"),
    path.join(WGT_DIR, "service", "wg.js"),
    path.join(WGT_DIR, "service", "netstack.js"),
    path.join(WGT_DIR, "service", "proxy.js"),
    path.join(WGT_DIR, "service", "server.js"),
    path.join(WGT_DIR, "service", "index.js")
  ];

  const html = fs.readFileSync(path.join(WGT_DIR, "service", "companion.html"), "utf8");
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert(scriptMatch, "companion.html inline script missing");

  const sources = files.map((f) => ({ name: path.relative(ROOT, f), code: fs.readFileSync(f, "utf8") }));
  sources.push({ name: "companion.html <script>", code: scriptMatch[1] });

  const forbidden = [
    { name: "let declaration", re: /\blet\s+[a-zA-Z_$]/ },
    { name: "const declaration", re: /\bconst\s+[a-zA-Z_$]/ },
    { name: "arrow function", re: /=>/ },
    { name: "async/await", re: /\b(async|await)\b/ },
    { name: "class keyword", re: /\bclass\s+[A-Z]/ },
    { name: "template literal", re: /`/ },
    { name: "optional chaining", re: /\?\./ },
    { name: "nullish coalescing", re: /\?\?/ },
    { name: "BigInt", re: /\bBigInt\b/ },
    { name: "Array.from", re: /\bArray\.from\b/ }
  ];

  for (const s of sources) {
    // Parse syntax
    new vm.Script(s.code, { filename: s.name });
    const stripped = stripCommentsAndStrings(s.code);
    for (const rule of forbidden) {
      assert(!rule.re.test(stripped), `ES6+ feature "${rule.name}" found in ${s.name}`);
    }
  }
  console.log("[PASS] 1/5 ES5 / Node 4.4.3 / Chromium 63 syntax audit (" + sources.length + " scripts)");
}

function testCryptoRFCVectors() {
  // RFC 7693 BLAKE2s("abc")
  const b2Empty = wgCrypto.blake2sHash(Buffer.alloc(0)).toString("hex");
  assert.strictEqual(b2Empty, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
  const b2Abc = wgCrypto.blake2sHash(Buffer.from("abc")).toString("hex");
  assert.strictEqual(b2Abc, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");

  // RFC 7748 Section 6.1 X25519 Test Vector
  const alicePriv = Buffer.from("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "hex");
  const alicePubWant = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
  const bobPriv = Buffer.from("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "hex");
  const bobPubWant = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
  const sharedWant = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

  const alicePub = wgCrypto.publicKeyFromPrivate(alicePriv);
  const bobPub = wgCrypto.publicKeyFromPrivate(bobPriv);
  assert.strictEqual(alicePub.toString("hex"), alicePubWant);
  assert.strictEqual(bobPub.toString("hex"), bobPubWant);
  assert.strictEqual(wgCrypto.x25519(alicePriv, bobPub).toString("hex"), sharedWant);
  assert.strictEqual(wgCrypto.x25519(bobPriv, alicePub).toString("hex"), sharedWant);

  // Cross-check X25519 against Node.js native OpenSSL crypto
  const nativeKP = crypto.generateKeyPairSync("x25519");
  const nativePubRaw = nativeKP.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const nativePrivRaw = nativeKP.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32);
  assert.strictEqual(wgCrypto.publicKeyFromPrivate(nativePrivRaw).toString("hex"), nativePubRaw.toString("hex"));

  // RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD Test Vector
  const key = Buffer.from("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", "hex");
  const nonce = Buffer.from("070000004041424344454647", "hex");
  const aad = Buffer.from("50515253c0c1c2c3c4c5c6c7", "hex");
  const pt = Buffer.from(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
  );
  const wantCt = Buffer.from(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
    "hex"
  );
  const wantTag = Buffer.from("1ae10b594f09e26a7e902ecbd0600691", "hex");

  const sealed = wgCrypto.aeadSeal(key, nonce, pt, aad);
  assert.strictEqual(sealed.toString("hex"), Buffer.concat([wantCt, wantTag]).toString("hex"));
  const opened = wgCrypto.aeadOpen(key, nonce, sealed, aad);
  assert.strictEqual(opened.toString("utf8"), pt.toString("utf8"));

  // Tamper check
  const bad = Buffer.from(sealed);
  bad[5] ^= 1;
  assert.strictEqual(wgCrypto.aeadOpen(key, nonce, bad, aad), null);

  // Interop with Node native chacha20-poly1305
  const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const nct = Buffer.concat([cipher.update(pt), cipher.final()]);
  const ntag = cipher.getAuthTag();
  assert.strictEqual(sealed.toString("hex"), Buffer.concat([nct, ntag]).toString("hex"));

  // TAI64N strict monotonicity & exact upper word
  const t1 = wgCrypto.tai64nNow();
  const t2 = wgCrypto.tai64nNow();
  assert.strictEqual(t1.readUInt32BE(0), 0x40000000);
  assert(Buffer.compare(t2, t1) > 0, "TAI64N timestamps must be strictly increasing");

  console.log("[PASS] 2/5 RFC 7693 BLAKE2s, RFC 7748 X25519, RFC 8439 ChaCha20-Poly1305 & TAI64N");
}

function testConfigParser() {
  const sample = [
    "[Interface]",
    "PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    "Address = 192.168.178.201/24, fd28:4d05:8fc4::203/64",
    "DNS = 192.168.178.1, fritz.box",
    "",
    "[Peer]",
    "PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    "PresharedKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
    "AllowedIPs = 192.168.178.0/24, 0.0.0.0/0",
    "Endpoint = 203.0.113.10:51820",
    "PersistentKeepalive = 25"
  ].join("\n");
  const cfg = wgConfig.parseWGConfig(sample);
  assert.strictEqual(cfg.ipv4, "192.168.178.201");
  assert.deepStrictEqual(cfg.dns, ["192.168.178.1"]);
  assert.strictEqual(cfg.endpoint.host, "203.0.113.10");
  assert.strictEqual(cfg.endpoint.port, 51820);
  assert.throws(() => wgConfig.parseWGConfig("[Interface]\nAddress = 10.0.0.2/24"));
  console.log("[PASS] 3/5 FRITZ!Box WireGuard .conf parser");
}

function testQRCodeExactDecode() {
  const ctx = { window: {} };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(WGT_DIR, "qrcode.js"), "utf8"), ctx);

  const testUrls = [
    "http://a.de",
    "http://192.168.1.5:8787/setup",
    "http://192.168.178.42:8787/setup?token=a1b2c3d4e5f6",
    "http://192.168.178.255:8787/setup?token=abcdef123456"
  ];

  // Reverse read the QR matrix (Mask 0, ECC L) and verify format bits + Reed-Solomon syndrome + exact string
  for (const url of testUrls) {
    const grid = ctx.window.SimpleQR.buildMatrix(url);
    const size = grid.length;
    const version = (size - 17) / 4;
    const alignCenters = { 1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34] }[version];
    const reserved = Array.from({ length: size }, () => Array(size).fill(false));
    const markRect = (r0, c0, h, w) => {
      for (let r = r0; r < r0 + h; r++) {
        for (let c = c0; c < c0 + w; c++) {
          if (r >= 0 && c >= 0 && r < size && c < size) reserved[r][c] = true;
        }
      }
    };
    markRect(0, 0, 9, 9);
    markRect(0, size - 8, 9, 8);
    markRect(size - 8, 0, 8, 9);
    for (let i = 0; i < size; i++) { reserved[6][i] = true; reserved[i][6] = true; }
    for (const ar of alignCenters) {
      for (const ac of alignCenters) {
        if ((ar === 6 && ac === 6) || (ar === 6 && ac === size - 7) || (ar === size - 7 && ac === 6)) continue;
        markRect(ar - 2, ac - 2, 5, 5);
      }
    }

    // Check format info matches ECC-L / Mask-0 (0x77c4)
    let fmt = 0;
    for (let i = 0; i < 15; i++) {
      let bit;
      if (i < 6) bit = grid[i][8];
      else if (i < 8) bit = grid[i + 1][8];
      else bit = grid[size - 15 + i][8];
      fmt |= (bit << i);
    }
    assert.strictEqual(fmt, 0x77c4, "Format info mismatch");

    // Extract codeword bits
    const bits = [];
    let up = true;
    for (let col = size - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (let step = 0; step < size; step++) {
        const row = up ? size - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const cc = col - dx;
          if (!reserved[row][cc]) {
            let bit = grid[row][cc];
            if ((row + cc) % 2 === 0) bit ^= 1; // unmask 0
            bits.push(bit);
          }
        }
      }
      up = !up;
    }

    const mode = parseInt(bits.slice(0, 4).join(""), 2);
    const len = parseInt(bits.slice(4, 12).join(""), 2);
    assert.strictEqual(mode, 4, "Expected byte mode");
    assert.strictEqual(len, Buffer.byteLength(url, "utf8"));
    const bytes = [];
    for (let i = 0; i < len; i++) {
      bytes.push(parseInt(bits.slice(12 + i * 8, 20 + i * 8).join(""), 2));
    }
    assert.strictEqual(Buffer.from(bytes).toString("utf8"), url);

    // Check Reed-Solomon zero syndromes over GF(256)
    const exp = new Array(512), log = new Array(256);
    let x = 1;
    for (let i = 0; i < 255; i++) { exp[i] = x; log[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
    for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];
    const mul = (a, b) => (a && b ? exp[log[a] + log[b]] : 0);
    const dataCap = { 1: 19, 2: 34, 3: 55, 4: 80, 5: 108 }[version];
    const ecLen = { 1: 7, 2: 10, 3: 15, 4: 20, 5: 26 }[version];
    const totalCW = dataCap + ecLen;
    const cw = [];
    for (let i = 0; i < totalCW; i++) cw.push(parseInt(bits.slice(i * 8, i * 8 + 8).join(""), 2));
    for (let s = 0; s < ecLen; s++) {
      let acc = 0;
      const root = exp[s];
      for (const coef of cw) acc = mul(acc, root) ^ coef;
      assert.strictEqual(acc, 0, `RS syndrome ${s} non-zero for version ${version}`);
    }
  }
  console.log("[PASS] 4/5 QR-Code exact payload decode + format bits + Reed-Solomon syndromes = 0");
}

// =========================================================================
// Independent mock FRITZ!Box WireGuard Responder (using native Node.js crypto)
// =========================================================================
function nativeAeadOpen(key, nonce12, ctTag, aad) {
  const ct = ctTag.subarray(0, ctTag.length - 16);
  const tag = ctTag.subarray(ctTag.length - 16);
  const d = crypto.createDecipheriv("chacha20-poly1305", key, nonce12, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

function nativeAeadSeal(key, nonce12, pt, aad) {
  const ci = crypto.createCipheriv("chacha20-poly1305", key, nonce12, { authTagLength: 16 });
  ci.setAAD(aad);
  return Buffer.concat([ci.update(pt), ci.final(), ci.getAuthTag()]);
}

function nativeX25519(privRaw32, pubRaw32) {
  const pkcs8Prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  const spkiPrefix = Buffer.from("302a300506032b656e032100", "hex");
  const privKey = crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, privRaw32]), format: "der", type: "pkcs8" });
  const pubKey = crypto.createPublicKey({ key: Buffer.concat([spkiPrefix, pubRaw32]), format: "der", type: "spki" });
  return crypto.diffieHellman({ privateKey: privKey, publicKey: pubKey });
}

function nativeBlake2s(data, outLen, key) {
  // Use Node's native blake2s256 for unkeyed 32-byte hash; fallback to reference for keyed MAC1
  if (!key && outLen === 32) return crypto.createHash("blake2s256").update(data).digest();
  return wgCrypto.blake2s(data, outLen, key);
}

function nativeHmac(key, data) {
  const k = Buffer.alloc(64);
  if (key.length > 64) nativeBlake2s(key, 32).copy(k);
  else key.copy(k);
  const ipad = Buffer.alloc(64), opad = Buffer.alloc(64);
  for (let i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
  return nativeBlake2s(Buffer.concat([opad, nativeBlake2s(Buffer.concat([ipad, data]), 32)]), 32);
}

function httpRequest(method, urlStr, headers, bodyObj) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const body = bodyObj ? Buffer.from(JSON.stringify(bodyObj)) : null;
    const req = http.request({
      hostname: u.hostname,
      port: u.port,
      path: u.pathname + u.search,
      method,
      headers: Object.assign({}, headers || {}, body ? { "Content-Type": "application/json", "Content-Length": body.length } : {})
    }, (res) => {
      const chunks = [];
      res.on("data", (ch) => chunks.push(ch));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, text, json: () => JSON.parse(text) });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

function httpViaProxy(proxyPort, targetUrl) {
  return new Promise((resolve, reject) => {
    const u = new URL(targetUrl);
    const req = http.request({
      hostname: "127.0.0.1",
      port: proxyPort,
      path: targetUrl,
      method: "GET",
      headers: { Host: u.host }
    }, (res) => {
      const chunks = [];
      res.on("data", (ch) => chunks.push(ch));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}

function httpViaSocks5(socksPort, host, port, pathStr) {
  return new Promise((resolve, reject) => {
    const s = net.connect(socksPort, "127.0.0.1");
    let stage = 0;
    let resp = Buffer.alloc(0);
    s.on("connect", () => s.write(Buffer.from([0x05, 0x01, 0x00])));
    s.on("data", (ch) => {
      if (stage === 0) {
        assert.strictEqual(ch[0], 0x05);
        assert.strictEqual(ch[1], 0x00);
        const hbuf = Buffer.from(host, "ascii");
        const pbuf = Buffer.alloc(2);
        pbuf.writeUInt16BE(port, 0);
        s.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hbuf.length]), hbuf, pbuf]));
        stage = 1;
      } else if (stage === 1) {
        assert.strictEqual(ch[0], 0x05);
        assert.strictEqual(ch[1], 0x00);
        s.write(`GET ${pathStr} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
        stage = 2;
      } else {
        resp = Buffer.concat([resp, ch]);
      }
    });
    s.on("end", () => resolve(resp.toString("utf8")));
    s.on("error", reject);
  });
}

async function testEndToEndWireGuardTunnel() {
  const srvKP = crypto.generateKeyPairSync("x25519");
  const srvPriv = srvKP.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32);
  const srvPub = srvKP.publicKey.export({ type: "spki", format: "der" }).subarray(-32);

  const cliKP = crypto.generateKeyPairSync("x25519");
  const cliPriv = cliKP.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32);
  const cliPub = cliKP.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const psk = crypto.randomBytes(32);

  const CONSTRUCTION = Buffer.from("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", "ascii");
  const IDENTIFIER = Buffer.from("WireGuard v1 zx2c4 Jason@zx2c4.com", "ascii");
  const LABEL_MAC1 = Buffer.from("mac1----", "ascii");
  const initCK = nativeBlake2s(CONSTRUCTION, 32);
  const initH = nativeBlake2s(Buffer.concat([initCK, IDENTIFIER]), 32);

  const wgPeer = dgram.createSocket("udp4");
  let recvKey = null, sendKey = null, cliIdx = 0, srvIdx = 0x12345678, txNonce = 0;
  let lastRinfo = null;
  let handshakeCount = 0;
  const tcpSessions = new Map(); // clientPort -> { srvSeq, cliNext, reqBuf }

  function sendPeerIPv4(dstIpBuf, srcIpBuf, proto, payload) {
    const ipPkt = nsMod.buildIPv4Packet(srcIpBuf, dstIpBuf, proto, payload);
    const pad = (16 - (ipPkt.length % 16)) % 16;
    const padded = pad ? Buffer.concat([ipPkt, Buffer.alloc(pad)]) : ipPkt;
    const nonce = Buffer.alloc(12);
    nonce.writeUInt32LE(txNonce, 4);
    const hdr = Buffer.alloc(16);
    hdr.writeUInt32LE(4, 0);
    hdr.writeUInt32LE(cliIdx, 4);
    hdr.writeUInt32LE(txNonce, 8);
    txNonce++;
    const ct = nativeAeadSeal(sendKey, nonce, padded, Buffer.alloc(0));
    const pkt = Buffer.concat([hdr, ct]);
    wgPeer.send(pkt, lastRinfo.port, lastRinfo.address);
  }

  wgPeer.on("message", (msg, rinfo) => {
    lastRinfo = rinfo;
    const type = msg.readUInt32LE(0);
    if (type === 1 && msg.length === 148) {
      cliIdx = msg.readUInt32LE(4);
      const eInit = msg.subarray(8, 40);
      const encStatic = msg.subarray(40, 88);
      const encTs = msg.subarray(88, 116);
      const mac1 = msg.subarray(116, 132);
      const wantMac1 = nativeBlake2s(msg.subarray(0, 116), 16, nativeBlake2s(Buffer.concat([LABEL_MAC1, srvPub]), 32));
      assert.strictEqual(mac1.toString("hex"), wantMac1.toString("hex"), "Initiation MAC1 invalid");

      let ck = initCK;
      let h = nativeBlake2s(Buffer.concat([initH, srvPub]), 32);
      ck = nativeHmac(nativeHmac(ck, eInit), Buffer.from([1]));
      h = nativeBlake2s(Buffer.concat([h, eInit]), 32);
      const esPrk = nativeHmac(ck, nativeX25519(srvPriv, eInit));
      ck = nativeHmac(esPrk, Buffer.from([1]));
      const esK = nativeHmac(esPrk, Buffer.concat([ck, Buffer.from([2])]));
      const decStatic = nativeAeadOpen(esK, Buffer.alloc(12), encStatic, h);
      assert.strictEqual(decStatic.toString("hex"), cliPub.toString("hex"), "Client static pub mismatch");
      h = nativeBlake2s(Buffer.concat([h, encStatic]), 32);
      const ssPrk = nativeHmac(ck, nativeX25519(srvPriv, decStatic));
      ck = nativeHmac(ssPrk, Buffer.from([1]));
      const ssK = nativeHmac(ssPrk, Buffer.concat([ck, Buffer.from([2])]));
      const decTs = nativeAeadOpen(ssK, Buffer.alloc(12), encTs, h);
      assert.strictEqual(decTs.length, 12);
      h = nativeBlake2s(Buffer.concat([h, encTs]), 32);

      // Build Handshake Response (92 bytes)
      const eSrvKP = crypto.generateKeyPairSync("x25519");
      const eSrvPriv = eSrvKP.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32);
      const eSrvPub = eSrvKP.publicKey.export({ type: "spki", format: "der" }).subarray(-32);

      ck = nativeHmac(nativeHmac(ck, eSrvPub), Buffer.from([1]));
      h = nativeBlake2s(Buffer.concat([h, eSrvPub]), 32);
      ck = nativeHmac(nativeHmac(ck, nativeX25519(eSrvPriv, eInit)), Buffer.from([1]));
      ck = nativeHmac(nativeHmac(ck, nativeX25519(eSrvPriv, cliPub)), Buffer.from([1]));
      const pskPrk = nativeHmac(ck, psk);
      ck = nativeHmac(pskPrk, Buffer.from([1]));
      const tau = nativeHmac(pskPrk, Buffer.concat([ck, Buffer.from([2])]));
      const k = nativeHmac(pskPrk, Buffer.concat([tau, Buffer.from([3])]));
      h = nativeBlake2s(Buffer.concat([h, tau]), 32);
      const encEmpty = nativeAeadSeal(k, Buffer.alloc(12), Buffer.alloc(0), h);
      h = nativeBlake2s(Buffer.concat([h, encEmpty]), 32);

      const tPrk = nativeHmac(ck, Buffer.alloc(0));
      recvKey = nativeHmac(tPrk, Buffer.from([1])); // initiator->responder
      sendKey = nativeHmac(tPrk, Buffer.concat([recvKey, Buffer.from([2])])); // responder->initiator
      txNonce = 0;

      const respHdr = Buffer.alloc(12);
      respHdr.writeUInt32LE(2, 0);
      respHdr.writeUInt32LE(srvIdx, 4);
      respHdr.writeUInt32LE(cliIdx, 8);
      const bodyNoMac = Buffer.concat([respHdr, eSrvPub, encEmpty]);
      const respMac1 = nativeBlake2s(bodyNoMac, 16, nativeBlake2s(Buffer.concat([LABEL_MAC1, cliPub]), 32));
      const resp = Buffer.concat([bodyNoMac, respMac1, Buffer.alloc(16)]);
      handshakeCount++;
      wgPeer.send(resp, rinfo.port, rinfo.address);
    } else if (type === 4 && recvKey) {
      const nonce = Buffer.alloc(12);
      msg.copy(nonce, 4, 8, 16);
      const plain = nativeAeadOpen(recvKey, nonce, msg.subarray(16), Buffer.alloc(0));
      if (!plain || plain.length < 20) return;
      const totalLen = plain.readUInt16BE(2);
      const ip = plain.subarray(0, totalLen);
      const proto = ip[9];
      const srcIp = ip.subarray(12, 16);
      const dstIp = ip.subarray(16, 20);
      const payload = ip.subarray(20);

      if (proto === 17 && payload.readUInt16BE(2) === 53) {
        // Respond to DNS A query for fritz.test -> 192.168.178.1
        const cliPort = payload.readUInt16BE(0);
        const query = payload.subarray(8);
        const ans = Buffer.concat([
          query.subarray(0, 2),
          Buffer.from([0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]),
          query.subarray(12),
          Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 168, 178, 1])
        ]);
        const udp = Buffer.alloc(8 + ans.length);
        udp.writeUInt16BE(53, 0);
        udp.writeUInt16BE(cliPort, 2);
        udp.writeUInt16BE(udp.length, 4);
        ans.copy(udp, 8);
        udp.writeUInt16BE(nsMod.transportChecksum(dstIp, srcIp, 17, udp), 6);
        sendPeerIPv4(srcIp, dstIp, 17, udp);
      } else if (proto === 6 && payload.length >= 20) {
        // Minimal TCP responder on 192.168.178.1:80
        const cliPort = payload.readUInt16BE(0);
        const srvPort = payload.readUInt16BE(2);
        const seq = payload.readUInt32BE(4);
        const dataOff = ((payload[12] >>> 4) & 0x0f) * 4;
        const flags = payload[13];
        const data = payload.subarray(dataOff);

        const sendTcp = (sSeq, ackNum, f, body) => {
          const b = body || Buffer.alloc(0);
          const seg = Buffer.alloc(20 + b.length);
          seg.writeUInt16BE(srvPort, 0);
          seg.writeUInt16BE(cliPort, 2);
          seg.writeUInt32BE(sSeq >>> 0, 4);
          seg.writeUInt32BE(ackNum >>> 0, 8);
          seg[12] = 0x50;
          seg[13] = f;
          seg.writeUInt16BE(65535, 14);
          b.copy(seg, 20);
          seg.writeUInt16BE(nsMod.transportChecksum(dstIp, srcIp, 6, seg), 16);
          sendPeerIPv4(srcIp, dstIp, 6, seg);
        };

        if (flags & 0x02) { // SYN
          const sess = { srvSeq: 7000, cliNext: (seq + 1) >>> 0, reqBuf: "" };
          tcpSessions.set(cliPort, sess);
          sendTcp(sess.srvSeq, sess.cliNext, 0x12); // SYN+ACK
          sess.srvSeq++;
        } else if (data.length > 0 && tcpSessions.has(cliPort)) {
          const sess = tcpSessions.get(cliPort);
          sess.cliNext = (seq + data.length) >>> 0;
          sess.reqBuf += data.toString("utf8");
          sendTcp(sess.srvSeq, sess.cliNext, 0x10); // ACK
          if (sess.reqBuf.includes("\r\n\r\n")) {
            let respBody = "HALLO AUS DER FRITZBOX";
            if (sess.reqBuf.includes("/?format=json")) {
              respBody = '{"ip":"93.184.216.34"}';
            } else if (sess.reqBuf.includes("/large")) {
              respBody = "WG-BLOCK-".repeat(600); // > 5 KB -> multi-segment TCP!
            }
            const httpResp = Buffer.from(
              `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(respBody)}\r\nConnection: close\r\n\r\n${respBody}`
            );
            // Send in 1000-byte TCP segments to test multi-segment reassembly
            for (let off = 0; off < httpResp.length; off += 1000) {
              const part = httpResp.subarray(off, Math.min(off + 1000, httpResp.length));
              sendTcp(sess.srvSeq, sess.cliNext, off + 1000 >= httpResp.length ? 0x18 : 0x10, part);
              sess.srvSeq += part.length;
            }
            sendTcp(sess.srvSeq, sess.cliNext, 0x11); // FIN+ACK
            sess.srvSeq++;
          }
        }
      }
    }
  });

  await new Promise((r) => wgPeer.bind(0, "127.0.0.1", r));
  const peerPort = wgPeer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wg-tizen-e2e-"));
  process.env.WG_API_PORT = "18787";
  process.env.WG_HTTP_PROXY_PORT = "18080";
  process.env.WG_SOCKS_PROXY_PORT = "11080";
  process.env.WG_DATA_DIR = tmpDir;
  process.env.WG_DISABLE_AUTO_UPDATE = "1";
  process.env.WG_CHECK_IP_URL = "http://fritz.test/?format=json";

  const svc = require(path.join(WGT_DIR, "service", "index.js"));
  svc._start();
  await new Promise((r) => setTimeout(r, 250));

  try {
    const st0 = (await httpRequest("GET", "http://127.0.0.1:18787/api/status")).json();
    assert.strictEqual(st0.state, "disconnected");
    assert(st0.trafficServiceEpoch && st0.trafficEpoch, "status marks both counter lifetimes");
    assert.strictEqual(st0.proxyStats.bytesRelayed, 0);
    assert(st0.setupUrl.includes("/setup?token=" + st0.setupToken));

    const setupHtml = await httpRequest("GET", `http://127.0.0.1:18787/setup?token=${st0.setupToken}`);
    assert.strictEqual(setupHtml.status, 200);
    assert(setupHtml.text.includes("WireGuard TV Setup"));

    const conf = [
      "[Interface]",
      `PrivateKey = ${cliPriv.toString("base64")}`,
      "Address = 192.168.178.201/24",
      "DNS = 192.168.178.1, fritz.box",
      "[Peer]",
      `PublicKey = ${srvPub.toString("base64")}`,
      `PresharedKey = ${psk.toString("base64")}`,
      "AllowedIPs = 192.168.178.0/24, 0.0.0.0/0",
      `Endpoint = 127.0.0.1:${peerPort}`,
      "PersistentKeepalive = 25"
    ].join("\n");

    const upload = await httpRequest("POST", "http://127.0.0.1:18787/api/profiles", {
      "X-Setup-Token": st0.setupToken
    }, { name: "FRITZ!Box E2E", conf, activate: true });
    assert.strictEqual(upload.status, 201);
    assert(!("rawConf" in upload.json().profile), "API must never leak rawConf/PrivateKey");

    // Wait for real Noise_IKpsk2 handshake
    let connected = false;
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 150));
      const st = (await httpRequest("GET", "http://127.0.0.1:18787/api/status")).json();
      if (st.state === "connected") { connected = true; break; }
    }
    assert(connected && handshakeCount === 1, "WireGuard handshake did not complete");
    const guardBefore = (await httpRequest("GET", "http://127.0.0.1:18787/api/status")).json();
    const guarded = await httpRequest("POST", "http://127.0.0.1:18787/api/profiles/" + encodeURIComponent(upload.json().profile.id) + "/activate?ifIdle=1", {}, {});
    assert.strictEqual(guarded.status, 409, "Netflix shortcut cannot reactivate a live tunnel");
    const guardAfter = (await httpRequest("GET", "http://127.0.0.1:18787/api/status")).json();
    assert.strictEqual(guardAfter.trafficEpoch, guardBefore.trafficEpoch);
    assert.strictEqual(guardAfter.state, "connected");

    // 1) IP check through WireGuard DNS + TCP
    const ipCheck = (await httpRequest("GET", "http://127.0.0.1:18787/api/check-ip")).json();
    assert.strictEqual(ipCheck.ip, "93.184.216.34");

    // 2) HTTP Proxy through WireGuard
    const proxied = await httpViaProxy(18080, "http://fritz.test/hello");
    assert.strictEqual(proxied.status, 200);
    assert.strictEqual(proxied.body, "HALLO AUS DER FRITZBOX");

    // 2b) HTTP CONNECT Tunnel (multi-segment > 5 KB response)
    const connectBody = await new Promise((resolve, reject) => {
      const s = net.connect(18080, "127.0.0.1");
      let stage = 0;
      let buf = "";
      s.on("connect", () => s.write("CONNECT fritz.test:80 HTTP/1.1\r\nHost: fritz.test:80\r\n\r\n"));
      s.on("data", (ch) => {
        const t = ch.toString("utf8");
        if (stage === 0) {
          assert(t.includes("200 Connection Established"), `Unexpected CONNECT reply: ${t}`);
          stage = 1;
          s.write("GET /large HTTP/1.1\r\nHost: fritz.test\r\nConnection: close\r\n\r\n");
        } else {
          buf += t;
        }
      });
      s.on("end", () => resolve(buf));
      s.on("error", reject);
    });
    assert(connectBody.includes("WG-BLOCK-".repeat(600)), "Multi-segment CONNECT body mismatch");

    // 3) SOCKS5 Proxy through WireGuard
    const sockResp = await httpViaSocks5(11080, "fritz.test", 80, "/hello");
    assert(sockResp.includes("HALLO AUS DER FRITZBOX"), `Unexpected SOCKS5 response: ${sockResp}`);

    // 4) Auto-disconnect timer (Netflix check-in window) + proxyResetPending flag
    await httpRequest("POST", "http://127.0.0.1:18787/api/auto-disconnect", {}, { seconds: 1 });
    await new Promise((r) => setTimeout(r, 1300));
    const stAfter = (await httpRequest("GET", "http://127.0.0.1:18787/api/status")).json();
    assert.strictEqual(stAfter.state, "disconnected");
    assert.strictEqual(stAfter.proxyResetPending, true);
    assert.strictEqual(stAfter.trafficServiceEpoch, st0.trafficServiceEpoch, "proxy lifetime spans VPN activation");
    assert.notStrictEqual(stAfter.trafficEpoch, st0.trafficEpoch, "new VPN activation has an independent baseline");
    assert(stAfter.trafficSampleMs > st0.trafficSampleMs, "monotonic status sample progressed");
    assert(stAfter.rxBytes > 0 && stAfter.txBytes > 0, "real userspace tunnel counted both directions");
    assert(stAfter.proxyStats.bytesUp > 0 && stAfter.proxyStats.bytesDown >= Buffer.byteLength(connectBody));
    assert.strictEqual(stAfter.proxyStats.bytesRelayed, stAfter.proxyStats.bytesUp + stAfter.proxyStats.bytesDown);

    await httpRequest("POST", "http://127.0.0.1:18787/api/proxy-reset-ack", {}, {});
    const stAck = (await httpRequest("GET", "http://127.0.0.1:18787/api/status")).json();
    assert.strictEqual(stAck.proxyResetPending, false);

    // 5) IPv6 (DS-Lite) endpoint socket & dual-stack resolveEndpoint test
    const wgMod = require(path.join(WGT_DIR, "service", "wg.js"));
    const v6Client = new wgMod.WireGuardClient();
    const resV6 = await new Promise((resolve, reject) => {
      v6Client.resolveEndpoint("::1", (e, r) => (e ? reject(e) : resolve(r)));
    });
    assert.strictEqual(resV6.family, 6);
    assert.strictEqual(resV6.address, "::1");
    const v6Peer = dgram.createSocket("udp6");
    let gotInitOnV6 = false;
    v6Peer.on("message", (m) => { if (m.length === 148 && m.readUInt32LE(0) === 1) gotInitOnV6 = true; });
    await new Promise((r) => v6Peer.bind(0, "::1", r));
    const v6Port = v6Peer.address().port;
    const v6Cfg = wgConfig.parseWGConfig(conf.replace(`127.0.0.1:${peerPort}`, `[::1]:${v6Port}`));
    await new Promise((resolve, reject) => v6Client.connect(v6Cfg, (e) => (e ? reject(e) : resolve())));
    await new Promise((r) => setTimeout(r, 200));
    v6Client.disconnect();
    v6Peer.close();
    assert(gotInitOnV6, "IPv6 WireGuard Handshake Initiation (148 B) did not arrive on ::1");

    console.log("[PASS] 5/5 FULL END-TO-END WireGuard Noise_IKpsk2 + DNS + TCP + HTTP-Proxy + SOCKS5 + Auto-Disconnect + IPv6!");
  } finally {
    svc._stop();
    wgPeer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testAutoUpdateEngine() {
  // Generate temporary test ECDSA P-256 keypair inside a fresh isolated dir
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wg-tizen-upd-"));
  const tmpSvcDir = path.join(tmpDir, "pkg", "service");
  fs.mkdirSync(tmpSvcDir, { recursive: true });
  fs.copyFileSync(path.join(WGT_DIR, "config.xml"), path.join(tmpDir, "pkg", "config.xml"));
  for (const name of ["index.js", "crypto.js", "config.js", "wg.js", "netstack.js", "proxy.js", "server.js", "companion.html"]) {
    fs.copyFileSync(path.join(WGT_DIR, "service", name), path.join(tmpSvcDir, name));
  }
  const kp = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
  fs.writeFileSync(path.join(tmpSvcDir, "update-key.pem"), kp.publicKey);

  const compat = crypto.createHash("sha256")
    .update(fs.readFileSync(path.join(tmpDir, "pkg", "config.xml")))
    .update(fs.readFileSync(path.join(tmpSvcDir, "index.js")))
    .digest("hex");

  const makeSigned = (build, ver, tamper) => {
    const svcFiles = {};
    for (const n of ["crypto.js", "config.js", "wg.js", "netstack.js", "proxy.js", "server.js", "companion.html"]) {
      svcFiles[n] = fs.readFileSync(path.join(WGT_DIR, "service", n), "utf8");
    }
    const payload = JSON.stringify({
      version: ver,
      build,
      compatibility: compat,
      service: svcFiles,
      ui: { css: "/* updated */", qrcode: "window._qrOk=true;", script: "window._appOk=true;" }
    });
    const sig = crypto.sign("sha256", Buffer.from("WireGuard Tizen update v1\n" + payload), kp.privateKey).toString("base64");
    return JSON.stringify({ payload: tamper ? payload.replace(ver, "9.9.9") : payload, signature: sig });
  };

  let servedBody = makeSigned(99, "1.9.0", true); // tampered first!
  const ghMock = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(servedBody);
  });
  await new Promise((r) => ghMock.bind ? ghMock.listen(0, "127.0.0.1", r) : ghMock.listen(0, "127.0.0.1", r));
  const ghPort = ghMock.address().port;

  const dataDir = path.join(tmpDir, "data");
  process.env.WG_DATA_DIR = dataDir;
  process.env.WG_API_PORT = "28787";
  process.env.WG_HTTP_PROXY_PORT = "28080";
  process.env.WG_SOCKS_PROXY_PORT = "21080";
  process.env.WG_DISABLE_AUTO_UPDATE = "1";
  process.env.WG_UPDATE_URL = `http://127.0.0.1:${ghPort}/wg-tizen-update.json`;

  const loaderPath = path.join(tmpSvcDir, "index.js");
  delete require.cache[require.resolve(loaderPath)];
  const loader = require(loaderPath);
  loader._start();
  await new Promise((r) => setTimeout(r, 250));

  try {
    // 1) Tampered signature must be REJECTED
    const badCheck = await httpRequest("POST", "http://127.0.0.1:28787/api/update/check", {}, {});
    assert.strictEqual(badCheck.status, 502);
    assert(badCheck.json().error.includes("Signatur"));

    // 2) Valid signed update build 99 must succeed & hot-reload both service and UI bundle
    servedBody = makeSigned(99, "1.9.0", false);
    const okCheck = await httpRequest("POST", "http://127.0.0.1:28787/api/update/check", {}, {});
    assert.strictEqual(okCheck.status, 200);
    assert.strictEqual(okCheck.json().available.build, 99);

    const install = await httpRequest("POST", "http://127.0.0.1:28787/api/update/install", {}, {});
    assert.strictEqual(install.status, 200);
    assert.strictEqual(install.json().build, 99);

    await new Promise((r) => setTimeout(r, 900));
    const stAfter = (await httpRequest("GET", "http://127.0.0.1:28787/api/status")).json();
    assert.strictEqual(stAfter.build, 99);
    assert.strictEqual(stAfter.fromUpdate, true);

    const uiBundle = (await httpRequest("GET", "http://127.0.0.1:28787/api/ui/bundle")).json();
    assert.strictEqual(uiBundle.build, 99);
    assert(uiBundle.script.includes("_appOk=true"));

    // Also verify companion.html has mobile copy-paste fix (16px + pasteBtn)
    const compHtml = fs.readFileSync(path.join(WGT_DIR, "service", "companion.html"), "utf8");
    assert(compHtml.includes('id="pasteBtn"') && compHtml.includes("font-size: 16px"));

    console.log("[PASS] 6/6 Signed GitHub Auto-Update (tamper rejection, ECDSA P-256 verify, hot-reload, UI bundle) + Paste UX!");
  } finally {
    loader._stop();
    ghMock.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

(async () => {
  testES5Compatibility();
  testCryptoRFCVectors();
  testConfigParser();
  testQRCodeExactDecode();
  await testEndToEndWireGuardTunnel();
  await testAutoUpdateEngine();
  console.log("\nALL TESTS PASSED.");
})().catch((err) => {
  console.error("\nTEST FAILED:", err);
  process.exit(1);
});
