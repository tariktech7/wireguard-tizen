/*
 * Pure-JS ES5 Cryptographic Primitives for WireGuard (Noise_IKpsk2)
 * Compatible with Tizen 5 embedded Node.js (v4.4.3+) — zero native deps, no BigInt.
 *
 * Implements:
 *   - Buffer helpers (bufAlloc, bufFrom) safe for Node 4.4+
 *   - BLAKE2s (RFC 7693): blake2s, blake2sMac, hmacBlake2s, kdf1, kdf2, kdf3
 *   - X25519 (RFC 7748) using TweetNaCl 16-limb arithmetic
 *   - ChaCha20-Poly1305 AEAD (RFC 8439) using exact 17-limb Poly1305
 *   - TAI64N monotonic timestamp (12 bytes)
 */
"use strict";

var crypto = require("crypto");

// --- Node 4.4+ safe Buffer helpers ---
function bufAlloc(size, fill) {
  var b;
  if (typeof Buffer.alloc === "function") {
    b = Buffer.alloc(size);
    if (fill) b.fill(fill);
    return b;
  }
  b = new Buffer(size);
  b.fill(fill || 0);
  return b;
}

function bufFrom(input, enc) {
  if (typeof Buffer.from === "function") {
    if (typeof input === "string") return Buffer.from(input, enc || "utf8");
    return Buffer.from(input);
  }
  if (typeof input === "string") return new Buffer(input, enc || "utf8");
  return new Buffer(input);
}

function bufConcat(list) {
  return Buffer.concat(list);
}

function randomBytes(n) {
  return crypto.randomBytes(n);
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

// =========================================================================
// BLAKE2s (RFC 7693) — 32-bit exact integer math
// =========================================================================
var BLAKE2S_IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];

var BLAKE2S_SIGMA = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0
];

function rotr32(v, n) {
  return ((v >>> n) | (v << (32 - n))) >>> 0;
}

function blake2sCompress(h, m, t0, t1, last) {
  var v = new Uint32Array(16);
  var i;
  for (i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = BLAKE2S_IV[i];
  }
  v[12] = (v[12] ^ t0) >>> 0;
  v[13] = (v[13] ^ t1) >>> 0;
  if (last) v[14] = (~v[14]) >>> 0;

  var s, a, b, c, d, x, y;
  function g(ia, ib, ic, id, ix, iy) {
    a = (v[ia] + v[ib] + ix) >>> 0;
    d = rotr32(v[id] ^ a, 16);
    c = (v[ic] + d) >>> 0;
    b = rotr32(v[ib] ^ c, 12);
    a = (a + b + iy) >>> 0;
    d = rotr32(d ^ a, 8);
    c = (c + d) >>> 0;
    b = rotr32(b ^ c, 7);
    v[ia] = a;
    v[ib] = b;
    v[ic] = c;
    v[id] = d;
  }

  for (i = 0; i < 10; i++) {
    s = i * 16;
    g(0, 4, 8, 12, m[BLAKE2S_SIGMA[s]], m[BLAKE2S_SIGMA[s + 1]]);
    g(1, 5, 9, 13, m[BLAKE2S_SIGMA[s + 2]], m[BLAKE2S_SIGMA[s + 3]]);
    g(2, 6, 10, 14, m[BLAKE2S_SIGMA[s + 4]], m[BLAKE2S_SIGMA[s + 5]]);
    g(3, 7, 11, 15, m[BLAKE2S_SIGMA[s + 6]], m[BLAKE2S_SIGMA[s + 7]]);
    g(0, 5, 10, 15, m[BLAKE2S_SIGMA[s + 8]], m[BLAKE2S_SIGMA[s + 9]]);
    g(1, 6, 11, 12, m[BLAKE2S_SIGMA[s + 10]], m[BLAKE2S_SIGMA[s + 11]]);
    g(2, 7, 8, 13, m[BLAKE2S_SIGMA[s + 12]], m[BLAKE2S_SIGMA[s + 13]]);
    g(3, 4, 9, 14, m[BLAKE2S_SIGMA[s + 14]], m[BLAKE2S_SIGMA[s + 15]]);
  }

  for (i = 0; i < 8; i++) {
    h[i] = (h[i] ^ v[i] ^ v[i + 8]) >>> 0;
  }
}

function blake2s(input, outLen, key) {
  outLen = outLen || 32;
  key = key || null;
  var keyLen = key ? key.length : 0;
  var h = new Uint32Array(8);
  var i;
  for (i = 0; i < 8; i++) h[i] = BLAKE2S_IV[i];
  h[0] = (h[0] ^ (0x01010000 ^ (keyLen << 8) ^ outLen)) >>> 0;

  var block = bufAlloc(64);
  var m = new Uint32Array(16);
  var bLen = 0;
  var t = 0;

  function pushData(data) {
    var off = 0;
    while (off < data.length) {
      if (bLen === 64) {
        t += 64;
        for (i = 0; i < 16; i++) m[i] = block.readUInt32LE(i * 4);
        blake2sCompress(h, m, t >>> 0, Math.floor(t / 0x100000000), false);
        bLen = 0;
      }
      var take = Math.min(64 - bLen, data.length - off);
      data.copy(block, bLen, off, off + take);
      bLen += take;
      off += take;
    }
  }

  if (keyLen > 0) {
    var keyBlock = bufAlloc(64);
    key.copy(keyBlock, 0, 0, keyLen);
    pushData(keyBlock);
  }
  if (input && input.length > 0) {
    pushData(input);
  }

  t += bLen;
  for (i = bLen; i < 64; i++) block[i] = 0;
  for (i = 0; i < 16; i++) m[i] = block.readUInt32LE(i * 4);
  blake2sCompress(h, m, t >>> 0, Math.floor(t / 0x100000000), true);

  var out = bufAlloc(outLen);
  for (i = 0; i < outLen; i++) {
    out[i] = (h[i >> 2] >>> ((i & 3) * 8)) & 0xff;
  }
  return out;
}

function blake2sHash(data) {
  return blake2s(data, 32, null);
}

function blake2sMac(key, data) {
  return blake2s(data, 16, key);
}

function hmacBlake2s(key, data) {
  var k = bufAlloc(64);
  if (key.length > 64) {
    blake2sHash(key).copy(k, 0);
  } else {
    key.copy(k, 0);
  }
  var ipad = bufAlloc(64);
  var opad = bufAlloc(64);
  for (var i = 0; i < 64; i++) {
    ipad[i] = k[i] ^ 0x36;
    opad[i] = k[i] ^ 0x5c;
  }
  var inner = blake2sHash(bufConcat([ipad, data]));
  return blake2sHash(bufConcat([opad, inner]));
}

function kdf1(key, input) {
  var prk = hmacBlake2s(key, input);
  return hmacBlake2s(prk, bufFrom([1]));
}

function kdf2(key, input) {
  var prk = hmacBlake2s(key, input);
  var t1 = hmacBlake2s(prk, bufFrom([1]));
  var t2 = hmacBlake2s(prk, bufConcat([t1, bufFrom([2])]));
  return [t1, t2];
}

function kdf3(key, input) {
  var prk = hmacBlake2s(key, input);
  var t1 = hmacBlake2s(prk, bufFrom([1]));
  var t2 = hmacBlake2s(prk, bufConcat([t1, bufFrom([2])]));
  var t3 = hmacBlake2s(prk, bufConcat([t2, bufFrom([3])]));
  return [t1, t2, t3];
}

// =========================================================================
// X25519 (RFC 7748) — TweetNaCl 16-limb GF(2^255 - 19) arithmetic
// Exact IEEE-754 double math (max intermediate product ~ 16 * 2^32 < 2^37 < 2^53)
// =========================================================================
function gf() {
  return new Float64Array(16);
}

var X25519_121665 = gf();
X25519_121665[0] = 0xdb41;
X25519_121665[1] = 1;

var X25519_BASEPOINT = bufAlloc(32);
X25519_BASEPOINT[0] = 9;

function car25519(o) {
  var c;
  for (var i = 0; i < 16; i++) {
    o[i] += 65536;
    c = Math.floor(o[i] / 65536);
    o[(i + 1) * (i < 15 ? 1 : 0)] += c - 1 + 37 * (c - 1) * (i === 15 ? 1 : 0);
    o[i] -= c * 65536;
  }
}

function sel25519(p, q, b) {
  var t, c = ~(b - 1);
  for (var i = 0; i < 16; i++) {
    t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

function pack25519(o, n) {
  var i, j, b;
  var m = gf(), t = gf();
  for (i = 0; i < 16; i++) t[i] = n[i];
  car25519(t);
  car25519(t);
  car25519(t);
  for (j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffed;
    for (i = 1; i < 15; i++) {
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    b = (m[15] >> 16) & 1;
    m[14] &= 0xffff;
    sel25519(t, m, 1 - b);
  }
  for (i = 0; i < 16; i++) {
    o[2 * i] = t[i] & 0xff;
    o[2 * i + 1] = t[i] >> 8;
  }
}

function unpack25519(o, n) {
  for (var i = 0; i < 16; i++) {
    o[i] = n[2 * i] + (n[2 * i + 1] << 8);
  }
  o[15] &= 0x7fff;
}

function fadd(o, a, b) {
  for (var i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

function fsub(o, a, b) {
  for (var i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

function fmul(o, a, b) {
  var i, j, t = new Float64Array(31);
  for (i = 0; i < 16; i++) {
    for (j = 0; j < 16; j++) {
      t[i + j] += a[i] * b[j];
    }
  }
  for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
  for (i = 0; i < 16; i++) o[i] = t[i];
  car25519(o);
  car25519(o);
}

function fsqr(o, a) {
  fmul(o, a, a);
}

function finv(o, i) {
  var c = gf();
  var a;
  for (a = 0; a < 16; a++) c[a] = i[a];
  for (a = 253; a >= 0; a--) {
    fsqr(c, c);
    if (a !== 2 && a !== 4) fmul(c, c, i);
  }
  for (a = 0; a < 16; a++) o[a] = c[a];
}

function x25519(scalar, point) {
  var z = new Uint8Array(32);
  var i, r;
  for (i = 0; i < 32; i++) z[i] = scalar[i];
  z[31] = (z[31] & 127) | 64;
  z[0] &= 248;

  var x = new Float64Array(80);
  var a = gf(), b = gf(), c = gf(), d = gf(), e = gf(), f = gf();
  unpack25519(x, point);
  for (i = 0; i < 16; i++) {
    b[i] = x[i];
    d[i] = a[i] = c[i] = 0;
  }
  a[0] = d[0] = 1;

  for (i = 254; i >= 0; i--) {
    r = (z[i >>> 3] >>> (i & 7)) & 1;
    sel25519(a, b, r);
    sel25519(c, d, r);
    fadd(e, a, c);
    fsub(a, a, c);
    fadd(c, b, d);
    fsub(b, b, d);
    fsqr(d, e);
    fsqr(f, a);
    fmul(a, c, a);
    fmul(c, b, e);
    fadd(e, a, c);
    fsub(a, a, c);
    fsqr(b, a);
    fsub(c, d, f);
    fmul(a, c, X25519_121665);
    fadd(a, a, d);
    fmul(c, c, a);
    fmul(a, d, f);
    fmul(d, b, x);
    fsqr(b, e);
    sel25519(a, b, r);
    sel25519(c, d, r);
  }
  for (i = 0; i < 16; i++) {
    x[i + 16] = a[i];
    x[i + 32] = c[i];
    x[i + 48] = b[i];
    x[i + 64] = d[i];
  }
  var inv = gf();
  finv(inv, c);
  fmul(a, a, inv);
  var out = bufAlloc(32);
  pack25519(out, a);
  return out;
}

function generateKeyPair() {
  var priv = randomBytes(32);
  priv[0] &= 248;
  priv[31] = (priv[31] & 127) | 64;
  var pub = x25519(priv, X25519_BASEPOINT);
  return { privateKey: priv, publicKey: pub };
}

function publicKeyFromPrivate(priv) {
  return x25519(priv, X25519_BASEPOINT);
}

// =========================================================================
// ChaCha20-Poly1305 (RFC 8439) — exact 32-bit ChaCha20 + TweetNaCl Poly1305
// =========================================================================
function rotl32(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function chacha20Quarter(x, a, b, c, d) {
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
}

function chacha20Block(key, counter, nonce) {
  var state = new Uint32Array(16);
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  for (var i = 0; i < 8; i++) state[4 + i] = key.readUInt32LE(i * 4);
  state[12] = counter >>> 0;
  state[13] = nonce.readUInt32LE(0);
  state[14] = nonce.readUInt32LE(4);
  state[15] = nonce.readUInt32LE(8);

  var x = new Uint32Array(state);
  for (var r = 0; r < 10; r++) {
    chacha20Quarter(x, 0, 4, 8, 12);
    chacha20Quarter(x, 1, 5, 9, 13);
    chacha20Quarter(x, 2, 6, 10, 14);
    chacha20Quarter(x, 3, 7, 11, 15);
    chacha20Quarter(x, 0, 5, 10, 15);
    chacha20Quarter(x, 1, 6, 11, 12);
    chacha20Quarter(x, 2, 7, 8, 13);
    chacha20Quarter(x, 3, 4, 9, 14);
  }
  var out = bufAlloc(64);
  for (var k = 0; k < 16; k++) {
    out.writeUInt32LE((x[k] + state[k]) >>> 0, k * 4);
  }
  return out;
}

function chacha20Xor(key, nonce, counter, input) {
  var out = bufAlloc(input.length);
  var off = 0;
  var ctr = counter >>> 0;
  while (off < input.length) {
    var block = chacha20Block(key, ctr, nonce);
    var take = Math.min(64, input.length - off);
    for (var i = 0; i < take; i++) {
      out[off + i] = input[off + i] ^ block[i];
    }
    off += take;
    ctr = (ctr + 1) >>> 0;
  }
  return out;
}

// Poly1305 (17-limb radix 2^8 exact TweetNaCl representation)
var POLY1305_MINUSP = [
  5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252
];

function poly1305AddMod(h, c) {
  var j, u = 0;
  for (j = 0; j < 17; j++) {
    u += h[j] + c[j];
    h[j] = u & 255;
    u >>>= 8;
  }
}

function poly1305Freeze(h) {
  var horig = new Int32Array(17);
  var j, b;
  for (j = 0; j < 17; j++) horig[j] = h[j];
  poly1305AddMod(h, POLY1305_MINUSP);
  b = -(h[16] >>> 7);
  for (j = 0; j < 17; j++) {
    h[j] ^= b & (horig[j] ^ h[j]);
  }
}

function poly1305MulMod(h, r) {
  var hr = new Int32Array(17);
  var i, j, u;
  for (i = 0; i < 17; i++) {
    u = 0;
    for (j = 0; j <= i; j++) u += h[j] * r[i - j];
    for (j = i + 1; j < 17; j++) u += 320 * h[j] * r[i + 17 - j];
    hr[i] = u;
  }
  for (i = 0; i < 17; i++) h[i] = hr[i];
  u = 0;
  for (i = 0; i < 16; i++) {
    u += h[i];
    h[i] = u & 255;
    u >>>= 8;
  }
  u += h[16];
  h[16] = u & 3;
  u = 5 * (u >>> 2);
  for (i = 0; i < 16; i++) {
    u += h[i];
    h[i] = u & 255;
    u >>>= 8;
  }
  u += h[16];
  h[16] = u;
}

function poly1305(key32, msg) {
  var r = new Int32Array(17);
  var h = new Int32Array(17);
  var c = new Int32Array(17);
  var j, i, off = 0, u;

  for (j = 0; j < 16; j++) r[j] = key32[j];
  r[3] &= 15;
  r[4] &= 252;
  r[7] &= 15;
  r[8] &= 252;
  r[11] &= 15;
  r[12] &= 252;
  r[15] &= 15;
  r[16] = 0;

  while (off < msg.length) {
    for (j = 0; j < 17; j++) c[j] = 0;
    var take = Math.min(16, msg.length - off);
    for (j = 0; j < take; j++) c[j] = msg[off + j];
    c[j] = 1;
    poly1305AddMod(h, c);
    poly1305MulMod(h, r);
    off += take;
  }
  poly1305Freeze(h);
  for (j = 0; j < 16; j++) c[j] = key32[j + 16];
  c[16] = 0;
  poly1305AddMod(h, c);

  var out = bufAlloc(16);
  for (i = 0; i < 16; i++) out[i] = h[i] & 0xff;
  return out;
}

function buildPoly1305Input(aad, ct) {
  var padA = (16 - (aad.length % 16)) % 16;
  var padC = (16 - (ct.length % 16)) % 16;
  var lens = bufAlloc(16);
  // RFC 8439: 64-bit little-endian lengths (safe for buffers < 4GB)
  lens.writeUInt32LE(aad.length >>> 0, 0);
  lens.writeUInt32LE(ct.length >>> 0, 8);
  var parts = [aad];
  if (padA) parts.push(bufAlloc(padA));
  parts.push(ct);
  if (padC) parts.push(bufAlloc(padC));
  parts.push(lens);
  return bufConcat(parts);
}

function makeWGNonce(counter) {
  // WireGuard nonce: 4 zero bytes + 8-byte little-endian counter
  var n = bufAlloc(12);
  n.writeUInt32LE(counter >>> 0, 4);
  n.writeUInt32LE(Math.floor(counter / 0x100000000) >>> 0, 8);
  return n;
}

function aeadSeal(key, nonce12, plaintext, aad) {
  var otk = chacha20Block(key, 0, nonce12).slice(0, 32);
  var ct = chacha20Xor(key, nonce12, 1, plaintext);
  var tag = poly1305(otk, buildPoly1305Input(aad || bufAlloc(0), ct));
  return bufConcat([ct, tag]);
}

function aeadOpen(key, nonce12, ciphertextWithTag, aad) {
  if (!ciphertextWithTag || ciphertextWithTag.length < 16) return null;
  var ctLen = ciphertextWithTag.length - 16;
  var ct = ciphertextWithTag.slice(0, ctLen);
  var tag = ciphertextWithTag.slice(ctLen);
  var otk = chacha20Block(key, 0, nonce12).slice(0, 32);
  var expected = poly1305(otk, buildPoly1305Input(aad || bufAlloc(0), ct));
  if (!constantTimeEqual(tag, expected)) return null;
  return chacha20Xor(key, nonce12, 1, ct);
}

// =========================================================================
// TAI64N Timestamp (12 bytes big-endian, strictly monotonic)
// =========================================================================
var lastTaiSec = 0;
var lastTaiNano = 0;

function tai64nNow() {
  var nowMs = Date.now();
  // 2^62 + 10 split into exact 32-bit halves (avoids IEEE-754 precision loss above 2^53)
  var sec = (Math.floor(nowMs / 1000) + 10) >>> 0;
  var nano = (nowMs % 1000) * 1000000;
  if (sec < lastTaiSec || (sec === lastTaiSec && nano <= lastTaiNano)) {
    sec = lastTaiSec;
    nano = lastTaiNano + 1;
    if (nano >= 1000000000) {
      sec = (sec + 1) >>> 0;
      nano = 0;
    }
  }
  lastTaiSec = sec;
  lastTaiNano = nano;

  var out = bufAlloc(12);
  out.writeUInt32BE(0x40000000, 0);
  out.writeUInt32BE(sec, 4);
  out.writeUInt32BE(nano >>> 0, 8);
  return out;
}

function hchacha20(key, nonce16) {
  var x = new Uint32Array(16);
  x[0] = 0x61707865;
  x[1] = 0x3320646e;
  x[2] = 0x79622d32;
  x[3] = 0x6b206574;
  var i;
  for (i = 0; i < 8; i++) x[4 + i] = key.readUInt32LE(i * 4);
  for (i = 0; i < 4; i++) x[12 + i] = nonce16.readUInt32LE(i * 4);
  for (var r = 0; r < 10; r++) {
    chacha20Quarter(x, 0, 4, 8, 12);
    chacha20Quarter(x, 1, 5, 9, 13);
    chacha20Quarter(x, 2, 6, 10, 14);
    chacha20Quarter(x, 3, 7, 11, 15);
    chacha20Quarter(x, 0, 5, 10, 15);
    chacha20Quarter(x, 1, 6, 11, 12);
    chacha20Quarter(x, 2, 7, 8, 13);
    chacha20Quarter(x, 3, 4, 9, 14);
  }
  var out = bufAlloc(32);
  for (i = 0; i < 4; i++) out.writeUInt32LE(x[i], i * 4);
  for (i = 0; i < 4; i++) out.writeUInt32LE(x[12 + i], 16 + i * 4);
  return out;
}

function xchacha20Poly1305Open(key, nonce24, ctWithTag, aad) {
  var subkey = hchacha20(key, nonce24.slice(0, 16));
  var subnonce = bufAlloc(12);
  nonce24.copy(subnonce, 4, 16, 24);
  return aeadOpen(subkey, subnonce, ctWithTag, aad);
}

module.exports = {
  bufAlloc: bufAlloc,
  bufFrom: bufFrom,
  bufConcat: bufConcat,
  randomBytes: randomBytes,
  constantTimeEqual: constantTimeEqual,
  blake2s: blake2s,
  blake2sHash: blake2sHash,
  blake2sMac: blake2sMac,
  hmacBlake2s: hmacBlake2s,
  kdf1: kdf1,
  kdf2: kdf2,
  kdf3: kdf3,
  x25519: x25519,
  generateKeyPair: generateKeyPair,
  publicKeyFromPrivate: publicKeyFromPrivate,
  chacha20Xor: chacha20Xor,
  poly1305: poly1305,
  makeWGNonce: makeWGNonce,
  aeadSeal: aeadSeal,
  aeadOpen: aeadOpen,
  xchacha20Poly1305Open: xchacha20Poly1305Open,
  tai64nNow: tai64nNow
};
