/*
 * Pure-JS ES5 WireGuard Client (Noise_IKpsk2 over Node.js dgram)
 * Compatible with FRITZ!Box WireGuard and Tizen 5 Node.js v4.4.3+.
 */
"use strict";

var dgram = require("dgram");
var dns = require("dns");
var net = require("net");
var os = require("os");
var EventEmitter = require("events").EventEmitter;
var util = require("util");
var c = require("./crypto");

var CONSTRUCTION = c.bufFrom("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", "ascii");
var IDENTIFIER = c.bufFrom("WireGuard v1 zx2c4 Jason@zx2c4.com", "ascii");
var LABEL_MAC1 = c.bufFrom("mac1----", "ascii");
var LABEL_COOKIE = c.bufFrom("cookie--", "ascii");

var INITIAL_CHAINING_KEY = c.blake2sHash(CONSTRUCTION);
var INITIAL_HASH = c.blake2sHash(c.bufConcat([INITIAL_CHAINING_KEY, IDENTIFIER]));

var MSG_HANDSHAKE_INIT = 1;
var MSG_HANDSHAKE_RESP = 2;
var MSG_COOKIE_REPLY = 3;
var MSG_TRANSPORT_DATA = 4;

var ZERO_NONCE = c.bufAlloc(12);
var EMPTY_BUF = c.bufAlloc(0);

function WireGuardClient() {
  EventEmitter.call(this);
  this.socket = null;
  this.cfg = null;
  this.peerIp = "";
  this.peerFamily = 0;
  this.peerPort = 0;
  this.state = "disconnected";
  this.lastError = "";
  this.rxBytes = 0;
  this.txBytes = 0;
  this.lastHandshakeUnix = 0;

  this.staticPub = null;
  this.mac1Key = null;
  this.cookieKey = null;
  this.lastCookie = null;
  this.lastCookieTime = 0;
  this.lastMac1 = null;

  this.pendingHandshake = null;
  this.session = null;
  this.prevSession = null;

  this.handshakeTimer = null;
  this.keepaliveTimer = null;
  this.rekeyTimer = null;
  this.lastTxTime = 0;
  this.lastRxTime = 0;
}

util.inherits(WireGuardClient, EventEmitter);

WireGuardClient.prototype.connect = function (cfg, cb) {
  var self = this;
  this.disconnect();

  this.cfg = cfg;
  this.state = "connecting";
  this.lastError = "";
  this.rxBytes = 0;
  this.txBytes = 0;
  this.lastHandshakeUnix = 0;
  this.staticPub = c.publicKeyFromPrivate(cfg.privateKey);
  this.mac1Key = c.blake2sHash(c.bufConcat([LABEL_MAC1, cfg.publicKey]));
  this.cookieKey = c.blake2sHash(c.bufConcat([LABEL_COOKIE, cfg.publicKey]));
  this.lastCookie = null;
  this.lastCookieTime = 0;

  this.resolveEndpoint(cfg.endpoint.host, function (err, resolved) {
    if (err) {
      self.state = "error";
      self.lastError = err.message;
      self.emit("state", self.state);
      if (cb) cb(err);
      return;
    }
    if (self.state === "disconnected") return;

    self.peerIp = resolved.address;
    self.peerFamily = resolved.family;
    self.peerPort = cfg.endpoint.port;

    var sockType = resolved.family === 6 ? "udp6" : "udp4";
    var sock = dgram.createSocket(sockType);
    self.socket = sock;

    sock.on("error", function (sockErr) {
      self.lastError = "UDP-Fehler (" + sockType + "): " + sockErr.message;
      self.emit("error_info", self.lastError);
    });

    sock.on("message", function (msg) {
      self.handlePacket(msg);
    });

    sock.bind(0, function () {
      self.sendHandshakeInitiation();
      self.handshakeTimer = setInterval(function () {
        if (!self.session || (Date.now() - self.lastHandshakeUnix * 1000 > 120000 && !self.pendingHandshake)) {
          self.sendHandshakeInitiation();
        } else if (self.pendingHandshake && Date.now() - self.pendingHandshake.sentAt > 5000) {
          self.sendHandshakeInitiation();
        }
      }, 5000);

      self.keepaliveTimer = setInterval(function () {
        var ka = self.cfg && self.cfg.persistentKeepalive ? self.cfg.persistentKeepalive : 25;
        if (ka > 0 && self.session && Date.now() - self.lastTxTime >= ka * 1000) {
          self.sendPacket(EMPTY_BUF);
        }
      }, 5000);

      if (cb) cb(null);
    });
  });
};

function hasGlobalIPv6() {
  try {
    var ifaces = os.networkInterfaces();
    for (var name in ifaces) {
      if (!ifaces.hasOwnProperty(name)) continue;
      var list = ifaces[name] || [];
      for (var i = 0; i < list.length; i++) {
        var a = list[i];
        if (!a || a.internal) continue;
        if ((a.family === "IPv6" || a.family === 6) && !/^fe80:/i.test(a.address)) {
          return true;
        }
      }
    }
  } catch (e) {}
  return false;
}

WireGuardClient.prototype.resolveEndpoint = function (host, cb) {
  var ipFam = net.isIP(host);
  if (ipFam === 4 || ipFam === 6) {
    cb(null, { address: host, family: ipFam });
    return;
  }

  function finishFromList(addrs) {
    var v4 = null;
    var v6 = null;
    for (var i = 0; i < addrs.length; i++) {
      if (addrs[i].family === 4 && !v4) v4 = addrs[i];
      if (addrs[i].family === 6 && !v6) v6 = addrs[i];
    }
    if (v4) { cb(null, v4); return true; }
    if (v6) { cb(null, v6); return true; }
    return false;
  }

  function tryResolveFallbacks(lookupErr) {
    dns.resolve4(host, function (err4, ips4) {
      if (!err4 && ips4 && ips4.length > 0) {
        cb(null, { address: ips4[0], family: 4 });
        return;
      }
      dns.resolve6(host, function (err6, ips6) {
        if (!err6 && ips6 && ips6.length > 0) {
          cb(null, { address: ips6[0], family: 6 });
          return;
        }
        var reason = lookupErr ? lookupErr.message : (err6 ? err6.message : (err4 ? err4.message : "keine IP gefunden"));
        cb(new Error("DNS-Auflösung für Endpoint '" + host + "' fehlgeschlagen: " + reason));
      });
    });
  }

  try {
    dns.lookup(host, { family: 0, all: true }, function (err, addrs) {
      if (!err && addrs && addrs.length && finishFromList(addrs)) {
        return;
      }
      tryResolveFallbacks(err);
    });
  } catch (optErr) {
    // Ältere Node-Versionen ohne { family: 0, all: true }
    tryResolveFallbacks(optErr);
  }
};

WireGuardClient.prototype.disconnect = function () {
  if (this.handshakeTimer) {
    clearInterval(this.handshakeTimer);
    this.handshakeTimer = null;
  }
  if (this.keepaliveTimer) {
    clearInterval(this.keepaliveTimer);
    this.keepaliveTimer = null;
  }
  if (this.rekeyTimer) {
    clearTimeout(this.rekeyTimer);
    this.rekeyTimer = null;
  }
  if (this.socket) {
    try { this.socket.close(); } catch (e) {}
    this.socket = null;
  }
  this.pendingHandshake = null;
  this.session = null;
  this.prevSession = null;
  this.state = "disconnected";
  this.emit("state", this.state);
};

WireGuardClient.prototype.sendHandshakeInitiation = function () {
  if (!this.socket || !this.cfg) return;

  var senderIdx = c.randomBytes(4).readUInt32LE(0);
  var eph = c.generateKeyPair();

  // Noise_IKpsk2 initiation
  var ck = INITIAL_CHAINING_KEY;
  var h = c.blake2sHash(c.bufConcat([INITIAL_HASH, this.cfg.publicKey]));

  ck = c.kdf1(ck, eph.publicKey);
  h = c.blake2sHash(c.bufConcat([h, eph.publicKey]));

  var es = c.x25519(eph.privateKey, this.cfg.publicKey);
  var kdfEs = c.kdf2(ck, es);
  ck = kdfEs[0];
  var encStatic = c.aeadSeal(kdfEs[1], ZERO_NONCE, this.staticPub, h);
  h = c.blake2sHash(c.bufConcat([h, encStatic]));

  var ss = c.x25519(this.cfg.privateKey, this.cfg.publicKey);
  var kdfSs = c.kdf2(ck, ss);
  ck = kdfSs[0];
  var ts = c.tai64nNow();
  var encTs = c.aeadSeal(kdfSs[1], ZERO_NONCE, ts, h);
  h = c.blake2sHash(c.bufConcat([h, encTs]));

  var header = c.bufAlloc(8);
  header.writeUInt32LE(MSG_HANDSHAKE_INIT, 0);
  header.writeUInt32LE(senderIdx, 4);

  var bodyNoMac = c.bufConcat([header, eph.publicKey, encStatic, encTs]); // 116 bytes
  var mac1 = c.blake2sMac(this.mac1Key, bodyNoMac);
  var mac2 = c.bufAlloc(16);
  if (this.lastCookie && Date.now() - this.lastCookieTime < 120000) {
    mac2 = c.blake2sMac(this.lastCookie, c.bufConcat([bodyNoMac, mac1]));
  }

  var packet = c.bufConcat([bodyNoMac, mac1, mac2]); // 148 bytes
  this.lastMac1 = mac1;
  this.pendingHandshake = {
    senderIdx: senderIdx,
    ephPriv: eph.privateKey,
    ck: ck,
    h: h,
    sentAt: Date.now()
  };

  this.sendRaw(packet);
};

WireGuardClient.prototype.handlePacket = function (msg) {
  if (!msg || msg.length < 4) return;
  var msgType = msg.readUInt32LE(0);
  if (msgType === MSG_HANDSHAKE_RESP && msg.length === 92) {
    this.handleHandshakeResponse(msg);
  } else if (msgType === MSG_COOKIE_REPLY && msg.length === 64) {
    this.handleCookieReply(msg);
  } else if (msgType === MSG_TRANSPORT_DATA && msg.length >= 32) {
    this.handleTransportData(msg);
  }
};

WireGuardClient.prototype.handleHandshakeResponse = function (msg) {
  var hs = this.pendingHandshake;
  if (!hs || !this.cfg) return;

  var senderIdx = msg.readUInt32LE(4);
  var receiverIdx = msg.readUInt32LE(8);
  if (receiverIdx !== hs.senderIdx) return;

  var eResp = msg.slice(12, 44);
  var encEmpty = msg.slice(44, 60);

  var ck = c.kdf1(hs.ck, eResp);
  var h = c.blake2sHash(c.bufConcat([hs.h, eResp]));

  var ee = c.x25519(hs.ephPriv, eResp);
  ck = c.kdf1(ck, ee);

  var se = c.x25519(this.cfg.privateKey, eResp);
  ck = c.kdf1(ck, se);

  var kdfPsk = c.kdf3(ck, this.cfg.presharedKey);
  ck = kdfPsk[0];
  var tau = kdfPsk[1];
  var key = kdfPsk[2];

  h = c.blake2sHash(c.bufConcat([h, tau]));
  var plainEmpty = c.aeadOpen(key, ZERO_NONCE, encEmpty, h);
  if (!plainEmpty || plainEmpty.length !== 0) {
    return;
  }
  h = c.blake2sHash(c.bufConcat([h, encEmpty]));

  var keys = c.kdf2(ck, EMPTY_BUF);
  this.prevSession = this.session;
  this.session = {
    localIdx: hs.senderIdx,
    remoteIdx: senderIdx,
    sendKey: keys[0],
    recvKey: keys[1],
    txNonce: 0,
    rxMaxNonce: -1,
    rxBitmap: {},
    createdAt: Date.now()
  };
  this.pendingHandshake = null;
  this.lastHandshakeUnix = Math.floor(Date.now() / 1000);
  this.lastRxTime = Date.now();
  this.state = "connected";
  this.lastError = "";

  if (this.rekeyTimer) clearTimeout(this.rekeyTimer);
  var self = this;
  this.rekeyTimer = setTimeout(function () {
    if (self.state === "connected") self.sendHandshakeInitiation();
  }, 120000);

  this.emit("state", this.state);
  this.emit("handshake");
};

WireGuardClient.prototype.handleCookieReply = function (msg) {
  if (!this.lastMac1 || !this.cookieKey) return;
  var nonce24 = msg.slice(8, 32);
  var encCookie = msg.slice(32, 64);
  var cookie = c.xchacha20Poly1305Open(this.cookieKey, nonce24, encCookie, this.lastMac1);
  if (cookie && cookie.length === 16) {
    this.lastCookie = cookie;
    this.lastCookieTime = Date.now();
  }
};

WireGuardClient.prototype.checkReplay = function (sess, counter) {
  // Simple sliding-window replay check (window size 2048)
  if (counter > sess.rxMaxNonce) {
    var diff = counter - sess.rxMaxNonce;
    if (diff > 2048) {
      sess.rxBitmap = {};
    } else {
      for (var k in sess.rxBitmap) {
        if (sess.rxBitmap.hasOwnProperty(k) && counter - Number(k) > 2048) {
          delete sess.rxBitmap[k];
        }
      }
    }
    sess.rxMaxNonce = counter;
    sess.rxBitmap[counter] = true;
    return true;
  }
  if (sess.rxMaxNonce - counter > 2048) return false;
  if (sess.rxBitmap[counter]) return false;
  sess.rxBitmap[counter] = true;
  return true;
};

WireGuardClient.prototype.handleTransportData = function (msg) {
  var receiverIdx = msg.readUInt32LE(4);
  var sess = null;
  if (this.session && this.session.localIdx === receiverIdx) sess = this.session;
  else if (this.prevSession && this.prevSession.localIdx === receiverIdx) sess = this.prevSession;
  if (!sess) return;

  var lo = msg.readUInt32LE(8);
  var hi = msg.readUInt32LE(12);
  var counter = hi * 0x100000000 + lo;
  var ct = msg.slice(16);

  var plain = c.aeadOpen(sess.recvKey, c.makeWGNonce(counter), ct, EMPTY_BUF);
  if (!plain) return;
  if (!this.checkReplay(sess, counter)) return;

  this.rxBytes += msg.length;
  this.lastRxTime = Date.now();

  // Keepalive packets decrypt to empty buffer (0 bytes or all-zero padding)
  if (plain.length === 0) return;
  // IPv4 packet: strip WireGuard 16-byte padding using IPv4 totalLength field
  var version = (plain[0] >>> 4) & 0x0f;
  if (version === 4 && plain.length >= 20) {
    var totalLen = plain.readUInt16BE(2);
    if (totalLen >= 20 && totalLen <= plain.length) {
      this.emit("packet", plain.slice(0, totalLen));
    }
  }
};

WireGuardClient.prototype.sendPacket = function (ipPacket) {
  if (!this.session || !this.socket) return false;
  var sess = this.session;
  var nonceVal = sess.txNonce;
  sess.txNonce += 1;

  // Pad plaintext to multiple of 16 bytes per WireGuard specification
  var padLen = (16 - (ipPacket.length % 16)) % 16;
  var padded = padLen > 0 ? c.bufConcat([ipPacket, c.bufAlloc(padLen)]) : ipPacket;

  var header = c.bufAlloc(16);
  header.writeUInt32LE(MSG_TRANSPORT_DATA, 0);
  header.writeUInt32LE(sess.remoteIdx, 4);
  header.writeUInt32LE(nonceVal >>> 0, 8);
  header.writeUInt32LE(Math.floor(nonceVal / 0x100000000) >>> 0, 12);

  var ct = c.aeadSeal(sess.sendKey, c.makeWGNonce(nonceVal), padded, EMPTY_BUF);
  var pkt = c.bufConcat([header, ct]);
  // Count an accepted transport datagram only, not a failed UDP send or handshake.
  return this.sendRaw(pkt, true);
};

WireGuardClient.prototype.sendRaw = function (packet, countTransport) {
  if (!this.socket || !this.peerIp) return false;
  var socket = this.socket;
  var self = this;
  this.lastTxTime = Date.now();
  try {
    socket.send(packet, 0, packet.length, this.peerPort, this.peerIp, function (err) {
      // A completion from an old socket must not count in a new connection.
      if (self.socket !== socket) return;
      if (!err) {
        if (countTransport) self.txBytes += packet.length;
        return;
      }
      if (self.peerFamily === 6 && (err.code === "ENETUNREACH" || err.code === "EHOSTUNREACH" || err.code === "EADDRNOTAVAIL")) {
        self.lastError = "FRITZ!Box ist nur per IPv6 erreichbar (DS-Lite), aber dieses TV-Netzwerk hat keine IPv6-Route.";
        self.state = "error";
        self.emit("state", self.state);
      } else {
        self.lastError = "UDP-Senden fehlgeschlagen: " + err.message;
      }
    });
    return true;
  } catch (e) {
    this.lastError = e.message;
    return false;
  }
};

WireGuardClient.prototype.getStatus = function () {
  return {
    state: this.state,
    endpoint: this.cfg && this.cfg.endpoint ? this.cfg.endpoint.raw : "",
    peerIp: this.peerIp,
    peerFamily: this.peerFamily,
    tvHasIPv6: hasGlobalIPv6(),
    lastError: this.lastError,
    rxBytes: this.rxBytes,
    txBytes: this.txBytes,
    handshake: this.lastHandshakeUnix
  };
};

module.exports = {
  WireGuardClient: WireGuardClient,
  MSG_HANDSHAKE_INIT: MSG_HANDSHAKE_INIT,
  MSG_HANDSHAKE_RESP: MSG_HANDSHAKE_RESP,
  MSG_COOKIE_REPLY: MSG_COOKIE_REPLY,
  MSG_TRANSPORT_DATA: MSG_TRANSPORT_DATA,
  INITIAL_CHAINING_KEY: INITIAL_CHAINING_KEY,
  INITIAL_HASH: INITIAL_HASH,
  LABEL_MAC1: LABEL_MAC1,
  LABEL_COOKIE: LABEL_COOKIE
};
