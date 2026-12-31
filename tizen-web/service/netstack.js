/*
 * Minimal Userspace IPv4 + UDP-DNS + TCP Client over WireGuard (ES5 / Node 4.4+)
 * Provides:
 *   - DNS A-record resolution via the FRITZ!Box / configured tunnel DNS (UDP:53)
 *   - Stream.Duplex TCP sockets (WgTcpSocket) compatible with net/http/https/tls.connect
 *   - Exact RFC 1071 IPv4/UDP/TCP checksums, MSS=1360, out-of-order reassembly & RTO retry
 */
"use strict";

var Duplex = require("stream").Duplex;
var util = require("util");
var c = require("./crypto");
var configMod = require("./config");

var PROTO_TCP = 6;
var PROTO_UDP = 17;

var TCP_FIN = 0x01;
var TCP_SYN = 0x02;
var TCP_RST = 0x04;
var TCP_PSH = 0x08;
var TCP_ACK = 0x10;

function ipToBuf(ipStr) {
  var parts = ipStr.split(".");
  var b = c.bufAlloc(4);
  for (var i = 0; i < 4; i++) b[i] = parseInt(parts[i], 10) & 0xff;
  return b;
}

function bufToIp(buf, off) {
  return buf[off] + "." + buf[off + 1] + "." + buf[off + 2] + "." + buf[off + 3];
}

function onesCompChecksum(buf, start, len) {
  var sum = 0;
  var end = start + len;
  for (var i = start; i + 1 < end; i += 2) {
    sum += buf.readUInt16BE(i);
  }
  if (len & 1) {
    sum += buf[end - 1] << 8;
  }
  while (sum >>> 16) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return (~sum) & 0xffff;
}

function transportChecksum(srcIpBuf, dstIpBuf, proto, segBuf) {
  var pseudo = c.bufAlloc(12 + segBuf.length);
  srcIpBuf.copy(pseudo, 0);
  dstIpBuf.copy(pseudo, 4);
  pseudo[8] = 0;
  pseudo[9] = proto;
  pseudo.writeUInt16BE(segBuf.length, 10);
  segBuf.copy(pseudo, 12);
  return onesCompChecksum(pseudo, 0, pseudo.length);
}

var ipIdCounter = 1;

function buildIPv4Packet(srcIpBuf, dstIpBuf, proto, payload) {
  var totalLen = 20 + payload.length;
  var pkt = c.bufAlloc(totalLen);
  pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
  pkt[1] = 0x00;
  pkt.writeUInt16BE(totalLen, 2);
  pkt.writeUInt16BE((ipIdCounter++) & 0xffff, 4);
  pkt.writeUInt16BE(0x4000, 6); // DF flag
  pkt[8] = 64; // TTL
  pkt[9] = proto;
  pkt.writeUInt16BE(0, 10);
  srcIpBuf.copy(pkt, 12);
  dstIpBuf.copy(pkt, 16);
  pkt.writeUInt16BE(onesCompChecksum(pkt, 0, 20), 10);
  payload.copy(pkt, 20);
  return pkt;
}

// =========================================================================
// DNS helpers (UDP port 53 inside tunnel)
// =========================================================================
function encodeDnsName(host) {
  var labels = host.split(".");
  var parts = [];
  for (var i = 0; i < labels.length; i++) {
    var lb = c.bufFrom(labels[i], "ascii");
    if (lb.length === 0) continue;
    var lenB = c.bufAlloc(1);
    lenB[0] = lb.length;
    parts.push(lenB, lb);
  }
  parts.push(c.bufAlloc(1)); // root 0
  return c.bufConcat(parts);
}

function skipDnsName(buf, off) {
  while (off < buf.length) {
    var len = buf[off];
    if (len === 0) return off + 1;
    if ((len & 0xc0) === 0xc0) return off + 2;
    off += 1 + len;
  }
  return buf.length;
}

function buildDnsQuery(txId, host) {
  var hdr = c.bufAlloc(12);
  hdr.writeUInt16BE(txId, 0);
  hdr.writeUInt16BE(0x0100, 2); // RD=1
  hdr.writeUInt16BE(1, 4);      // QDCOUNT=1
  var qname = encodeDnsName(host);
  var tail = c.bufAlloc(4);
  tail.writeUInt16BE(1, 0); // TYPE=A
  tail.writeUInt16BE(1, 2); // CLASS=IN
  return c.bufConcat([hdr, qname, tail]);
}

function parseDnsAResponse(buf) {
  if (buf.length < 12) return null;
  var txId = buf.readUInt16BE(0);
  var qd = buf.readUInt16BE(4);
  var an = buf.readUInt16BE(6);
  var off = 12;
  for (var i = 0; i < qd; i++) {
    off = skipDnsName(buf, off) + 4;
    if (off > buf.length) return { txId: txId, ip: null };
  }
  for (var j = 0; j < an; j++) {
    off = skipDnsName(buf, off);
    if (off + 10 > buf.length) break;
    var rtype = buf.readUInt16BE(off);
    var rclass = buf.readUInt16BE(off + 2);
    var rdlen = buf.readUInt16BE(off + 8);
    off += 10;
    if (rtype === 1 && rclass === 1 && rdlen === 4 && off + 4 <= buf.length) {
      return { txId: txId, ip: bufToIp(buf, off) };
    }
    off += rdlen;
  }
  return { txId: txId, ip: null };
}

// =========================================================================
// TCP sequence modular comparison helpers (32-bit unsigned)
// =========================================================================
function seqDiff(a, b) {
  // Signed 32-bit difference (a - b)
  return ((a - b) | 0);
}

function u32(v) {
  return v >>> 0;
}

// =========================================================================
// WgTcpSocket — stream.Duplex TCP client over WireGuard
// =========================================================================
function WgTcpSocket(netstack, dstIp, dstPort) {
  Duplex.call(this);
  this.netstack = netstack;
  this.srcIp = netstack.localIp;
  this.srcIpBuf = netstack.localIpBuf;
  this.srcPort = netstack.allocPort();
  this.dstIp = dstIp;
  this.dstIpBuf = ipToBuf(dstIp);
  this.dstPort = dstPort;
  this.key = this.srcPort + ":" + dstIp + ":" + dstPort;

  this.tcpState = "CLOSED"; // SYN_SENT, ESTABLISHED, FIN_WAIT_1, CLOSED
  this.sndUna = u32(c.randomBytes(4).readUInt32BE(0));
  this.sndNxt = this.sndUna;
  this.sndWnd = 65535;
  this.rcvNxt = 0;
  this.mss = Math.min(1360, (netstack.mtu || 1420) - 40);
  this.ooo = {}; // seq -> Buffer (out-of-order segments)
  this.unacked = []; // [{ seq, flags, data, len, sentAt, retries }]
  this.sendQueue = []; // Buffers waiting for send window
  this.finPending = false;
  this.rtoTimer = null;
  this.connectTimer = null;
  this.destroyed = false;
}

util.inherits(WgTcpSocket, Duplex);

WgTcpSocket.prototype.startConnect = function () {
  var self = this;
  this.tcpState = "SYN_SENT";
  this.netstack.sockets[this.key] = this;

  // TCP MSS option (kind=2, len=4, value=mss)
  var opts = c.bufAlloc(4);
  opts[0] = 2;
  opts[1] = 4;
  opts.writeUInt16BE(this.mss, 2);

  this.transmitSegment(this.sndNxt, TCP_SYN, c.bufAlloc(0), opts, true);
  this.sndNxt = u32(this.sndNxt + 1);

  this.startRetransmitLoop();
  this.connectTimer = setTimeout(function () {
    if (self.tcpState === "SYN_SENT") {
      self.fail(new Error("TCP-Connect Timeout zu " + self.dstIp + ":" + self.dstPort));
    }
  }, 15000);
};

WgTcpSocket.prototype.transmitSegment = function (seq, flags, payload, tcpOpts, track) {
  var optLen = tcpOpts ? tcpOpts.length : 0;
  var hdrLen = 20 + optLen;
  var seg = c.bufAlloc(hdrLen + payload.length);
  seg.writeUInt16BE(this.srcPort, 0);
  seg.writeUInt16BE(this.dstPort, 2);
  seg.writeUInt32BE(u32(seq), 4);
  seg.writeUInt32BE((flags & TCP_ACK) ? u32(this.rcvNxt) : 0, 8);
  seg[12] = ((hdrLen / 4) << 4) & 0xf0;
  seg[13] = flags & 0xff;
  seg.writeUInt16BE(65535, 14); // receive window
  seg.writeUInt16BE(0, 16);
  seg.writeUInt16BE(0, 18);
  if (optLen) tcpOpts.copy(seg, 20);
  if (payload.length) payload.copy(seg, hdrLen);
  seg.writeUInt16BE(transportChecksum(this.srcIpBuf, this.dstIpBuf, PROTO_TCP, seg), 16);

  var ipPkt = buildIPv4Packet(this.srcIpBuf, this.dstIpBuf, PROTO_TCP, seg);
  this.netstack.wg.sendPacket(ipPkt);

  if (track) {
    var seqLen = payload.length + ((flags & TCP_SYN) ? 1 : 0) + ((flags & TCP_FIN) ? 1 : 0);
    if (seqLen > 0) {
      this.unacked.push({
        seq: u32(seq),
        flags: flags,
        data: payload,
        opts: tcpOpts || null,
        seqLen: seqLen,
        sentAt: Date.now(),
        retries: 0
      });
    }
  }
};

WgTcpSocket.prototype.startRetransmitLoop = function () {
  var self = this;
  if (this.rtoTimer) return;
  this.rtoTimer = setInterval(function () {
    if (self.destroyed) return;
    if (!self.unacked.length) return;
    var now = Date.now();
    var item = self.unacked[0];
    var rto = Math.min(4000, 600 * Math.pow(2, item.retries));
    if (now - item.sentAt >= rto) {
      if (item.retries >= 6) {
        self.fail(new Error("TCP-Übertragungs-Timeout"));
        return;
      }
      item.retries += 1;
      item.sentAt = now;
      self.transmitSegment(item.seq, item.flags, item.data, item.opts, false);
    }
  }, 250);
};

WgTcpSocket.prototype.handleSegment = function (seg) {
  if (this.destroyed || seg.length < 20) return;
  var dataOff = ((seg[12] >>> 4) & 0x0f) * 4;
  if (dataOff < 20 || dataOff > seg.length) return;

  var seq = seg.readUInt32BE(4);
  var ack = seg.readUInt32BE(8);
  var flags = seg[13];
  var wnd = seg.readUInt16BE(14);
  var payload = seg.slice(dataOff);

  if (flags & TCP_RST) {
    this.fail(new Error("TCP-Verbindung von Gegenstelle zurückgesetzt (RST)"));
    return;
  }

  // Parse MSS option on SYN-ACK
  if ((flags & TCP_SYN) && dataOff > 20) {
    var oi = 20;
    while (oi < dataOff) {
      var kind = seg[oi];
      if (kind === 0) break;
      if (kind === 1) { oi += 1; continue; }
      var olen = seg[oi + 1];
      if (olen < 2) break;
      if (kind === 2 && olen === 4 && oi + 4 <= dataOff) {
        var peerMss = seg.readUInt16BE(oi + 2);
        if (peerMss > 0 && peerMss < this.mss) this.mss = peerMss;
      }
      oi += olen;
    }
  }

  if (this.tcpState === "SYN_SENT") {
    if ((flags & TCP_SYN) && (flags & TCP_ACK) && seqDiff(ack, this.sndUna) === 1) {
      this.sndUna = u32(ack);
      this.sndWnd = wnd || 65535;
      this.rcvNxt = u32(seq + 1);
      this.unacked = [];
      this.tcpState = "ESTABLISHED";
      if (this.connectTimer) {
        clearTimeout(this.connectTimer);
        this.connectTimer = null;
      }
      this.transmitSegment(this.sndNxt, TCP_ACK, c.bufAlloc(0), null, false);
      this.emit("connect");
      this.flushSendQueue();
    }
    return;
  }

  if (flags & TCP_ACK) {
    if (seqDiff(ack, this.sndUna) > 0 && seqDiff(ack, this.sndNxt) <= 0) {
      this.sndUna = u32(ack);
      var keep = [];
      for (var i = 0; i < this.unacked.length; i++) {
        var it = this.unacked[i];
        var endSeq = u32(it.seq + it.seqLen);
        if (seqDiff(endSeq, this.sndUna) > 0) {
          keep.push(it);
        }
      }
      this.unacked = keep;
    }
    this.sndWnd = wnd || 65535;
    this.flushSendQueue();
  }

  var gotData = false;
  var gotFin = false;

  if (payload.length > 0) {
    var diff = seqDiff(seq, this.rcvNxt);
    if (diff === 0) {
      this.rcvNxt = u32(this.rcvNxt + payload.length);
      this.push(payload);
      gotData = true;
    } else if (diff < 0 && diff + payload.length > 0) {
      // Partial overlap: keep only the new tail
      var fresh = payload.slice(-diff);
      this.rcvNxt = u32(this.rcvNxt + fresh.length);
      this.push(fresh);
      gotData = true;
    } else if (diff > 0 && diff < 262144) {
      // Buffer out-of-order segment
      this.ooo[seq] = payload;
    }

    // Drain any buffered contiguous segments
    while (this.ooo[this.rcvNxt]) {
      var segBuf = this.ooo[this.rcvNxt];
      delete this.ooo[this.rcvNxt];
      this.rcvNxt = u32(this.rcvNxt + segBuf.length);
      this.push(segBuf);
      gotData = true;
    }
  }

  if (flags & TCP_FIN) {
    var finSeq = u32(seq + payload.length);
    if (seqDiff(finSeq, this.rcvNxt) === 0) {
      this.rcvNxt = u32(this.rcvNxt + 1);
      gotFin = true;
    }
  }

  if (gotData || gotFin || (payload.length > 0)) {
    this.transmitSegment(this.sndNxt, TCP_ACK, c.bufAlloc(0), null, false);
  }

  if (gotFin) {
    this.push(null);
    if (this.tcpState === "FIN_WAIT_1" || this.tcpState === "FIN_WAIT_2") {
      this.cleanup();
    } else {
      this.tcpState = "CLOSE_WAIT";
    }
  } else if (this.tcpState === "FIN_WAIT_1" && !this.unacked.length && seqDiff(this.sndUna, this.sndNxt) === 0) {
    // Wait for peer FIN (keep socket briefly open)
    this.tcpState = "FIN_WAIT_2";
  }
};

WgTcpSocket.prototype.flushSendQueue = function () {
  if (this.destroyed || (this.tcpState !== "ESTABLISHED" && this.tcpState !== "CLOSE_WAIT")) return;

  while (this.sendQueue.length > 0) {
    var inflight = seqDiff(this.sndNxt, this.sndUna);
    if (inflight < 0) inflight = 0;
    var avail = Math.min(this.sndWnd, 65535) - inflight;
    if (avail <= 0) break;

    var buf = this.sendQueue[0];
    var take = Math.min(buf.length, this.mss, avail);
    var chunk = buf.slice(0, take);
    if (take === buf.length) {
      this.sendQueue.shift();
    } else {
      this.sendQueue[0] = buf.slice(take);
    }

    this.transmitSegment(this.sndNxt, TCP_ACK | TCP_PSH, chunk, null, true);
    this.sndNxt = u32(this.sndNxt + chunk.length);
  }

  if (this.finPending && this.sendQueue.length === 0) {
    this.finPending = false;
    this.transmitSegment(this.sndNxt, TCP_ACK | TCP_FIN, c.bufAlloc(0), null, true);
    this.sndNxt = u32(this.sndNxt + 1);
    if (this.tcpState === "CLOSE_WAIT") {
      var self = this;
      setTimeout(function () { self.cleanup(); }, 500);
    } else {
      this.tcpState = "FIN_WAIT_1";
    }
  }
};

WgTcpSocket.prototype._read = function () {
  // Inbound segments are pushed eagerly when arriving from WireGuard.
};

WgTcpSocket.prototype._write = function (chunk, encoding, cb) {
  if (this.destroyed) {
    cb(new Error("Socket ist geschlossen"));
    return;
  }
  var buf = Buffer.isBuffer(chunk) ? chunk : c.bufFrom(chunk, encoding);
  this.sendQueue.push(buf);
  this.flushSendQueue();
  cb();
};

WgTcpSocket.prototype.end = function (data, encoding, cb) {
  if (typeof data === "function") {
    cb = data;
    data = null;
  }
  if (data) this.write(data, encoding);
  if (!this.destroyed) {
    this.finPending = true;
    this.flushSendQueue();
  }
  Duplex.prototype.end.call(this, cb);
};

WgTcpSocket.prototype.destroy = function (err) {
  if (this.destroyed) return;
  if (this.tcpState === "ESTABLISHED" || this.tcpState === "SYN_SENT" || this.tcpState === "CLOSE_WAIT") {
    try {
      this.transmitSegment(this.sndNxt, TCP_RST | TCP_ACK, c.bufAlloc(0), null, false);
    } catch (e) {}
  }
  if (err) this.emit("error", err);
  this.cleanup();
};

WgTcpSocket.prototype.fail = function (err) {
  if (this.destroyed) return;
  this.emit("error", err);
  this.cleanup();
};

WgTcpSocket.prototype.cleanup = function () {
  if (this.destroyed) return;
  this.destroyed = true;
  this.tcpState = "CLOSED";
  if (this.rtoTimer) {
    clearInterval(this.rtoTimer);
    this.rtoTimer = null;
  }
  if (this.connectTimer) {
    clearTimeout(this.connectTimer);
    this.connectTimer = null;
  }
  delete this.netstack.sockets[this.key];
  this.emit("close");
};

// Compatibility helpers for Node.js tls.connect / http
WgTcpSocket.prototype.setTimeout = function () { return this; };
WgTcpSocket.prototype.setNoDelay = function () { return this; };
WgTcpSocket.prototype.setKeepAlive = function () { return this; };
WgTcpSocket.prototype.ref = function () { return this; };
WgTcpSocket.prototype.unref = function () { return this; };

// =========================================================================
// NetStack — ties WireGuardClient to DNS + TCP sockets
// =========================================================================
function NetStack(wgClient) {
  var self = this;
  this.wg = wgClient;
  this.localIp = "10.0.0.2";
  this.localIpBuf = ipToBuf(this.localIp);
  this.dnsServer = "1.1.1.1";
  this.mtu = 1420;
  this.nextPort = 49152;
  this.sockets = {};
  this.dnsPending = {}; // txId -> { cb, timer }
  this.dnsCache = {};   // host -> { ip, expiresAt }

  wgClient.on("packet", function (ipPkt) {
    self.handleIPv4(ipPkt);
  });
}

NetStack.prototype.configure = function (cfg) {
  this.localIp = cfg.ipv4;
  this.localIpBuf = ipToBuf(cfg.ipv4);
  this.dnsServer = (cfg.dns && cfg.dns.length > 0) ? cfg.dns[0] : "1.1.1.1";
  this.mtu = cfg.mtu || 1420;
  this.dnsCache = {};
};

NetStack.prototype.reset = function () {
  for (var k in this.sockets) {
    if (this.sockets.hasOwnProperty(k)) {
      this.sockets[k].fail(new Error("WireGuard-Tunnel wurde getrennt"));
    }
  }
  for (var id in this.dnsPending) {
    if (this.dnsPending.hasOwnProperty(id)) {
      clearTimeout(this.dnsPending[id].timer);
      this.dnsPending[id].cb(new Error("WireGuard-Tunnel wurde getrennt"));
    }
  }
  this.sockets = {};
  this.dnsPending = {};
};

NetStack.prototype.allocPort = function () {
  var p = this.nextPort++;
  if (this.nextPort > 60999) this.nextPort = 49152;
  return p;
};

NetStack.prototype.handleIPv4 = function (pkt) {
  if (pkt.length < 20) return;
  var ihl = (pkt[0] & 0x0f) * 4;
  if (ihl < 20 || ihl > pkt.length) return;
  var proto = pkt[9];
  var srcIp = bufToIp(pkt, 12);
  var payload = pkt.slice(ihl);

  if (proto === PROTO_UDP && payload.length >= 8) {
    var srcPort = payload.readUInt16BE(0);
    if (srcPort === 53) {
      var dnsResp = parseDnsAResponse(payload.slice(8));
      if (dnsResp && this.dnsPending[dnsResp.txId]) {
        var pend = this.dnsPending[dnsResp.txId];
        delete this.dnsPending[dnsResp.txId];
        clearTimeout(pend.timer);
        if (dnsResp.ip) {
          pend.cb(null, dnsResp.ip);
        } else {
          pend.cb(new Error("DNS-Antwort enthielt keine IPv4-Adresse"));
        }
      }
    }
  } else if (proto === PROTO_TCP && payload.length >= 20) {
    var tSrcPort = payload.readUInt16BE(0);
    var tDstPort = payload.readUInt16BE(2);
    var key = tDstPort + ":" + srcIp + ":" + tSrcPort;
    var sock = this.sockets[key];
    if (sock) {
      sock.handleSegment(payload);
    }
  }
};

NetStack.prototype.resolveDNS = function (host, cb) {
  var self = this;
  if (configMod.isIPv4(host)) {
    cb(null, host);
    return;
  }
  var cached = this.dnsCache[host];
  if (cached && cached.expiresAt > Date.now()) {
    cb(null, cached.ip);
    return;
  }

  var dnsIp = this.dnsServer || "1.1.1.1";
  var txId = c.randomBytes(2).readUInt16BE(0);
  var srcPort = this.allocPort();
  var q = buildDnsQuery(txId, host);

  var udp = c.bufAlloc(8 + q.length);
  udp.writeUInt16BE(srcPort, 0);
  udp.writeUInt16BE(53, 2);
  udp.writeUInt16BE(udp.length, 4);
  udp.writeUInt16BE(0, 6);
  q.copy(udp, 8);
  var dstIpBuf = ipToBuf(dnsIp);
  udp.writeUInt16BE(transportChecksum(this.localIpBuf, dstIpBuf, PROTO_UDP, udp), 6);

  var timer = setTimeout(function () {
    if (self.dnsPending[txId]) {
      delete self.dnsPending[txId];
      cb(new Error("DNS-Timeout im Tunnel für " + host));
    }
  }, 6000);

  this.dnsPending[txId] = {
    timer: timer,
    cb: function (err, ip) {
      if (!err && ip) {
        self.dnsCache[host] = { ip: ip, expiresAt: Date.now() + 60000 };
      }
      cb(err, ip);
    }
  };

  var ipPkt = buildIPv4Packet(this.localIpBuf, dstIpBuf, PROTO_UDP, udp);
  if (!this.wg.sendPacket(ipPkt)) {
    clearTimeout(timer);
    delete this.dnsPending[txId];
    cb(new Error("WireGuard-Tunnel ist nicht verbunden"));
  }
};

NetStack.prototype.connectTCP = function (host, port, cb) {
  var self = this;
  if (!this.wg.session) {
    cb(new Error("WireGuard-Tunnel ist nicht verbunden"));
    return;
  }
  this.resolveDNS(host, function (err, ip) {
    if (err) {
      cb(err);
      return;
    }
    var sock = new WgTcpSocket(self, ip, port);
    var done = false;
    sock.once("connect", function () {
      if (!done) { done = true; cb(null, sock); }
    });
    sock.once("error", function (sockErr) {
      if (!done) { done = true; cb(sockErr); }
    });
    sock.startConnect();
  });
};

module.exports = {
  NetStack: NetStack,
  buildIPv4Packet: buildIPv4Packet,
  transportChecksum: transportChecksum,
  onesCompChecksum: onesCompChecksum,
  ipToBuf: ipToBuf,
  bufToIp: bufToIp
};
