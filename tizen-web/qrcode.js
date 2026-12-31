/*
 * Kompakter Offline-QR-Code-Generator (Byte-Mode, ECC-Level L, Version 1–6)
 * Keine externen CDNs oder Bibliotheken nötig — läuft direkt auf Tizen 5+.
 * Inspiriert von der ISO/IEC 18004 Spezifikation (Reed-Solomon GF(256)).
 */
(function (global) {
  "use strict";

  var EXP = new Array(512);
  var LOG = new Array(256);
  (function initGF() {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (var j = 255; j < 512; j++) EXP[j] = EXP[j - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP[LOG[a] + LOG[b]];
  }

  function rsGenerator(deg) {
    var g = [1];
    for (var i = 0; i < deg; i++) {
      var next = [];
      for (var z = 0; z < g.length + 1; z++) next.push(0);
      for (var j = 0; j < g.length; j++) {
        next[j] ^= g[j];
        next[j + 1] ^= gfMul(g[j], EXP[i]);
      }
      g = next;
    }
    return g;
  }

  function rsEncode(data, ecLen) {
    var gen = rsGenerator(ecLen);
    var zeros = [];
    for (var z = 0; z < ecLen; z++) zeros.push(0);
    var res = data.concat(zeros);
    for (var i = 0; i < data.length; i++) {
      var coef = res[i];
      if (coef !== 0) {
        for (var j = 0; j < gen.length; j++) {
          res[i + j] ^= gfMul(gen[j], coef);
        }
      }
    }
    return res.slice(data.length);
  }

  // [version, dataCodewords(L), ecCodewordsPerBlock(L), alignmentCenters]
  var VERSIONS = [
    null,
    [1, 19, 7, []],
    [2, 34, 10, [6, 18]],
    [3, 55, 15, [6, 22]],
    [4, 80, 20, [6, 26]],
    [5, 108, 26, [6, 30]],
    [6, 136, 36, [6, 34]]
  ];

  // Format info bits for ECC L (01) and Mask 0..7 (pre-XORed with 101010000010010)
  var FORMAT_L = [
    0x77c4, 0x72f3, 0x7daa, 0x789d,
    0x662f, 0x6318, 0x6c41, 0x6976
  ];

  function toUtf8Bytes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return out;
  }

  function pickVersion(byteLen) {
    for (var v = 1; v < VERSIONS.length; v++) {
      var cap = VERSIONS[v][1];
      // 4 bits mode + 8 bits len (v1..9) + byteLen*8
      if (4 + 8 + byteLen * 8 <= cap * 8) return v;
    }
    return 6;
  }

  function makeCodewords(bytes, version) {
    var dataCap = VERSIONS[version][1];
    var ecLen = VERSIONS[version][2];
    var maxBytes = Math.min(bytes.length, dataCap - 2);
    var bits = [];
    function pushBits(val, len) {
      for (var i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
    }
    pushBits(4, 4); // Byte mode (0100)
    pushBits(maxBytes, 8);
    for (var i = 0; i < maxBytes; i++) pushBits(bytes[i], 8);
    for (var t = 0; t < 4 && bits.length < dataCap * 8; t++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    var cw = [];
    for (var k = 0; k < bits.length; k += 8) {
      var b = 0;
      for (var m = 0; m < 8; m++) b = (b << 1) | bits[k + m];
      cw.push(b);
    }
    var pads = [0xec, 0x11];
    var p = 0;
    while (cw.length < dataCap) {
      cw.push(pads[p & 1]);
      p++;
    }
    // Single block for v1..v5(L); v6(L) uses 2 blocks of 68 data + 18 ec
    if (version === 6) {
      var b1 = cw.slice(0, 68);
      var b2 = cw.slice(68, 136);
      var e1 = rsEncode(b1, 18);
      var e2 = rsEncode(b2, 18);
      var inter = [];
      for (var i1 = 0; i1 < 68; i1++) { inter.push(b1[i1], b2[i1]); }
      for (var i2 = 0; i2 < 18; i2++) { inter.push(e1[i2], e2[i2]); }
      return inter;
    }
    return cw.concat(rsEncode(cw, ecLen));
  }

  function buildMatrix(text) {
    var bytes = toUtf8Bytes(text);
    var version = pickVersion(bytes.length);
    var size = version * 4 + 17;
    var grid = [];
    var reserved = [];
    for (var gi = 0; gi < size; gi++) {
      var gRow = [];
      var rRow = [];
      for (var gj = 0; gj < size; gj++) { gRow.push(null); rRow.push(false); }
      grid.push(gRow);
      reserved.push(rRow);
    }

    function setMod(r, c, val, isRes) {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      grid[r][c] = val ? 1 : 0;
      if (isRes) reserved[r][c] = true;
    }

    function placeFinder(r0, c0) {
      for (var r = -1; r <= 7; r++) {
        for (var c = -1; c <= 7; c++) {
          var inside = r >= 0 && r <= 6 && c >= 0 && c <= 6;
          var dark = inside && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
          setMod(r0 + r, c0 + c, dark, true);
        }
      }
    }

    function placeAlign(cr, cc) {
      for (var r = -2; r <= 2; r++) {
        for (var c = -2; c <= 2; c++) {
          var dark = Math.max(Math.abs(r), Math.abs(c)) === 2 || (r === 0 && c === 0);
          setMod(cr + r, cc + c, dark, true);
        }
      }
    }

    placeFinder(0, 0);
    placeFinder(0, size - 7);
    placeFinder(size - 7, 0);

    for (var i = 8; i < size - 8; i++) {
      setMod(6, i, i % 2 === 0, true);
      setMod(i, 6, i % 2 === 0, true);
    }

    var aligns = VERSIONS[version][3];
    for (var ai = 0; ai < aligns.length; ai++) {
      for (var aj = 0; aj < aligns.length; aj++) {
        var r = aligns[ai], c = aligns[aj];
        if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
        placeAlign(r, c);
      }
    }

    // Reserve format info + dark module
    for (var f = 0; f < 9; f++) {
      if (f !== 6) {
        setMod(8, f, false, true);
        setMod(f, 8, false, true);
      }
    }
    for (var f2 = 0; f2 < 8; f2++) {
      setMod(8, size - 1 - f2, false, true);
      setMod(size - 1 - f2, 8, false, true);
    }
    setMod(size - 8, 8, true, true);

    var codewords = makeCodewords(bytes, version);
    var bitIdx = 0;
    var totalBits = codewords.length * 8;
    var up = true;
    for (var col = size - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (var step = 0; step < size; step++) {
        var row = up ? size - 1 - step : step;
        for (var dx = 0; dx < 2; dx++) {
          var cc = col - dx;
          if (!reserved[row][cc]) {
            var bit = 0;
            if (bitIdx < totalBits) {
              bit = (codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
              bitIdx++;
            }
            // Mask 0: (row + col) % 2 === 0
            if ((row + cc) % 2 === 0) bit ^= 1;
            grid[row][cc] = bit;
          }
        }
      }
      up = !up;
    }

    var fmt = FORMAT_L[0];
    for (var fi = 0; fi < 15; fi++) {
      var v = (fmt >> fi) & 1;
      if (fi < 6) setMod(fi, 8, v, true);
      else if (fi < 8) setMod(fi + 1, 8, v, true);
      else setMod(size - 15 + fi, 8, v, true);

      if (fi < 8) setMod(8, size - fi - 1, v, true);
      else if (fi < 9) setMod(8, 15 - fi, v, true);
      else setMod(8, 15 - fi - 1, v, true);
    }

    return grid;
  }

  function renderToCanvas(canvas, text) {
    if (!canvas || !canvas.getContext) return;
    var grid = buildMatrix(String(text || ""));
    var n = grid.length;
    var quiet = 4;
    var total = n + quiet * 2;
    var ctx = canvas.getContext("2d");
    var size = Math.min(canvas.width, canvas.height);
    var scale = Math.floor(size / total) || 1;
    var drawSize = scale * total;
    var offset = Math.floor((size - drawSize) / 2);

    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#000000";
    for (var r = 0; r < n; r++) {
      for (var c = 0; c < n; c++) {
        if (grid[r][c]) {
          ctx.fillRect(offset + (c + quiet) * scale, offset + (r + quiet) * scale, scale, scale);
        }
      }
    }
  }

  global.SimpleQR = { buildMatrix: buildMatrix, renderToCanvas: renderToCanvas };
})(typeof window !== "undefined" ? window : this);
