import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const WGT_DIR = join(ROOT, "tizen-web");
const OUT_DIR = resolve(process.argv[2] || join(ROOT, "dist"));
const SIGNATURE_PREFIX = "WireGuard Tizen update v1\n";
const SERVICE_FILES = [
  "crypto.js", "config.js", "wg.js", "netstack.js", "proxy.js", "server.js", "companion.html"
];

const release = JSON.parse(readFileSync(join(ROOT, "release.json"), "utf8"));
const keyFile = process.env.WG_TV_KEY_FILE || join(homedir(), ".wireguard-tizen", "tizen-update-private.pem");
const privKey = createPrivateKey(readFileSync(keyFile, "utf8"));
const expectedPubPem = readFileSync(join(WGT_DIR, "service", "update-key.pem"), "utf8").trim();
const actualPubPem = createPublicKey(privKey).export({ type: "spki", format: "pem" }).toString().trim();

if (actualPubPem !== expectedPubPem) {
  throw new Error("Falscher Update-Signaturschlüssel! Stimmt nicht mit tizen-web/service/update-key.pem überein.");
}

// Compute compatibility hash matching tizen-web/service/index.js
const compatHash = createHash("sha256")
  .update(readFileSync(join(WGT_DIR, "config.xml")))
  .update(readFileSync(join(WGT_DIR, "service", "index.js")))
  .digest("hex");

const service = {};
for (const name of SERVICE_FILES) {
  service[name] = readFileSync(join(WGT_DIR, "service", name), "utf8");
}

const ui = {
  css: readFileSync(join(WGT_DIR, "styles.css"), "utf8"),
  qrcode: readFileSync(join(WGT_DIR, "qrcode.js"), "utf8"),
  script: readFileSync(join(WGT_DIR, "app.js"), "utf8")
};

const payload = JSON.stringify({
  version: release.version,
  build: release.build,
  channel: release.channel,
  compatibility: compatHash,
  notes: process.env.WG_UPDATE_NOTES || "WireGuard TV Update",
  service,
  ui
});

const signature = sign("sha256", Buffer.from(SIGNATURE_PREFIX + payload, "utf8"), privKey).toString("base64");
const envelope = JSON.stringify({ payload, signature });

if (Buffer.byteLength(envelope, "utf8") > 900_000) {
  throw new Error(`Update-Envelope überschreitet 900 KB Limit (${Buffer.byteLength(envelope, "utf8")} Bytes).`);
}

mkdirSync(OUT_DIR, { recursive: true });
const outFile = join(OUT_DIR, release.updateFile || "wg-tizen-update.json");
writeFileSync(outFile, envelope, "utf8");
console.log(`Signiertes Update erstellt: ${outFile} (${(Buffer.byteLength(envelope) / 1024).toFixed(1)} KB, v${release.version} Build ${release.build})`);
