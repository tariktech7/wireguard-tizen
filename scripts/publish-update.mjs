import { createPublicKey, verify } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const IN_DIR = resolve(process.argv[2] || join(ROOT, "dist"));
const SIGNATURE_PREFIX = "WireGuard Tizen update v1\n";

const release = JSON.parse(readFileSync(join(ROOT, "release.json"), "utf8"));
const pubPem = readFileSync(join(ROOT, "tizen-web", "service", "update-key.pem"), "utf8");
const pubKey = createPublicKey(pubPem);
const fileName = release.updateFile || "wg-tizen-update.json";
const branch = release.updateBranch || "tizen-updates";
const ref = `refs/heads/${branch}`;
const filePath = join(IN_DIR, fileName);

function validSignature(envelope) {
  return verify(
    "sha256",
    Buffer.from(SIGNATURE_PREFIX + envelope.payload, "utf8"),
    pubKey,
    Buffer.from(envelope.signature, "base64")
  );
}

function git(args, input) {
  const res = spawnSync("git", args, { cwd: ROOT, input, encoding: "utf8", maxBuffer: 4_000_000 });
  if (res.status !== 0) {
    throw new Error(res.stderr || `git ${args[0]} fehlgeschlagen`);
  }
  return res.stdout.trim();
}

const raw = readFileSync(filePath);
if (raw.length > 900_000) throw new Error(`Datei zu groß: ${fileName}`);
const envelope = JSON.parse(raw.toString("utf8"));
const bundle = JSON.parse(envelope.payload);

if (bundle.version !== release.version || bundle.build !== release.build || !validSignature(envelope)) {
  throw new Error(`Signatur- oder Versionsprüfung fehlgeschlagen für ${fileName}`);
}

const blob = git(["hash-object", "-w", "--", filePath]);
const remote = git(["ls-remote", "origin", ref]);
const parent = remote ? remote.split(/\s+/)[0] : null;
if (parent) git(["fetch", "--no-tags", "origin", ref]);

let targetBlob = blob;
if (parent) {
  const prevRef = `${parent}:${fileName}`;
  const prev = JSON.parse(git(["show", prevRef]));
  const prevBundle = JSON.parse(prev.payload);
  if (prevBundle.build > bundle.build) {
    throw new Error(`Build ${bundle.build} ist älter als bereits veröffentlichter Build ${prevBundle.build}.`);
  }
  if (prevBundle.build === bundle.build) {
    if (prev.payload !== envelope.payload || !validSignature(prev)) {
      throw new Error(`Erhöhe build in release.json, bevor ${fileName} ersetzt wird.`);
    }
    targetBlob = git(["rev-parse", prevRef]);
  }
}

const tree = git(["mktree"], `100644 blob ${targetBlob}\t${fileName}\n`);
if (parent && tree === git(["rev-parse", `${parent}^{tree}`])) {
  console.log(`Update v${release.version} Build ${release.build} ist bereits auf ${branch} veröffentlicht.`);
  process.exit(0);
}

const commitArgs = ["commit-tree", tree];
if (parent) commitArgs.push("-p", parent);
commitArgs.push("-m", `WireGuard TV ${release.version} build ${release.build} (${release.channel})`);
const commit = git(commitArgs);

git(["push", "origin", `${commit}:${ref}`]);
console.log(`Veröffentlicht auf ${ref}: ${commit}`);
console.log(`Raw-URL: https://raw.githubusercontent.com/${release.repo}/${branch}/${fileName}`);
