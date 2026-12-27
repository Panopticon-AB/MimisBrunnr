import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { lstat, readFile, realpath } from "node:fs/promises";
import path from "node:path";
import { runRepoIndex, runRepoAnswer, runRepoEval } from "./repo-eval.mjs";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const fail = (code) => { throw new Error(code); };
const isRecord = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
// The shared code trims paths, so a padded path would name a different file there.
const absolute = (x) => typeof x === "string" && x.trim() === x && path.isAbsolute(x) && path.resolve(x) === x;
const inside = (a, b) => { const r = path.relative(a, b); return r === "" || (!r.startsWith(".." + path.sep) && r !== ".." && !path.isAbsolute(r)); };
const safeRepoPath = (x) => typeof x === "string" && /^[\x20-\x7e]+$/.test(x) &&
  x.trim() === x && !/[\\*?[\]"]/.test(x) &&
  x.split("/").every((s) => s && s !== "." && s !== ".." && s !== ".git");
const git = (root, args) => execFileSync("git", args, { cwd: root, timeout: 15000, maxBuffer: 32 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
const records = (b) => b.toString("utf8").split("\0").filter(Boolean);

// This profile is not a sandbox. Its caller must enforce the existing
// immutable/no-writer boundary, credential and network isolation continuously.
async function regular(p) {
  if (!absolute(p) || await realpath(p) !== p) fail("PATH_NOT_REAL");
  const info = await lstat(p);
  if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) fail("NOT_REGULAR_FILE");
  return info;
}

async function privateParent(p) {
  if (!absolute(p) || await realpath(path.dirname(p)) !== path.dirname(p)) fail("PATH_NOT_REAL");
  const info = await lstat(path.dirname(p));
  if (!info.isDirectory() || (info.mode & 0o077) !== 0 || info.uid !== process.getuid()) fail("OUTPUT_PARENT_NOT_PRIVATE");
}

async function verifiedSource(request, expected) {
  const root = request.root;
  if (!absolute(root) || await realpath(root) !== root || !(await lstat(root)).isDirectory()) fail("ROOT_NOT_REAL");
  if (git(root, ["rev-parse", "--show-toplevel"]).toString("utf8").trim() !== root ||
      git(root, ["rev-parse", "HEAD"]).toString("utf8").trim() !== expected) fail("REVISION_MISMATCH");
  if (!Array.isArray(request.include) || !request.include.length ||
      !request.include.every(safeRepoPath) || new Set(request.include).size !== request.include.length) fail("EXACT_ALLOWLIST_REQUIRED");
  if (request.denyPrivateIpPatterns === false) fail("PRIVATE_FILTER_REQUIRED");
  const head = new Map();
  for (const rec of records(git(root, ["ls-tree", "-r", "-z", expected]))) {
    const m = /^([0-7]{6}) (blob|commit) ([a-f0-9]{40})\t(.+)$/.exec(rec);
    if (!m || !safeRepoPath(m[4]) || head.has(m[4])) fail("UNSUPPORTED_TRACKED_PATH");
    head.set(m[4], { mode: m[1], oid: m[3] });
  }
  const staged = new Set();
  for (const rec of records(git(root, ["ls-files", "--stage", "-z"]))) {
    const m = /^([0-7]{6}) ([a-f0-9]{40}) 0\t(.+)$/.exec(rec);
    if (!m || staged.has(m[3]) || head.get(m[3])?.mode !== m[1] || head.get(m[3])?.oid !== m[2]) fail("INDEX_TREE_MISMATCH");
    staged.add(m[3]);
  }
  if (staged.size !== head.size || git(root, ["ls-files", "--others", "-z"]).length) fail("SHADOW_OR_UNTRACKED_INPUT");
  const expectedFiles = new Map();
  for (const name of request.include) {
    const entry = head.get(name);
    if (!entry || !["100644", "100755"].includes(entry.mode)) fail("UNADMITTED_FILE");
    const file = path.join(root, name);
    await regular(file);
    const bytes = await readFile(file);
    const blob = git(root, ["cat-file", "blob", entry.oid]);
    if (!bytes.equals(blob)) fail("SOURCE_BYTES_MISMATCH");
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    // readFile(..., "utf8") retains BOM; reject BOM and NUL rather than
    // silently normalizing differently from the shared implementation.
    if (text.includes("\0") || bytes.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) fail("UNSUPPORTED_TEXT");
    const normalized = text.replace(/\r\n?/g, "\n");
    expectedFiles.set(name, { sha256: sha256(Buffer.from(normalized)), bytes: Buffer.byteLength(normalized) });
  }
  return expectedFiles;
}

async function readIndex(indexPath, digest) {
  await privateParent(indexPath);
  await regular(indexPath);
  const bytes = await readFile(indexPath);
  if (digest && sha256(bytes) !== digest) fail("INDEX_DIGEST_MISMATCH");
  const index = JSON.parse(bytes.toString("utf8"));
  if (!isRecord(index) || index.schemaVersion !== 1 || !absolute(index.root) ||
      !Array.isArray(index.files) || !Array.isArray(index.chunks) || !/^[a-f0-9]{40}$/.test(index.indexedRevision)) fail("INDEX_INVALID");
  const files = new Set();
  for (const f of index.files) {
    if (!isRecord(f) || !safeRepoPath(f.path) || files.has(f.path) || !/^[a-f0-9]{64}$/.test(f.sha256) ||
        !Number.isSafeInteger(f.bytes) || f.bytes < 0) fail("INDEX_FILE_INVALID");
    files.add(f.path);
  }
  const ids = new Set();
  for (const c of index.chunks) {
    if (!isRecord(c) || !files.has(c.path) || typeof c.id !== "string" || ids.has(c.id) ||
        !Array.isArray(c.headingPath) || !c.headingPath.every((x) => typeof x === "string") ||
        typeof c.text !== "string" || !Number.isSafeInteger(c.ordinal) || c.ordinal < 0 ||
        c.id !== c.path + "::" + c.ordinal) fail("INDEX_CHUNK_INVALID");
    ids.add(c.id);
  }
  return { index, digest: sha256(bytes) };
}

async function main() {
  if (process.version !== "v24.24.0" || process.platform === "win32") fail("UNQUALIFIED_RUNTIME");
  if (Object.keys(process.env).some((k) => k.startsWith("GIT_")) || process.env.NODE_OPTIONS) fail("UNSANITIZED_PROCESS_ENV");
  process.env.GIT_OPTIONAL_LOCKS = "0";
  process.env.GIT_NO_LAZY_FETCH = "1";
  // core.fsmonitor in repository or user config would start another program.
  process.env.GIT_CONFIG_COUNT = "1";
  process.env.GIT_CONFIG_KEY_0 = "core.fsmonitor";
  process.env.GIT_CONFIG_VALUE_0 = "false";
  process.umask(0o077);
  const [command, stdin, binding, value, ...rest] = process.argv.slice(2);
  if (rest.length || stdin !== "--stdin" || !["index-repo", "answer-repo", "eval-repo"].includes(command)) fail("UNSUPPORTED_COMMAND");
  const expectedFlag = command === "index-repo" ? "--expected-revision" : "--index-sha256";
  if (binding !== expectedFlag || !(command === "index-repo" ? /^[a-f0-9]{40}$/ : /^[a-f0-9]{64}$/).test(value ?? "")) fail("SOURCE_BINDING_REQUIRED");
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    if (!Buffer.isBuffer(chunk)) fail("REQUEST_INVALID_BYTES");
    if (chunk.length > 1024 * 1024 - size) fail("REQUEST_TOO_LARGE");
    if (chunk.length === 0) continue;
    chunks.push(chunk);
    size += chunk.length;
  }
  let raw;
  try {
    // Preserve BOM handling of JSON.parse while rejecting malformed UTF-8.
    raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks, size));
  } catch {
    fail("REQUEST_INVALID_UTF8");
  }
  const request = JSON.parse(raw);
  if (!isRecord(request)) fail("REQUEST_INVALID");
  if (command === "index-repo") {
    const expectedFiles = await verifiedSource(request, value);
    await privateParent(request.outputPath);
    if (inside(request.root, request.outputPath)) fail("OUTPUT_INSIDE_SOURCE");
    try { await lstat(request.outputPath); fail("OUTPUT_EXISTS"); } catch (e) { if (e.code !== "ENOENT") throw e; }
    const result = await runRepoIndex(request);
    const { index, digest } = await readIndex(request.outputPath);
    if (index.root !== request.root || index.indexedRevision !== value ||
        git(request.root, ["rev-parse", "HEAD"]).toString("utf8").trim() !== value) fail("INDEX_REVISION_MISMATCH");
    for (const f of index.files) {
      const expected = expectedFiles.get(f.path);
      if (!expected || expected.sha256 !== f.sha256 || expected.bytes !== f.bytes) fail("INDEX_CORPUS_MISMATCH");
    }
    // Exact corpus parity, including excluded files, is checked externally
    // against the pre-screened suite; this checks every emitted file.
    const emitted = new Set(index.files.map((f) => f.path));
    const omittedFiles = [...expectedFiles.keys()].filter((name) => !emitted.has(name));
    console.log(JSON.stringify({ ...result, indexSha256: digest, omittedFiles }));
    return;
  }
  // Digest is from trusted operator custody, never the untrusted index itself.
  const { index } = await readIndex(request.indexPath, value);
  try {
    if (await realpath(index.root) !== index.root) fail("ROOT_NOT_REAL");
  } catch (error) {
    if (error.code !== "ENOENT") throw error; // absent source -> core UNKNOWN
  }
  const result = command === "answer-repo" ? await runRepoAnswer(request) : await runRepoEval(request);
  await readIndex(request.indexPath, value);
  if (request.contextPacketBudget && command === "answer-repo") {
    const packet = result.contextPacket;
    if (!isRecord(packet) || packet.authority !== "advisory" || packet.canonical !== false ||
        packet.instructionAuthority !== "none" || packet.schemaVersion !== "mimisbrunnr.repository-context-packet/v1" ||
        Math.ceil(JSON.stringify(packet).length / 4) > request.contextPacketBudget.maxTokens ||
        packet.budgetUsage.tokenEstimate > request.contextPacketBudget.maxTokens) fail("PACKET_BUDGET_OR_AUTHORITY_INVALID");
  }
  console.log(JSON.stringify(result));
}
try {
  await main();
} catch (error) {
  // Do not echo arbitrary payloads, local paths, or Git stderr.
  const message = error?.message ?? "";
  const code = message === "REQUEST_INVALID_UTF8" || /^[A-Z_]+$/.test(message) ? message : "LOCAL_RETRIEVAL_REJECTED";
  console.log(JSON.stringify({ ok: false, error: code }));
  process.exitCode = 1;
}
