import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

const here = path.dirname(fileURLToPath(import.meta.url));
const build = path.join(here, "build.mjs");
const hash = (b) => createHash("sha256").update(b).digest("hex");
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_") && k !== "NODE_OPTIONS"));
const git = (root, ...args) => execFileSync("git", args, { cwd: root, env, stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
const commit = (root) => git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "-m", "synthetic");
const node = (...args) => execFileSync(process.execPath, args, { env, stdio: ["ignore", "pipe", "pipe"] });

test("standalone artifact, parity and negative boundaries", async (t) => {
  const temp = await mkdtemp(path.join(await realpath(os.tmpdir()), "mimir-local-fixture-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const a = path.join(temp, "artifact-a");
  const b = path.join(temp, "artifact-b");
  node(build, a);
  node(build, b);
  assert.deepEqual((await readdir(a)).sort(), ["cli.mjs", "manifest.json", "repo-eval.mjs", "sbom.cdx.json"]);
  for (const f of await readdir(a)) assert.deepEqual(await readFile(path.join(a, f)), await readFile(path.join(b, f)));
  const manifest = JSON.parse(await readFile(path.join(a, "manifest.json"), "utf8"));
  assert.equal(manifest.node, "v24.24.0");
  assert.equal(manifest.externalNpmRuntimeDependencies, 0);
  assert.equal(manifest.externalNpmBuildDependencies, 0);
  for (const [file, digest] of Object.entries(manifest.files)) assert.equal(hash(await readFile(path.join(a, file))), digest);
  assert.deepEqual(JSON.parse(await readFile(path.join(a, "sbom.cdx.json"), "utf8")).components, []);
  assert.throws(() => node(build, a));
  const core = await import(pathToFileURL(path.join(a, "repo-eval.mjs")).href);
  const cli = path.join(a, "cli.mjs");
  const repo = path.join(temp, "repo");
  const cache = path.join(temp, "cache");
  const indexPath = path.join(cache, "index.json");
  await mkdir(repo);
  await mkdir(cache, { mode: 0o700 });
  await mkdir(path.join(repo, "docs"));
  await writeFile(path.join(repo, "docs", "restore.md"), "# Restore\n\nRestore backups with explicit approval.\n");
  await writeFile(path.join(repo, "README.md"), "# Overview\n\nRepository context.\n");
  await writeFile(path.join(repo, ".gitignore"), "ignored.txt\n");
  git(repo, "init");
  git(repo, "add", ".");
  commit(repo);
  const revision = git(repo, "rev-parse", "HEAD");
  const run = (command, payload, value, flag = command === "index-repo" ? "--expected-revision" : "--index-sha256") => {
    const x = spawnSync(process.execPath, [cli, command, "--stdin", flag, value], { env, input: JSON.stringify(payload), encoding: "utf8", timeout: 30000 });
    assert.equal(x.error, undefined);
    return { status: x.status, body: JSON.parse(x.stdout) };
  };
  const reject = (command, payload, value, error) => {
    const x = run(command, payload, value);
    assert.equal(x.status, 1);
    assert.equal(x.body.ok, false);
    if (error) assert.equal(x.body.error, error);
  };
  const request = { root: repo, include: ["README.md", "docs/restore.md"], outputPath: indexPath };
  reject("index-repo", request, "0".repeat(40), "REVISION_MISMATCH");
  reject("index-repo", { ...request, include: ["docs/"] }, revision, "EXACT_ALLOWLIST_REQUIRED");
  reject("index-repo", { ...request, include: ["docs/*"] }, revision, "EXACT_ALLOWLIST_REQUIRED");
  reject("index-repo", { ...request, denyPrivateIpPatterns: false }, revision, "PRIVATE_FILTER_REQUIRED");
  await writeFile(path.join(repo, "ignored.txt"), "synthetic shadow");
  reject("index-repo", request, revision, "SHADOW_OR_UNTRACKED_INPUT");
  await rm(path.join(repo, "ignored.txt"));
  const file = path.join(repo, "README.md");
  const original = await readFile(file);
  await writeFile(file, "dirty synthetic text");
  reject("index-repo", request, revision, "SOURCE_BYTES_MISMATCH");
  await writeFile(file, original);
  const other = path.join(temp, "outside.txt");
  await writeFile(other, "synthetic outside text");
  await rm(file);
  await symlink(other, file);
  reject("index-repo", request, revision);
  await rm(file);
  await writeFile(file, original);
  const docs = path.join(repo, "docs");
  const moved = path.join(temp, "moved-docs");
  await rename(docs, moved);
  await symlink(moved, docs);
  reject("index-repo", request, revision);
  await rm(docs);
  await rename(moved, docs);
  await symlink(cache, path.join(temp, "alias"));
  reject("index-repo", { ...request, outputPath: path.join(temp, "alias", "index.json") }, revision);
  await chmod(cache, 0o755);
  reject("index-repo", request, revision, "OUTPUT_PARENT_NOT_PRIVATE");
  await chmod(cache, 0o700);
  reject("index-repo", { ...request, outputPath: indexPath + " " }, revision, "PATH_NOT_REAL");
  // Repository configuration must not be able to start another program.
  const started = path.join(temp, "fsmonitor-started");
  const monitor = path.join(temp, "fsmonitor.sh");
  await writeFile(monitor, `#!/bin/sh\necho started >> "${started}"\nexit 1\n`);
  await chmod(monitor, 0o700);
  git(repo, "config", "core.fsmonitor", monitor);
  git(repo, "ls-files", "--others");
  assert.ok((await readdir(temp)).includes("fsmonitor-started"), "fixture must start without the profile");
  await rm(started);
  const indexed = run("index-repo", request, revision);
  assert.ok(!(await readdir(temp)).includes("fsmonitor-started"));
  git(repo, "config", "--unset", "core.fsmonitor");
  assert.equal(indexed.status, 0);
  assert.equal(indexed.body.fileCount, 2);
  assert.equal(indexed.body.indexedRevision, revision);
  const bytes = await readFile(indexPath);
  const digest = indexed.body.indexSha256;
  assert.equal(hash(bytes), digest);
  reject("index-repo", request, revision, "OUTPUT_EXISTS");
  const directIndex = path.join(cache, "direct.json");
  const direct = await core.runRepoIndex({ ...request, outputPath: directIndex });
  const { indexSha256, indexPath: ignored, omittedFiles, ...otherFields } = indexed.body;
  assert.deepEqual(omittedFiles, []);
  const { indexPath: ignoredDirect, ...directFields } = direct;
  assert.deepEqual(otherFields, directFields);
  const x = JSON.parse(bytes), y = JSON.parse(await readFile(directIndex, "utf8"));
  delete x.createdAt; delete y.createdAt;
  assert.deepEqual(x, y);
  const answer = { indexPath, repository: "fixture/panopticon", query: "restore backup approval", rankingProfile: "panopticon",
    requireSourcePathCitations: true, contextPacketBudget: { maxTokens: 500, maxSources: 2, maxRawExcerpts: 1, maxSummarySentences: 1 } };
  const result = run("answer-repo", answer, digest);
  assert.equal(result.status, 0);
  assert.deepEqual(result.body, await core.runRepoAnswer(answer));
  assert.equal(result.body.contextPacket.authority, "advisory");
  assert.equal(result.body.contextPacket.canonical, false);
  assert.equal(result.body.contextPacket.instructionAuthority, "none");
  assert.equal(result.body.contextPacket.validationFresh, true);
  assert.equal(result.body.citations[0].path, "docs/restore.md");

  // Inject the exact Buffer boundaries into the real CLI entrypoint. A pipe
  // with multiple writes is insufficient: the OS may coalesce those writes.
  const splitHarness = [
    'import { readFileSync } from "node:fs";',
    'import { pathToFileURL } from "node:url";',
    'const [cli, digest] = process.argv.slice(1);',
    'const chunks = JSON.parse(readFileSync(0, "utf8")).map((s) => Buffer.from(s, "base64"));',
    'Object.defineProperty(process, "stdin", { configurable: true, value: {',
    '  async *[Symbol.asyncIterator]() { for (const chunk of chunks) yield chunk; }',
    '} });',
    'process.argv = [process.execPath, cli, "answer-repo", "--stdin", "--index-sha256", digest];',
    'await import(pathToFileURL(cli).href);'
  ].join("\n");
  const runChunks = (chunks) => {
    const x = spawnSync(process.execPath, ["--input-type=module", "--eval", splitHarness, cli, digest], {
      env, input: JSON.stringify(chunks.map((chunk) => chunk.toString("base64"))),
      encoding: "utf8", timeout: 30000
    });
    assert.equal(x.error, undefined);
    return { status: x.status, body: JSON.parse(x.stdout) };
  };
  const unicodeAnswer = { ...answer, query: "restore åäö 🧪" };
  const unicodeBytes = Buffer.from(JSON.stringify(unicodeAnswer), "utf8");
  const marker = Buffer.from("åäö 🧪", "utf8");
  const start = unicodeBytes.indexOf(marker);
  assert.ok(start >= 0);
  const split = [unicodeBytes.subarray(0, start),
    ...Array.from(marker, (byte) => Buffer.from([byte])),
    unicodeBytes.subarray(start + marker.length)];
  assert.deepEqual(Buffer.concat(split), unicodeBytes);
  // Reproduce the old decoder's corruption while retaining parseable JSON.
  assert.notEqual(JSON.parse(split.map((chunk) => chunk.toString("utf8")).join("")).query, unicodeAnswer.query);
  const expectedUnicode = JSON.parse(JSON.stringify(await core.runRepoAnswer(unicodeAnswer)));
  const splitResult = runChunks(split);
  assert.equal(splitResult.status, 0);
  assert.equal(splitResult.body.contextPacket.query, unicodeAnswer.query);
  assert.deepEqual(splitResult.body, expectedUnicode);
  const asciiBytes = Buffer.from(JSON.stringify(answer));
  assert.deepEqual(runChunks([asciiBytes.subarray(0, 7), asciiBytes.subarray(7)]), result);

  const rawRun = (input) => {
    const x = spawnSync(process.execPath, [cli, "answer-repo", "--stdin", "--index-sha256", digest], {
      env, input, encoding: "utf8", timeout: 30000
    });
    assert.equal(x.error, undefined);
    return { status: x.status, body: JSON.parse(x.stdout) };
  };
  const invalid = Buffer.concat([unicodeBytes.subarray(0, start), Buffer.from([0xc3, 0x28]),
    unicodeBytes.subarray(start + marker.length)]);
  assert.doesNotThrow(() => JSON.parse(invalid.toString("utf8")));
  const invalidResult = { status: 1, body: { ok: false, error: "REQUEST_INVALID_UTF8" } };
  assert.deepEqual(rawRun(invalid), invalidResult);
  assert.deepEqual(runChunks([unicodeBytes, Buffer.from([0xe2]), Buffer.from([0x82])]), invalidResult);
  assert.deepEqual(rawRun(Buffer.concat([unicodeBytes, Buffer.from([0xf0, 0x9f])])), invalidResult);

  // Only the exact UTF8 reason code is added; unrelated digit-bearing errors remain sanitized.
  const digitErrorHarness = splitHarness.replace(
    'for (const chunk of chunks) yield chunk;',
    'throw new Error("REQUEST_INVALID_UTF9");'
  );
  assert.notEqual(digitErrorHarness, splitHarness);
  const digitError = spawnSync(process.execPath, ["--input-type=module", "--eval", digitErrorHarness, cli, digest], {
    env, input: "[]", encoding: "utf8", timeout: 30000
  });
  assert.equal(digitError.error, undefined);
  assert.equal(digitError.status, 1);
  assert.deepEqual(JSON.parse(digitError.stdout), { ok: false, error: "LOCAL_RETRIEVAL_REJECTED" });

  // Padding is JSON whitespace, not query data; the Unicode request remains
  // below the old code-unit limit even when the real byte limit is exceeded.
  const limit = 1024 * 1024;
  const exact = Buffer.concat([unicodeBytes, Buffer.alloc(limit - unicodeBytes.length, 0x20)]);
  assert.equal(exact.length, limit);
  assert.deepEqual(rawRun(exact), { status: 0, body: expectedUnicode });
  const oversized = Buffer.concat([exact, Buffer.from(" ")]);
  assert.equal(oversized.length, limit + 1);
  assert.ok(oversized.toString("utf8").length <= limit);
  assert.deepEqual(rawRun(oversized), { status: 1, body: { ok: false, error: "REQUEST_TOO_LARGE" } });
  const evaluation = { indexPath, tests: [{ id: "restore", prompt: "restore backups", expectedFiles: ["docs/restore.md"] }] };
  const evaluated = run("eval-repo", evaluation, digest);
  assert.equal(evaluated.status, 0);
  assert.deepEqual(evaluated.body, JSON.parse(JSON.stringify(await core.runRepoEval(evaluation))));
  reject("answer-repo", answer, "0".repeat(64), "INDEX_DIGEST_MISMATCH");
  // The digest must be checked on the same file that is read.
  await writeFile(indexPath + " ", bytes, { mode: 0o600 });
  reject("answer-repo", { ...answer, indexPath: indexPath + " " }, digest, "PATH_NOT_REAL");
  reject("eval-repo", { ...evaluation, indexPath: indexPath + " " }, digest, "PATH_NOT_REAL");
  await rm(indexPath + " ");
  await writeFile(indexPath, Buffer.concat([bytes, Buffer.from(" ")]));
  reject("answer-repo", answer, digest, "INDEX_DIGEST_MISMATCH");
  await writeFile(indexPath, bytes);
  const bad = JSON.parse(bytes);
  bad.chunks[0].path = "unadmitted.md";
  const badBytes = Buffer.from(JSON.stringify(bad));
  await writeFile(indexPath, badBytes);
  reject("answer-repo", answer, hash(badBytes), "INDEX_CHUNK_INVALID");
  await writeFile(indexPath, bytes);
  reject("answer-repo", { ...answer, query: "x".repeat(4000) }, digest, "PACKET_BUDGET_OR_AUTHORITY_INVALID");
  assert.equal(run("version", {}, digest).status, 1);
  assert.equal(run("answer-repo", answer, digest, "--wrong-flag").status, 1);
  await writeFile(file, "# Changed committed text\n");
  await mkdir(path.join(repo, "secrets"));
  await writeFile(path.join(repo, "secrets", "x.md"), "synthetic excluded text\n");
  await writeFile(path.join(repo, "docs", "undeclared.md"), "synthetic undeclared marker\n");
  git(repo, "add", ".");
  commit(repo);
  // Built-in exclusions are reported, and undeclared text never reaches the index.
  const secondPath = path.join(cache, "second.json");
  const second = run("index-repo", { ...request, include: [...request.include, "secrets/x.md"], outputPath: secondPath },
    git(repo, "rev-parse", "HEAD"));
  assert.equal(second.status, 0);
  assert.deepEqual(second.body.omittedFiles, ["secrets/x.md"]);
  assert.doesNotMatch(await readFile(secondPath, "utf8"), /undeclared|synthetic excluded/);
  const stale = run("answer-repo", answer, digest);
  assert.equal(stale.status, 0);
  assert.equal(stale.body.contextPacket.validationFresh, false);
  await rename(repo, path.join(temp, "absent-source"));
  const unknown = run("answer-repo", answer, digest);
  assert.equal(unknown.status, 0);
  assert.equal(unknown.body.contextPacket.validationFresh, "unknown");
});

test("excerpts show the part of a section that matches the question", async (t) => {
  const temp = await mkdtemp(path.join(await realpath(os.tmpdir()), "mimir-excerpt-fixture-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const artifact = path.join(temp, "artifact");
  node(build, artifact);
  const core = await import(pathToFileURL(path.join(artifact, "repo-eval.mjs")).href);
  const filler = "Filler text about nothing at all. ".repeat(30);
  const answerFor = async (name, text, query = "Which harbour policy covers cranes?") => {
    const repo = path.join(temp, name);
    await mkdir(repo);
    await writeFile(path.join(repo, "harbour.md"), text);
    git(repo, "init");
    git(repo, "add", ".");
    commit(repo);
    const indexPath = path.join(temp, `${name}.json`);
    await core.runRepoIndex({ root: repo, include: ["harbour.md"], outputPath: indexPath });
    const answer = await core.runRepoAnswer({ indexPath, repository: "fixture/harbour", query,
      contextPacketBudget: { maxTokens: 500, maxSources: 1, maxRawExcerpts: 1, maxSummarySentences: 1 } });
    const excerpt = answer.contextPacket.evidence[0].excerpt;
    assert.equal(answer.findings[0].text, excerpt);
    assert.ok(excerpt.length <= 320, `${name}: ${excerpt.length}`);
    return excerpt;
  };
  const rule = "Cranes need a lantern permit.";
  const heading = "# Harbour policy\n\n";

  // A section that fits is returned whole.
  assert.equal(await answerFor("short", `${heading}${rule}\n`), `# Harbour policy ${rule}`);
  // The opening is kept when nothing later matches more of the question.
  const opening = await answerFor("opening", `${heading}${rule} ${filler}`);
  assert.ok(opening.startsWith(`# Harbour policy ${rule}`) && opening.endsWith("..."));
  const unmatched = await answerFor("heading-only", `${heading}${filler}`);
  assert.ok(unmatched.startsWith("# Harbour policy Filler") && unmatched.endsWith("..."));
  // Otherwise the heading stays, followed by the part with the question's words.
  const lead = "# Harbour policy ...";
  const middle = await answerFor("middle", `${heading}${filler}${rule} ${filler}`);
  assert.ok(middle.startsWith(lead) && middle.includes(rule) && middle.endsWith("..."), middle);
  const last = await answerFor("last", `${heading}${filler}${rule}\n`);
  assert.ok(last.startsWith(lead) && last.endsWith(rule), last);
  // Expansion terms such as backup-policy never outweigh the question's own words.
  const zebra = "The zebra backup does run at noon.";
  const expanded = await answerFor("expanded", `# Notes\n\n${zebra} ${filler}See backup-policy for all backups. ${filler}`,
    "When does the zebra backup run");
  assert.ok(expanded.includes(zebra), expanded);
  // Accented words of the question are found in the text.
  const restore = "\u00c5terst\u00e4llning g\u00f6rs klockan tolv.";
  const accented = await answerFor("accented", `# Notes\n\n${restore} ${filler}Zebra finns. ${filler}`,
    "N\u00e4r g\u00f6rs \u00e5terst\u00e4llning f\u00f6r zebra");
  assert.ok(accented.includes(restore), accented);
  // The opening is measured as long as it is shown: here owls ends at character 316.
  const short = "# Pets\n\ncat ";
  const edge = `${short}${"z ".repeat(200)}`.slice(0, 313) + "owls ";
  const opened = await answerFor("edge", `${edge}${"z ".repeat(200)}lions ${"z ".repeat(200)}`, "cat owls lions");
  assert.ok(opened.includes("cat") && opened.includes("owls"), opened);
  // Only whole words in the heading count as shown.
  const partial = await answerFor("partial", `# Categories\n\n${filler}One cat sleeps. ${filler}`, "sleepy cat");
  assert.ok(partial.startsWith("# Categories ...") && partial.includes("One cat sleeps."), partial);
  // Lower-casing can change the length of a text; the opening is the safe choice.
  const shifted = await answerFor("shifted", `${heading}${"\u0130 ".repeat(200)}${rule}\n`);
  assert.ok(shifted.startsWith("# Harbour policy \u0130"), shifted);
  // A long word without a boundary still gives a bounded excerpt with the match.
  const unbroken = await answerFor("unbroken", `${heading}${"x".repeat(900)}cranes${"y".repeat(900)}\n`);
  assert.ok(unbroken.includes("cranes"), unbroken);
});

test("retrieval regressions: section selection and excerpt coverage", async (t) => {
  const temp = await mkdtemp(path.join(await realpath(os.tmpdir()), "mimir-retrieval-regression-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const artifact = path.join(temp, "artifact");
  node(build, artifact);
  const core = await import(pathToFileURL(path.join(artifact, "repo-eval.mjs")).href);
  const file = "exhibition.md";
  const answerFor = async (name, text, query) => {
    const repo = path.join(temp, name);
    await mkdir(repo);
    await writeFile(path.join(repo, file), text);
    git(repo, "init");
    git(repo, "add", ".");
    commit(repo);
    const indexPath = path.join(temp, `${name}.json`);
    await core.runRepoIndex({ root: repo, include: [file], outputPath: indexPath });
    return core.runRepoAnswer({
      indexPath, repository: "fixture/museum", query, maxSources: 2,
      contextPacketBudget: { maxTokens: 1000, maxSources: 2, maxRawExcerpts: 2, maxSummarySentences: 1 }
    });
  };
  const selectionQuery = "brass compass gallery";
  const placement = "Displayed in Room Seven.";
  const confirmed = `# Confirmed placement\nBrass compass gallery. ${placement}\n`;
  const draft = "# Draft placard\nBrass compass gallery. Placement is not known.\n";
  const advisoryQuery = "Which museum label says what the display is advisory";
  const advisory = "The museum label is advisory.";
  const hasRaw = (answer, literal) => answer.findings.some((f) =>
    f.citations.some((citation) => citation.startsWith(file + "#")) && f.text.includes(literal));
  const hasPacket = (answer, literal) => answer.contextPacket.evidence.some((e) =>
    e.path === file && typeof e.excerpt === "string" && e.excerpt.includes(literal));

  await t.test("short matching section controls preserve exact evidence", async () => {
    const single = await answerFor("placement-control", confirmed, selectionQuery);
    assert.ok(hasRaw(single, placement) && hasPacket(single, placement));
    const short = await answerFor("excerpt-control", `# Label\n${advisory}\n`, advisoryQuery);
    assert.ok(hasRaw(short, advisory) && hasPacket(short, advisory));
  });

  await t.test("a relevant second section in the same file survives a ranking tie", async () => {
    const answer = await answerFor("selection", draft + confirmed, selectionQuery);
    const target = `${file}::1`;
    assert.ok(answer.retrievalHealth.topCandidates.some((candidate) => candidate.chunkId === target),
      "the relevant second heading must be present in ranked candidates");
    assert.ok(answer.citations.some((citation) => citation.chunkId === target),
      "ranked relevant heading was lost during selection");
    assert.ok(hasRaw(answer, placement), "raw answer omitted the confirmed placement");
    assert.ok(hasPacket(answer, placement), "context packet omitted the confirmed placement");
  });

  await t.test("a selected long section retains the answer-bearing literal", async () => {
    const filler = "Inventory notes are maintained for museum visitors. ".repeat(14);
    const text = `# Label\nWhich museum label says what the display is being discussed.\n${filler}\n${advisory}\n`;
    const answer = await answerFor("excerpt", text, advisoryQuery);
    assert.ok(answer.citations.some((citation) => citation.chunkId === `${file}::0`),
      "the single relevant section must be selected");
    assert.ok(answer.findings.every((finding) => finding.text.length <= 320));
    assert.ok(hasRaw(answer, advisory), "raw excerpt omitted the answer-bearing literal");
    assert.ok(hasPacket(answer, advisory), "context packet omitted the answer-bearing literal");
  });
});
