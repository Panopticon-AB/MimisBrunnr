import { createHash } from "node:crypto";
import { mkdir, readFile, realpath, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const source = "apps/mimir-cli/src/repo-eval.ts";
const contract = "packages/domain/src/retrieval/repository-context-packet.ts";
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const gitBlob = (b) => createHash("sha1").update("blob " + b.length + "\0").update(b).digest("hex");
const inside = (a, b) => { const r = path.relative(a, b); return r === "" || (!r.startsWith(".." + path.sep) && r !== ".." && !path.isAbsolute(r)); };

async function build() {
  if (process.version !== "v22.24.0") throw new Error("Unqualified Node version");
  if (process.argv.length !== 3 || !path.isAbsolute(process.argv[2])) throw new Error("Supply one absolute new output directory");
  const out = path.resolve(process.argv[2]);
  if (inside(root, out) || await realpath(root) !== root || await realpath(path.dirname(out)) !== path.dirname(out)) {
    throw new Error("Output must be outside the source tree, with a real existing parent");
  }
  const ts = await readFile(path.join(root, source));
  const types = await readFile(path.join(root, contract));
  if (gitBlob(ts) !== "8de47d9c9514c99d6a5152e6f306c9eb7c71802e" || gitBlob(types) !== "29b913797bf7c523d8872acf831868c90222ef2e") {
    throw new Error("Reviewed retrieval source or type contract changed; requalification required");
  }
  // The reviewed TS file has only the five built-in runtime imports and one
  // erased type-only import. No package installation or TypeScript compiler.
  const js = stripTypeScriptTypes(ts.toString("utf8"), { mode: "strip" });
  const imports = [...js.matchAll(/^import\s+.*?\s+from\s+"([^"]+)";/gm)].map((m) => m[1]);
  if (JSON.stringify(imports) !== JSON.stringify(["node:crypto", "node:child_process", "node:fs/promises", "node:path", "node:util"]) ||
      /\bimport\s*\(|\brequire\s*\(|@mimir\/domain/.test(js)) throw new Error("Unexpected emitted import surface");
  const cli = await readFile(path.join(here, "cli.mjs"));
  const licenseStatus = "UNRESOLVED_DISTRIBUTION_RIGHTS";
  const sbom = {
    bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
    metadata: { component: { type: "application", name: "mimisbrunnr-local-retrieval", version: "0.1.0", "bom-ref": "local-retrieval" } },
    components: [], dependencies: [{ ref: "local-retrieval", dependsOn: [] }]
  };
  const outputs = { "repo-eval.mjs": Buffer.from(js), "cli.mjs": cli, "sbom.cdx.json": Buffer.from(JSON.stringify(sbom, null, 2) + "\n") };
  const manifest = {
    profile: "local-retrieval", node: process.version, externalPrerequisites: ["Node.js", "Git"],
    source: { [source]: sha256(ts), [contract]: sha256(types), "profiles/local-retrieval/cli.mjs": sha256(cli), "profiles/local-retrieval/build.mjs": sha256(await readFile(fileURLToPath(import.meta.url))) },
    files: Object.fromEntries(Object.entries(outputs).map(([name, bytes]) => [name, sha256(bytes)])),
    externalNpmRuntimeDependencies: 0, externalNpmBuildDependencies: 0,
    licenseStatus, scope: "artifact-only npm graph; host runtime, tooling, rights and isolation require separate qualification"
  };
  await mkdir(out, { mode: 0o700 });
  for (const [name, bytes] of Object.entries(outputs)) await writeFile(path.join(out, name), bytes, { flag: "wx", mode: 0o600 });
  await writeFile(path.join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", { flag: "wx", mode: 0o600 });
  console.log("LOCAL_RETRIEVAL_ARTIFACT_BUILT");
}
try { await build(); } catch (error) { console.error(error.message); process.exitCode = 1; }
