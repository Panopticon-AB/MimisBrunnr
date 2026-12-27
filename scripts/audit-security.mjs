#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

export const ALLOWED_AUDIT_ADVISORIES = [
  {
    githubAdvisoryId: "GHSA-w5hq-g745-h8pq",
    moduleName: "uuid",
    severity: "moderate",
    allowedPathPatterns: [
      /^(packages__infrastructure|vendor__codex-claude-voltagent-client)>@voltagent\/core>uuid$/u,
      /^(packages\/infrastructure|vendor\/codex-claude-voltagent-client)>@voltagent\/core@2\.10\.\d+>uuid@9\.0\.1$/u,
      /^apps\/mimir-(api|cli|control-mcp|mcp|toolbox-mcp)>@mimir\/infrastructure@[^>]+>@voltagent\/core@2\.10\.\d+>uuid@9\.0\.1$/u
    ],
    rationale:
      "@voltagent/core 2.10.x still depends on uuid ^9.0.1. uuid >=14 is the patched line, but a forced override would change the transitive dependency outside the upstream package contract. Remove this exception when VoltAgent publishes a compatible patched dependency."
  }
];

export function classifyAuditReport(report) {
  if (!isRecord(report) || !isRecord(report.advisories)) {
    throw new Error("AUDIT_REPORT_INVALID");
  }
  const advisories = Object.values(report.advisories);
  const allowed = [];
  const blocking = [];

  for (const advisory of advisories) {
    const matchingRule = ALLOWED_AUDIT_ADVISORIES.find((rule) =>
      advisoryMatchesRule(advisory, rule)
    );
    if (matchingRule) {
      allowed.push({ advisory, rule: matchingRule });
    } else {
      blocking.push(advisory);
    }
  }

  return { allowed, blocking };
}

export function renderAuditDecision(decision) {
  const lines = [];

  for (const { advisory, rule } of decision.allowed) {
    lines.push(
      `Allowed advisory: ${advisory.github_advisory_id ?? advisory.id} (${advisory.module_name}, ${advisory.severity})`,
      `Reason: ${rule.rationale}`
    );
  }

  for (const advisory of decision.blocking) {
    lines.push(
      `Blocking advisory: ${advisory.github_advisory_id ?? advisory.id} (${advisory.module_name ?? "unknown"}, ${advisory.severity ?? "unknown"})`,
      `Title: ${advisory.title ?? "unknown"}`,
      `Paths: ${getAdvisoryPaths(advisory).join(", ") || "unknown"}`
    );
  }

  return lines.join("\n");
}

// pnpm 11.29.1 reports all severity counts in metadata, but filters
// advisories and its exit code by --audit-level. Validate both before
// applying the existing, path-scoped exception. Unknown formats fail closed.
const SEVERITIES = ["info", "low", "moderate", "high", "critical"];
const BLOCKING_SEVERITIES = SEVERITIES.slice(2);

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

export function evaluateAuditResult(audit) {
  if (!audit || audit.error || audit.signal || ![0, 1].includes(audit.status)) {
    throw new Error("AUDIT_PROCESS_FAILED");
  }
  if (typeof audit.stdout !== "string" || !audit.stdout.trim()) {
    throw new Error("AUDIT_REPORT_EMPTY");
  }
  let report;
  try {
    report = JSON.parse(audit.stdout);
  } catch {
    throw new Error("AUDIT_REPORT_INVALID_JSON");
  }
  if (!isRecord(report) || Object.hasOwn(report, "error") ||
      !isRecord(report.advisories) || !isRecord(report.metadata) ||
      !isRecord(report.metadata.vulnerabilities)) {
    throw new Error("AUDIT_REPORT_INVALID");
  }

  const metadata = report.metadata;
  if (!["dependencies", "devDependencies", "optionalDependencies", "totalDependencies"]
      .every((key) => isCount(metadata[key])) || metadata.totalDependencies === 0 ||
      !SEVERITIES.every((severity) => isCount(metadata.vulnerabilities[severity]))) {
    throw new Error("AUDIT_METADATA_INVALID");
  }
  const counts = { moderate: 0, high: 0, critical: 0 };
  const advisories = Object.values(report.advisories);
  for (const advisory of advisories) {
    if (!isRecord(advisory) || !BLOCKING_SEVERITIES.includes(advisory.severity) ||
        typeof advisory.module_name !== "string" || !advisory.module_name.trim() ||
        !Array.isArray(advisory.findings) || !advisory.findings.length ||
        !advisory.findings.every((finding) =>
          isRecord(finding) && typeof finding.version === "string" && finding.version.trim() &&
          Array.isArray(finding.paths) && finding.paths.length > 0 &&
          finding.paths.every((path) => typeof path === "string" && path.trim()))) {
      throw new Error("AUDIT_ADVISORY_INVALID");
    }
    counts[advisory.severity]++;
  }
  if (!BLOCKING_SEVERITIES.every((severity) =>
      counts[severity] === metadata.vulnerabilities[severity]) ||
      audit.status !== (advisories.length ? 1 : 0)) {
    throw new Error("AUDIT_RESULT_INCONSISTENT");
  }
  return classifyAuditReport(report);
}

async function main() {
  let decision;
  try {
    decision = evaluateAuditResult(runPnpmAudit());
  } catch (error) {
    // Do not echo registry responses, stderr or credential-bearing URLs.
    console.error("Security audit failed: " +
      (/^AUDIT_[A-Z_]+$/u.test(error?.message) ? error.message : "AUDIT_FAILED"));
    process.exitCode = 1;
    return;
  }
  const summary = renderAuditDecision(decision);
  console.log(summary || "No security advisories at moderate severity or above reported by pnpm audit.");
  if (decision.blocking.length > 0) {
    process.exitCode = 1;
  }
}

function advisoryMatchesRule(advisory, rule) {
  if (advisory.github_advisory_id !== rule.githubAdvisoryId) {
    return false;
  }
  if (advisory.module_name !== rule.moduleName) {
    return false;
  }
  if (advisory.severity !== rule.severity) {
    return false;
  }

  // The legacy exception is for uuid 9.0.1 only. pnpm 11 caps recorded
  // paths at 100 per finding; a potentially truncated path set is not proof
  // that every dependency path belongs to the allowed scope.
  if (!Array.isArray(advisory.findings) || !advisory.findings.length ||
      !advisory.findings.every((finding) =>
        finding?.version === "9.0.1" && Array.isArray(finding.paths) &&
        finding.paths.length > 0 && finding.paths.length < 100 &&
        finding.paths.every((path) => typeof path === "string" && path.trim()))) {
    return false;
  }
  const paths = getAdvisoryPaths(advisory);
  return paths.length > 0 && paths.every((path) =>
    rule.allowedPathPatterns.some((pattern) => pattern.test(normalizeAuditPath(path)))
  );
}

function getAdvisoryPaths(advisory) {
  return [...new Set((advisory.findings ?? []).flatMap((finding) => finding.paths ?? []))];
}

function runPnpmAudit() {
  const args = ["audit", "--audit-level", "moderate", "--json", "--ignore-registry-errors=false"];
  const options = { encoding: "utf8", timeout: 180_000, maxBuffer: 8 * 1024 * 1024 };
  if (process.env.npm_execpath) {
    return spawnSync(process.execPath, [process.env.npm_execpath, ...args], options);
  }

  return spawnSync(process.platform === "win32" ? "corepack.cmd" : "corepack", ["pnpm", ...args], options);
}

function normalizeAuditPath(path) {
  return path.replace(/\\/gu, "/").replace(/\s*>\s*/gu, ">");
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  await main();
}
