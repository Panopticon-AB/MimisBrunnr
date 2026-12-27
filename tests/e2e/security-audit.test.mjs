import assert from "node:assert/strict";
import test from "node:test";
import { classifyAuditReport, evaluateAuditResult } from "../../scripts/audit-security.mjs";

const allowedVoltAgentUuidAdvisory = {
  advisories: {
    1116970: {
      github_advisory_id: "GHSA-w5hq-g745-h8pq",
      module_name: "uuid",
      severity: "moderate",
      title: "uuid: Missing buffer bounds check in v3/v5/v6 when buf is provided",
      findings: [
        {
          version: "9.0.1",
          paths: [
            "packages__infrastructure>@voltagent/core>uuid",
            "vendor__codex-claude-voltagent-client>@voltagent/core>uuid",
            "packages\\infrastructure > @voltagent/core@2.10.0 > uuid@9.0.1",
            "apps\\mimir-api > @mimir/infrastructure@link:../../packages/infrastructure > @voltagent/core@2.10.0 > uuid@9.0.1",
            "vendor\\codex-claude-voltagent-client > @voltagent/core@2.10.0 > uuid@9.0.1"
          ]
        }
      ],
      recommendation: "Upgrade to version 14.0.0 or later"
    }
  }
};

test("security audit allows the documented VoltAgent uuid advisory", () => {
  const result = classifyAuditReport(allowedVoltAgentUuidAdvisory);

  assert.equal(result.allowed.length, 1);
  assert.equal(result.blocking.length, 0);
});

test("security audit blocks the same advisory when it appears outside the documented path", () => {
  const report = structuredClone(allowedVoltAgentUuidAdvisory);
  report.advisories[1116970].findings[0].paths = ["some-other-package>uuid"];

  const result = classifyAuditReport(report);

  assert.equal(result.allowed.length, 0);
  assert.equal(result.blocking.length, 1);
});

test("security audit blocks unknown advisories", () => {
  const result = classifyAuditReport({
    advisories: {
      123: {
        github_advisory_id: "GHSA-unknown",
        module_name: "example",
        severity: "high",
        title: "unknown advisory",
        findings: [{ paths: ["example"] }]
      }
    }
  });

  assert.equal(result.allowed.length, 0);
  assert.equal(result.blocking.length, 1);
});

function auditProcess(advisories = {}, counts = {}, status = Object.keys(advisories).length ? 1 : 0) {
  return {
    status,
    signal: null,
    stdout: JSON.stringify({
      advisories,
      metadata: {
        dependencies: 5,
        devDependencies: 2,
        optionalDependencies: 1,
        totalDependencies: 8,
        vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0, ...counts }
      }
    })
  };
}

test("complete zero-advisory report succeeds, including counts below the audit threshold", () => {
  assert.deepEqual(evaluateAuditResult(auditProcess({}, { low: 2 })), { allowed: [], blocking: [] });
  assert.deepEqual(evaluateAuditResult(auditProcess()), { allowed: [], blocking: [] });
});

test("valid exit 1 can carry only the existing exact scoped exception", () => {
  const result = evaluateAuditResult(auditProcess(allowedVoltAgentUuidAdvisory.advisories, { moderate: 1 }));
  assert.equal(result.allowed.length, 1);
  assert.equal(result.blocking.length, 0);
});

test("valid exit 1 with an unknown advisory remains blocking", () => {
  const advisory = structuredClone(allowedVoltAgentUuidAdvisory.advisories[1116970]);
  advisory.severity = "high";
  const result = evaluateAuditResult(auditProcess({ 1116970: advisory }, { high: 1 }));
  assert.equal(result.allowed.length, 0);
  assert.equal(result.blocking.length, 1);
});

test("unknown, empty, malformed and error-shaped reports fail closed", () => {
  for (const stdout of ["", "  ", "{", "null", "[]", "{}", '{"advisories":{}}',
    '{"error":{"code":"AUDIT_BAD_RESPONSE"},"advisories":{}}',
    '{"advisories":[],"metadata":{}}', '{"advisories":{},"metadata":{}}']) {
    assert.throws(() => evaluateAuditResult({ status: 0, stdout }), /AUDIT_/);
  }
  assert.throws(() => classifyAuditReport({}), /AUDIT_REPORT_INVALID/);
});

test("spawn, registry, timeout, signal, and unknown exits fail closed even with plausible stdout", () => {
  for (const failure of [
    { error: new Error("ENOENT") }, { error: new Error("ETIMEDOUT") },
    { signal: "SIGTERM" }, { status: null }, { status: 2 },
    { status: 1 }, { stdout: "registry returned HTTP 500" }
  ]) {
    assert.throws(() => evaluateAuditResult({ ...auditProcess(), ...failure }), /AUDIT_/);
  }
});

test("missing, hidden, mismatched and malformed advisory evidence fails closed", () => {
  const findings = allowedVoltAgentUuidAdvisory.advisories;
  assert.throws(() => evaluateAuditResult(auditProcess({}, { moderate: 1 }, 0)), /AUDIT_RESULT_INCONSISTENT/);
  assert.throws(() => evaluateAuditResult(auditProcess(findings, {}, 1)), /AUDIT_RESULT_INCONSISTENT/);
  assert.throws(() => evaluateAuditResult(auditProcess(findings, { moderate: 1 }, 0)), /AUDIT_RESULT_INCONSISTENT/);
  assert.throws(() => evaluateAuditResult(auditProcess({ bad: { severity: "moderate", module_name: "uuid" } }, { moderate: 1 })), /AUDIT_ADVISORY_INVALID/);
  for (const key of ["totalDependencies", "dependencies", "vulnerabilities"]) {
    const report = JSON.parse(auditProcess().stdout);
    delete report.metadata[key];
    assert.throws(() => evaluateAuditResult({ status: 0, stdout: JSON.stringify(report) }), /AUDIT_/);
  }
  const emptyGraph = JSON.parse(auditProcess().stdout);
  emptyGraph.metadata.totalDependencies = 0;
  assert.throws(() => evaluateAuditResult({ status: 0, stdout: JSON.stringify(emptyGraph) }), /AUDIT_METADATA_INVALID/);
});

test("uuid exception rejects wrong versions, empty findings and possibly truncated path coverage", () => {
  for (const alter of [
    (a) => { a.findings[0].version = "9.0.2"; },
    (a) => { a.findings[0].paths = []; },
    (a) => { a.findings = []; },
    (a) => { a.findings[0].paths = Array(100).fill("packages__infrastructure>@voltagent/core>uuid"); },
    (a) => { a.findings.push({ version: "9.0.1", paths: ["some-other-package>uuid"] }); }
  ]) {
    const report = structuredClone(allowedVoltAgentUuidAdvisory);
    alter(report.advisories[1116970]);
    const decision = classifyAuditReport(report);
    assert.equal(decision.allowed.length, 0);
    assert.equal(decision.blocking.length, 1);
  }
});
