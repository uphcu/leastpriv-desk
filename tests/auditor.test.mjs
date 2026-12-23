// Unit tests for LeastPriv Desk's Airlock redactor, deterministic auditors, and bridge actions.
// Run: node --test "leastpriv-desk/tests/*.test.mjs"

import assert from "node:assert/strict";
import test from "node:test";
import { AirlockRedactor } from "../js/airlock.js";
import { SecurityAuditor } from "../js/auditor.js";
import { RulesCatalog } from "../js/rules-catalog.js";
import { registerActions as registerBridgeActions } from "../bridge/bridge-actions.js";

test("Airlock masks account IDs, public IPs, emails, and env secrets while preserving 0.0.0.0 and RFC1918", () => {
  const sample = [
    "Account: arn:aws:s3:::prod-123456789012-bucket/*",
    "DB_PASSWORD=UltraSecretValue99!",
    "ADMIN_EMAIL=secops@acme.example",
    "PUBLIC_HOST=203.0.113.42",
    "INTERNAL_HOST=10.0.2.15",
    "LOOPBACK=127.0.0.1",
    "WILDCARD=0.0.0.0/0",
  ].join("\n");

  const res = AirlockRedactor.redact(sample, { enabled: true });
  assert.equal(res.enabled, true);
  assert.ok(res.totalRedacted >= 4);
  assert.ok(!res.redactedText.includes("123456789012"));
  assert.ok(!res.redactedText.includes("UltraSecretValue99!"));
  assert.ok(!res.redactedText.includes("secops@acme.example"));
  assert.ok(!res.redactedText.includes("203.0.113.42"));
  // Preserved security-relevant addresses remain readable
  assert.ok(res.redactedText.includes("10.0.2.15"));
  assert.ok(res.redactedText.includes("127.0.0.1"));
  assert.ok(res.redactedText.includes("0.0.0.0/0"));
  // Summary never contains raw values
  const summaryJson = JSON.stringify(res.redactionSummary);
  assert.ok(!summaryJson.includes("UltraSecretValue99!"));
  assert.ok(!summaryJson.includes("123456789012"));
  assert.ok(!summaryJson.includes("secops@acme.example"));
  assert.ok(!summaryJson.includes("203.0.113.42"));
});

test("IAM auditor detects critical findings and auto-hardener drops risk score", () => {
  const preset = RulesCatalog.getPreset("aws_iam_overbroad");
  const audit = SecurityAuditor.audit(preset.config, "iam");
  assert.equal(audit.ok, true);
  assert.equal(audit.domain, "iam");
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  assert.ok(ids.has("IAM-001"));
  assert.ok(ids.has("IAM-004"));
  assert.ok(ids.has("IAM-005"));
  assert.ok(ids.has("IAM-008"));
  assert.ok(audit.riskScore >= 75);
  assert.ok(audit.hardenedScore < audit.riskScore, `Expected hardenedScore (${audit.hardenedScore}) < riskScore (${audit.riskScore})`);
  assert.ok(!audit.redactedConfig.includes("123456789012"));
});

test("Docker Compose auditor detects privileged, docker.sock, plaintext secrets, and 0.0.0.0 DB ports", () => {
  const preset = RulesCatalog.getPreset("docker_compose_prod_leak");
  const audit = SecurityAuditor.audit(preset.config, "docker");
  assert.equal(audit.ok, true);
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  assert.ok(ids.has("DOC-001"));
  assert.ok(ids.has("DOC-002"));
  assert.ok(ids.has("DOC-003"));
  assert.ok(ids.has("DOC-004"));
  assert.ok(ids.has("DOC-005"));
  assert.ok(ids.has("DOC-006"));
  assert.ok(ids.has("DOC-007"));
  assert.ok(ids.has("DOC-008"));
  assert.ok(ids.has("DOC-009"));
  assert.equal(audit.hardenedScore, 0);
  assert.ok(audit.hardenedConfig.includes("127.0.0.1:5432:5432"));
  assert.ok(!audit.hardenedConfig.includes("docker.sock"));
  assert.ok(!audit.redactedConfig.includes("SuperSecretProdPass99!"));
});

test("Firewall auditor parses both JSON Security Groups and UFW text rules", () => {
  const preset = RulesCatalog.getPreset("cloud_firewall_exposed");
  const jsonAudit = SecurityAuditor.audit(preset.config, "firewall");
  assert.equal(jsonAudit.ok, true);
  const ids = new Set(jsonAudit.findings.map((f) => f.ruleId));
  assert.ok(ids.has("FW-002"));
  assert.ok(ids.has("FW-003"));
  assert.ok(ids.has("FW-004"));
  assert.ok(ids.has("FW-006"));
  assert.equal(jsonAudit.hardenedScore, 0);

  const ufwText = "allow 22/tcp from 0.0.0.0/0\nallow 5432/tcp from any\nallow 443/tcp from 0.0.0.0/0";
  const textAudit = SecurityAuditor.audit(ufwText, "auto");
  assert.equal(textAudit.ok, true);
  assert.equal(textAudit.domain, "firewall");
  assert.ok(textAudit.findings.some((f) => f.ruleId === "FW-002"));
  assert.ok(textAudit.findings.some((f) => f.ruleId === "FW-003"));
});

test("Invalid inputs refuse cleanly with ok: false instead of throwing", () => {
  const empty = SecurityAuditor.audit("   ", "iam");
  assert.equal(empty.ok, false);
  assert.ok(empty.reason);

  const badJson = SecurityAuditor.audit("{not valid json", "iam");
  assert.equal(badJson.ok, false);
  assert.match(badJson.reason, /Invalid IAM policy JSON/);

  const badDocker = SecurityAuditor.audit("hello: world", "docker");
  assert.equal(badDocker.ok, false);
  assert.match(badDocker.reason, /services/);
});

test("Bridge shares only stateless read-only actions with callerOrigins: ['*']", () => {
  const defs = [];
  registerBridgeActions({ register: (d) => defs.push(d) });
  assert.equal(defs.length, 2);
  const names = defs.map((d) => d.name).sort();
  assert.deepEqual(names, ["audit_snippet", "lookup_rule"]);
  for (const d of defs) {
    assert.equal(d.effect, "read");
    assert.equal(d.availability, "bridge");
    assert.deepEqual(d.callerOrigins, ["*"]);
  }

  const snippetRes = defs.find((d) => d.name === "audit_snippet").execute({
    domain: "iam",
    configText: RulesCatalog.getPreset("aws_iam_overbroad").config,
  });
  assert.equal(snippetRes.ok, true);
  assert.ok(snippetRes.findingCount >= 4);

  const ruleRes = defs.find((d) => d.name === "lookup_rule").execute({ query: "DOC-002" });
  assert.equal(ruleRes.ok, true);
  assert.equal(ruleRes.rules[0].id, "DOC-002");
});
