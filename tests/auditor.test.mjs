// Unit tests for LeastPriv Desk v0.2.0: Airlock v2, 37-rule deterministic auditors
// (AWS/OCI IAM, Docker Compose, Dockerfile, SG JSON, AWS EC2 SG, OCI VCN, UFW/iptables),
// composite attack-chain correlation, SARIF 2.1.0 / Markdown export, and bridge actions.
// Run: node --test "leastpriv-desk/tests/*.test.mjs"

import assert from "node:assert/strict";
import test from "node:test";
import { AirlockRedactor } from "../js/airlock.js";
import { SecurityAuditor } from "../js/auditor.js";
import { RulesCatalog } from "../js/rules-catalog.js";
import { registerActions as registerBridgeActions } from "../bridge/bridge-actions.js";

test("Airlock v2 masks account IDs, OCI OCIDs, DB URI passwords, JWTs, public IPv4/IPv6, emails, and secrets while preserving 0.0.0.0 and RFC1918", () => {
  const fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sigValue12345678";
  const fakeOcid = "ocid1.securitylist.oc1.ap-chuncheon-1.aaaaaaaademo1234567890exampleonly";
  const sample = [
    "Account: arn:aws:s3:::prod-123456789012-bucket/*",
    `OCI_ID=${fakeOcid}`,
    "DB_PASSWORD=UltraSecretValue99!",
    "DATABASE_URL=postgres://app:DbUriSecret88!@10.0.2.10:5432/prod",
    `AUTH=${fakeJwt}`,
    "ADMIN_EMAIL=secops@acme.example",
    "PUBLIC_HOST=203.0.113.42",
    "PUBLIC_V6=2001:db8:abcd::1234",
    "INTERNAL_HOST=10.0.2.15",
    "LOOPBACK=127.0.0.1",
    "WILDCARD=0.0.0.0/0",
    "WILDCARD_V6=::/0",
  ].join("\n");

  const res = AirlockRedactor.redact(sample, { enabled: true });
  assert.equal(res.enabled, true);
  assert.equal(res.airlockVerified, true);
  assert.ok(res.totalRedacted >= 8);
  for (const secret of ["123456789012", fakeOcid, "UltraSecretValue99!", "DbUriSecret88!", fakeJwt, "secops@acme.example", "203.0.113.42", "2001:db8:abcd::1234"]) {
    assert.ok(!res.redactedText.includes(secret), `Secret leaked in redactedText: ${secret}`);
    assert.ok(!JSON.stringify(res.redactionSummary).includes(secret), `Secret leaked in summary: ${secret}`);
  }
  assert.ok(res.redactedText.includes("10.0.2.15"));
  assert.ok(res.redactedText.includes("127.0.0.1"));
  assert.ok(res.redactedText.includes("0.0.0.0/0"));
  assert.ok(res.redactedText.includes("::/0"));
});

test("Rules catalog has 37 unique rules, 5 attack chains, and 8 presets", () => {
  const rules = RulesCatalog.allRules();
  assert.equal(rules.length, 37);
  assert.equal(new Set(rules.map((r) => r.id)).size, 37);
  assert.equal(RulesCatalog.attackChainDefs().length, 5);
  assert.equal(RulesCatalog.presetIds().length, 8);
});

test("AWS IAM JSON auditor detects IAM-001/004/005/008/010 and hardens risk down sharply", () => {
  const preset = RulesCatalog.getPreset("aws_iam_overbroad");
  const audit = SecurityAuditor.audit(preset.config, "iam");
  assert.equal(audit.ok, true);
  assert.equal(audit.detectedFormat, "aws-iam-json");
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  assert.ok(ids.has("IAM-001"));
  assert.ok(ids.has("IAM-004"));
  assert.ok(ids.has("IAM-005"));
  assert.ok(ids.has("IAM-008"));
  assert.ok(ids.has("IAM-010"));
  assert.ok(audit.attackChains.length >= 1);
  assert.ok(audit.hardenedScore < audit.riskScore);
  assert.ok(!audit.redactedConfig.includes("123456789012"));
});

test("OCI IAM policy text auditor catches manage all-resources in tenancy and scrubs OCID", () => {
  const preset = RulesCatalog.getPreset("oci_iam_policy_text");
  const audit = SecurityAuditor.audit(preset.config, "auto");
  assert.equal(audit.ok, true);
  assert.equal(audit.domain, "iam");
  assert.equal(audit.detectedFormat, "oci-iam-policy");
  assert.ok(audit.findings.some((f) => f.ruleId === "IAM-009"));
  assert.ok(audit.findings.some((f) => f.ruleId === "IAM-005"));
  assert.equal(audit.hardenedScore, 0);
  assert.ok(!audit.redactedConfig.includes("aaaaaaaademo1234567890exampleonly"));
});

test("Docker Compose auditor detects privileged, docker.sock, /etc mount, DB URI secret, resource limit, and attack chains", () => {
  const preset = RulesCatalog.getPreset("docker_compose_prod_leak");
  const audit = SecurityAuditor.audit(preset.config, "docker");
  assert.equal(audit.ok, true);
  assert.equal(audit.detectedFormat, "docker-compose");
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  for (const id of ["DOC-001", "DOC-002", "DOC-003", "DOC-004", "DOC-005", "DOC-006", "DOC-007", "DOC-008", "DOC-009", "DOC-010", "DOC-011"]) {
    assert.ok(ids.has(id), `Expected finding ${id}`);
  }
  assert.ok(audit.attackChains.some((c) => c.id === "CHAIN-01"));
  assert.equal(audit.hardenedScore, 0);
  assert.ok(audit.hardenedConfig.includes("127.0.0.1:5432:5432"));
  assert.ok(audit.hardenedConfig.includes('mem_limit: "512m"'));
  assert.ok(!audit.hardenedConfig.includes("docker.sock"));
  assert.ok(!audit.hardenedConfig.includes("/etc:/host-etc"));
  assert.ok(!audit.redactedConfig.includes("DemoUriPass2026!"));
});

test("Dockerfile auditor catches mutable FROM, ENV/ARG secret, curl|bash, chmod 777, EXPOSE 22, and missing USER", () => {
  const preset = RulesCatalog.getPreset("vulnerable_dockerfile");
  const audit = SecurityAuditor.audit(preset.config, "auto");
  assert.equal(audit.ok, true);
  assert.equal(audit.domain, "docker");
  assert.equal(audit.detectedFormat, "dockerfile");
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  assert.ok(ids.has("DOC-012"));
  assert.ok(ids.has("DOC-013"));
  assert.ok(ids.has("DOC-014"));
  assert.ok(ids.has("DOC-015"));
  assert.ok(ids.has("DOC-006"));
  assert.equal(audit.hardenedScore, 0);
  assert.ok(audit.hardenedConfig.includes("USER 10001:10001"));
  assert.ok(!audit.hardenedConfig.includes("DemoBuildTokenValue99"));
});

test("Firewall auditor parses simple SG JSON (with duplicate FW-009), AWS EC2 IpPermissions, OCI VCN Security List, and iptables/UFW", () => {
  const simple = SecurityAuditor.audit(RulesCatalog.getPreset("cloud_firewall_exposed").config, "firewall");
  assert.equal(simple.ok, true);
  assert.equal(simple.detectedFormat, "simple-firewall-json");
  assert.ok(simple.findings.some((f) => f.ruleId === "FW-009"));
  assert.equal(simple.hardenedScore, 0);

  const awsSg = SecurityAuditor.audit(RulesCatalog.getPreset("aws_ec2_sg_ippermissions").config, "auto");
  assert.equal(awsSg.ok, true);
  assert.equal(awsSg.detectedFormat, "aws-ec2-sg");
  assert.ok(awsSg.findings.some((f) => f.ruleId === "FW-008"));
  assert.ok(awsSg.findings.some((f) => f.ruleId === "FW-010"));
  assert.equal(awsSg.hardenedScore, 0);
  assert.ok(awsSg.hardenedConfig.includes("IpPermissions"));

  const ociSl = SecurityAuditor.audit(RulesCatalog.getPreset("oci_vcn_security_list").config, "auto");
  assert.equal(ociSl.ok, true);
  assert.equal(ociSl.detectedFormat, "oci-vcn-seclist");
  assert.ok(ociSl.findings.some((f) => f.ruleId === "FW-002"));
  assert.ok(ociSl.findings.some((f) => f.ruleId === "FW-003"));
  assert.equal(ociSl.hardenedScore, 0);
  assert.ok(ociSl.hardenedConfig.includes("ingressSecurityRules"));
  assert.ok(!ociSl.redactedConfig.includes("aaaaaaaademo1234567890exampleonly"));

  const ipt = "-A INPUT -p tcp --dport 22 -s 0.0.0.0/0 -j ACCEPT\nallow 5432/tcp from any";
  const textAudit = SecurityAuditor.audit(ipt, "auto");
  assert.equal(textAudit.ok, true);
  assert.equal(textAudit.detectedFormat, "ufw-iptables-text");
  assert.ok(textAudit.findings.some((f) => f.ruleId === "FW-002"));
  assert.ok(textAudit.findings.some((f) => f.ruleId === "FW-003"));
});

test("SARIF 2.1.0 and Markdown report exporters produce valid structured outputs", () => {
  const audit = SecurityAuditor.audit(RulesCatalog.getPreset("docker_compose_prod_leak").config, "docker");
  const sarif = SecurityAuditor.toSarif(audit);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, audit.findingCount);
  assert.ok(sarif.runs[0].tool.driver.rules.length > 0);

  const md = SecurityAuditor.toMarkdownReport(audit);
  assert.ok(md.includes("# LeastPriv Desk Audit Report"));
  assert.ok(md.includes("Composite Attack Chains"));
  assert.ok(md.includes("DOC-001"));
});

test("Invalid inputs refuse cleanly with ok: false instead of throwing", () => {
  const empty = SecurityAuditor.audit("   ", "iam");
  assert.equal(empty.ok, false);
  const badJson = SecurityAuditor.audit("{not valid json", "iam");
  assert.equal(badJson.ok, false);
  const badDocker = SecurityAuditor.audit("hello: world", "docker");
  assert.equal(badDocker.ok, false);
});

test("Bridge shares only stateless read-only actions with callerOrigins: ['*'] and returns v0.2.0 fields", () => {
  const defs = [];
  registerBridgeActions({ register: (d) => defs.push(d) });
  assert.equal(defs.length, 2);
  for (const d of defs) {
    assert.equal(d.effect, "read");
    assert.equal(d.availability, "bridge");
    assert.deepEqual(d.callerOrigins, ["*"]);
  }
  const snippetRes = defs.find((d) => d.name === "audit_snippet").execute({
    domain: "auto",
    configText: RulesCatalog.getPreset("oci_vcn_security_list").config,
  });
  assert.equal(snippetRes.ok, true);
  assert.equal(snippetRes.detectedFormat, "oci-vcn-seclist");
  assert.equal(snippetRes.airlockVerified, true);
  assert.ok(Array.isArray(snippetRes.attackChains));
});
