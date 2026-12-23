// Deterministic static security auditor, attack-chain correlator, least-privilege patch
// generator, and SARIF 2.1.0 / Markdown reporter for:
//   1. IAM: AWS IAM Policy JSON + OCI IAM Policy statements
//   2. Docker: Docker Compose YAML (list & map env) + Dockerfile
//   3. Firewall: Simple SG JSON + AWS EC2 IpPermissions JSON + OCI VCN Security List JSON + UFW/iptables
// Runs 100% locally in the browser (zero API key required) and in Node.js tests.

import { AirlockRedactor } from "./airlock.js";
import { ATTACK_CHAIN_DEFS, DOMAINS, RulesCatalog, SEVERITY_WEIGHTS } from "./rules-catalog.js";

const ADMIN_PORTS = new Set([22, 2222, 3389, 5900, 2375, 2376, 6443, 5678, 9000]);
const DB_PORTS = new Set([3306, 5432, 6379, 27017, 9200, 9300, 11211, 1433, 1521]);
const CLEARTEXT_PORTS = new Set([21, 23, 1433]);
const CONTROL_PLANE_PORTS = new Set([2379, 2380, 10250, 3000, 9090]);
const UDP_AMP_PORTS = new Set([53, 123, 161, 1900, 11211]);
const DANGEROUS_CAPS = new Set(["ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE", "SYS_MODULE", "SYS_RAWIO"]);
const SENSITIVE_HOST_MOUNTS = new Set(["/", "/etc", "/proc", "/sys", "/root", "/boot", "/dev", "/var/log"]);
const SECRET_ENV_PATTERN = /^[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|ENCRYPTION_KEY|PRIVATE_KEY|TOKEN)[A-Za-z0-9_]*$/i;
const DESTRUCTIVE_IAM_PATTERN = /^(?:s3:deletebucket|s3:deleteobjectversion|kms:schedulekeydeletion|rds:delete|dynamodb:deletetable|ec2:terminateinstances)$/i;

export class SecurityAuditor {
  /**
   * Compute deterministic risk score (0..100) and risk grade from findings.
   */
  static scoreFindings(findings) {
    let raw = 0;
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const f of findings) {
      const sev = f.severity || "LOW";
      counts[sev] = (counts[sev] || 0) + 1;
      raw += SEVERITY_WEIGHTS[sev] || 0;
    }
    const score = Math.min(100, raw);
    let grade = "A (Low Risk)";
    if (score >= 70) grade = "F (Critical Risk)";
    else if (score >= 45) grade = "D (High Risk)";
    else if (score >= 25) grade = "C (Moderate Risk)";
    else if (score >= 10) grade = "B (Guarded)";
    return { score, grade, counts };
  }

  /**
   * Correlate individual findings into composite exploit chains.
   */
  static correlateAttackChains(findings) {
    const present = new Set(findings.map((f) => f.ruleId));
    const chains = [];
    for (const def of ATTACK_CHAIN_DEFS) {
      const matchedGroups = def.requiresAny.map((group) => group.filter((id) => present.has(id)));
      if (matchedGroups.every((g) => g.length > 0)) {
        chains.push({
          id: def.id,
          severity: def.severity,
          title: def.title,
          mitre: def.mitre,
          summary: def.summary,
          matchedRules: [...new Set(matchedGroups.flat())],
        });
      }
    }
    return chains;
  }

  /**
   * Build a finding object anchored to the rulebook.
   */
  static makeFinding(ruleId, { line = 1, resource = "", evidence = "" }) {
    const rule = RulesCatalog.getRuleById(ruleId);
    return {
      ruleId: rule.id,
      domain: rule.domain,
      severity: rule.severity,
      title: rule.title,
      cisRef: rule.cisRef,
      line,
      resource,
      evidence: String(evidence).slice(0, 160),
      rationale: rule.rationale,
      remediation: rule.remediation,
    };
  }

  /**
   * Auto-detect config domain when caller passes "auto" or omits domain.
   */
  static detectDomain(text) {
    const t = String(text || "").trim();
    if (t.startsWith("{")) {
      try {
        const parsed = JSON.parse(t);
        if (parsed.Statement || parsed.Version) return "iam";
        if (
          parsed.ingress
          || parsed.egress
          || parsed.IpPermissions
          || parsed.IpPermissionsEgress
          || parsed.ingressSecurityRules
          || parsed.egressSecurityRules
        ) {
          return "firewall";
        }
      } catch {
        // Fall through
      }
    }
    if (/^\s*allow\s+(?:group|any-user|dynamic-group|service)\b/im.test(t)) return "iam";
    if (/^\s*FROM\s+\S+/im.test(t)) return "docker";
    if (/^\s*services\s*:/m.test(t) || /^\s*image\s*:/m.test(t)) return "docker";
    if (/\b(?:ingress|egress|ufw|iptables|-A\s+INPUT|0\.0\.0\.0\/0|::\/0)\b/i.test(t) && !/"Statement"\s*:/.test(t)) {
      return "firewall";
    }
    return "iam";
  }

  /**
   * Run full deterministic audit + Airlock v2 redaction + attack chains + hardened patch.
   */
  static audit(rawConfig, domain = "auto", options = {}) {
    const text = String(rawConfig ?? "");
    if (!text.trim()) {
      return {
        ok: false,
        reason: "Configuration input is empty. Paste an IAM policy, OCI policy, Docker Compose YAML, Dockerfile, or Firewall rule set.",
        field: "config",
      };
    }

    const resolvedDomain = domain === "auto" ? SecurityAuditor.detectDomain(text) : domain;
    if (!DOMAINS.includes(resolvedDomain)) {
      return {
        ok: false,
        reason: `Unsupported domain "${domain}". Choose iam, docker, or firewall.`,
        field: "domain",
      };
    }

    const airlock = AirlockRedactor.redact(text, { enabled: options.airlockEnabled !== false });
    const safeText = airlock.redactedText;

    let result;
    if (resolvedDomain === "iam") {
      result = SecurityAuditor.auditIam(safeText);
    } else if (resolvedDomain === "docker") {
      result = SecurityAuditor.auditDocker(safeText);
    } else {
      result = SecurityAuditor.auditFirewall(safeText);
    }

    if (!result.ok) {
      return result;
    }

    const scoring = SecurityAuditor.scoreFindings(result.findings);
    const attackChains = SecurityAuditor.correlateAttackChains(result.findings);
    const hardenedCheck = SecurityAuditor.auditHardenedOnly(result.hardenedConfig, resolvedDomain);
    const diff = SecurityAuditor.computeLineDiff(safeText, result.hardenedConfig);

    return {
      ok: true,
      domain: resolvedDomain,
      detectedFormat: result.format || resolvedDomain,
      airlockEnabled: airlock.enabled,
      airlockVerified: airlock.airlockVerified,
      totalRedacted: airlock.totalRedacted,
      categoryCounts: airlock.categoryCounts,
      redactionSummary: airlock.redactionSummary,
      localRedactionMap: airlock.localMap,
      redactedConfig: safeText,
      findings: result.findings,
      findingCount: result.findings.length,
      attackChains,
      riskScore: scoring.score,
      riskGrade: scoring.grade,
      severityCounts: scoring.counts,
      hardenedConfig: result.hardenedConfig,
      hardenedScore: hardenedCheck.score,
      hardenedGrade: hardenedCheck.grade,
      hardenedFindingCount: hardenedCheck.findingCount,
      patchChanges: result.patchChanges,
      diffLines: diff,
    };
  }

  static auditHardenedOnly(configText, domain) {
    let res;
    if (domain === "iam") res = SecurityAuditor.auditIam(configText);
    else if (domain === "docker") res = SecurityAuditor.auditDocker(configText);
    else res = SecurityAuditor.auditFirewall(configText);
    if (!res.ok) {
      return { ok: false, reason: res.reason, score: 100, grade: "Parse Error", findingCount: 0, findings: [] };
    }
    const scoring = SecurityAuditor.scoreFindings(res.findings);
    return {
      ok: true,
      score: scoring.score,
      grade: scoring.grade,
      findingCount: res.findings.length,
      findings: res.findings,
      severityCounts: scoring.counts,
    };
  }

  // ===========================================================================
  // 1. IAM AUDITOR (AWS IAM JSON + OCI IAM Policy Statements)
  // ===========================================================================
  static auditIam(text) {
    const trimmed = text.trim();
    if (!trimmed.startsWith("{") && /^\s*(?:#.*\n|\s)*allow\s+/i.test(trimmed)) {
      return SecurityAuditor.auditOciIamPolicy(text);
    }
    return SecurityAuditor.auditAwsIamJson(text);
  }

  static auditOciIamPolicy(text) {
    const lines = text.split(/\r?\n/);
    const findings = [];
    const patchChanges = [];
    const hardenedLines = [];

    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        hardenedLines.push(raw);
        continue;
      }

      const lower = trimmed.toLowerCase();
      let updated = raw;

      if (/^allow\s+.*\bmanage\s+all-resources\s+in\s+tenancy\b/i.test(trimmed)) {
        findings.push(SecurityAuditor.makeFinding("IAM-009", {
          line: i + 1,
          resource: `oci-policy-line-${i + 1}`,
          evidence: trimmed,
        }));
        updated = raw
          .replace(/manage\s+all-resources/i, "read object-family")
          .replace(/in\s+tenancy/i, "in compartment app-workload");
        patchChanges.push(`line ${i + 1}: narrowed 'manage all-resources in tenancy' to 'read object-family in compartment app-workload'`);
      } else if (/^allow\s+.*\bmanage\s+policies\s+in\s+tenancy\b/i.test(trimmed)) {
        findings.push(SecurityAuditor.makeFinding("IAM-009", {
          line: i + 1,
          resource: `oci-policy-line-${i + 1}`,
          evidence: trimmed,
        }));
        updated = raw
          .replace(/manage\s+policies/i, "inspect policies")
          .replace(/in\s+tenancy/i, "in compartment app-workload");
        patchChanges.push(`line ${i + 1}: narrowed 'manage policies in tenancy' to 'inspect policies in compartment app-workload'`);
      } else if (lower.startsWith("allow any-user ") && !/\bwhere\b/i.test(lower)) {
        findings.push(SecurityAuditor.makeFinding("IAM-005", {
          line: i + 1,
          resource: `oci-policy-line-${i + 1}`,
          evidence: trimmed,
        }));
        updated = `${raw} where request.permission='OBJECT_READ'`;
        patchChanges.push(`line ${i + 1}: added restricting 'where' condition to any-user grant`);
      }

      hardenedLines.push(updated);
    }

    if (findings.length === 0 && !/^\s*allow\s+/im.test(text)) {
      return {
        ok: false,
        reason: "Could not parse IAM policy. Provide AWS IAM Policy JSON or OCI IAM statements ('Allow group ...').",
        field: "config",
      };
    }

    return {
      ok: true,
      format: "oci-iam-policy",
      findings,
      hardenedConfig: hardenedLines.join("\n"),
      patchChanges: [...new Set(patchChanges)],
    };
  }

  static auditAwsIamJson(text) {
    let doc;
    try {
      doc = JSON.parse(text);
    } catch (error) {
      return {
        ok: false,
        reason: `Invalid IAM policy JSON: ${error.message}`,
        field: "config",
      };
    }

    if (!doc || typeof doc !== "object" || !doc.Statement) {
      return {
        ok: false,
        reason: "IAM policy JSON must contain a top-level \"Statement\" array or object.",
        field: "config",
      };
    }

    const statements = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement];
    const lines = text.split(/\r?\n/);
    const findLine = (needle, fallback = 1) => {
      if (!needle) return fallback;
      const idx = lines.findIndex((l) => l.includes(needle));
      return idx >= 0 ? idx + 1 : fallback;
    };

    const findings = [];
    const patchChanges = [];
    const hardenedStatements = [];

    for (let i = 0; i < statements.length; i += 1) {
      const stmt = statements[i];
      if (!stmt || typeof stmt !== "object") continue;
      const sid = stmt.Sid || `Statement_${i + 1}`;
      const effect = String(stmt.Effect || "Allow");
      const stmtLine = stmt.Sid ? findLine(`"${stmt.Sid}"`, 1) : 1;
      const actions = SecurityAuditor.toArray(stmt.Action);
      const resources = SecurityAuditor.toArray(stmt.Resource);
      const hasCondition = stmt.Condition && typeof stmt.Condition === "object" && Object.keys(stmt.Condition).length > 0;
      const condStr = JSON.stringify(stmt.Condition || {});

      const copy = JSON.parse(JSON.stringify(stmt));

      if (effect === "Allow") {
        // IAM-001: Action "*"
        if (actions.includes("*")) {
          findings.push(SecurityAuditor.makeFinding("IAM-001", {
            line: findLine('"Action": "*"', stmtLine),
            resource: sid,
            evidence: `${sid}: Action "*"`,
          }));
          copy.Action = ["s3:GetObject", "s3:ListBucket", "logs:CreateLogStream", "logs:PutLogEvents"];
          patchChanges.push(`${sid}: replaced wildcard Action "*" with explicit read/logging actions`);
        }

        // IAM-002: Service wildcard
        const serviceWildcards = actions.filter((a) => a !== "*" && /^[a-z0-9-]+:\*$/i.test(a));
        if (serviceWildcards.length > 0) {
          findings.push(SecurityAuditor.makeFinding("IAM-002", {
            line: findLine(serviceWildcards[0], stmtLine),
            resource: sid,
            evidence: `${sid}: ${serviceWildcards.join(", ")}`,
          }));
          const narrowed = [];
          for (const a of SecurityAuditor.toArray(copy.Action)) {
            if (/^s3:\*$/i.test(a)) narrowed.push("s3:GetObject", "s3:PutObject", "s3:ListBucket");
            else if (/^iam:\*$/i.test(a)) narrowed.push("iam:GetRole");
            else if (/^[a-z0-9-]+:\*$/i.test(a)) narrowed.push(`${a.split(":")[0]}:Describe*`);
            else narrowed.push(a);
          }
          copy.Action = [...new Set(narrowed)];
          patchChanges.push(`${sid}: narrowed service wildcards (${serviceWildcards.join(", ")})`);
        }

        // IAM-004: iam:PassRole escalation
        const hasPassRole = actions.some((a) => a.toLowerCase() === "iam:passrole");
        if (hasPassRole && (resources.includes("*") || !hasCondition)) {
          findings.push(SecurityAuditor.makeFinding("IAM-004", {
            line: findLine("iam:PassRole", stmtLine),
            resource: sid,
            evidence: `${sid}: iam:PassRole with Resource ${resources.join(", ")}`,
          }));
          copy.Resource = ["arn:aws:iam::ACCOUNT_ID_1:role/app-workload-role"];
          copy.Condition = {
            ...(copy.Condition || {}),
            StringEquals: {
              ...((copy.Condition && copy.Condition.StringEquals) || {}),
              "iam:PassedToService": "ecs-tasks.amazonaws.com",
            },
          };
          patchChanges.push(`${sid}: scoped iam:PassRole to explicit role ARN + iam:PassedToService`);
        }

        // IAM-008: Secrets / KMS decryption on *
        const secretActions = actions.filter((a) =>
          /^(secretsmanager:getsecretvalue|kms:decrypt|ssm:getparameter)/i.test(a)
        );
        if (secretActions.length > 0 && resources.includes("*")) {
          findings.push(SecurityAuditor.makeFinding("IAM-008", {
            line: findLine(secretActions[0], stmtLine),
            resource: sid,
            evidence: `${sid}: ${secretActions.join(", ")} on Resource "*"`,
          }));
          if (!hasPassRole) {
            copy.Resource = [
              "arn:aws:secretsmanager:us-east-1:ACCOUNT_ID_1:secret:app-prod-*",
              "arn:aws:kms:us-east-1:ACCOUNT_ID_1:key/REPLACE_WITH_KEY_ID",
            ];
          }
          patchChanges.push(`${sid}: pinned secret/KMS decryption actions away from Resource "*"`);
        }

        // IAM-010: Destructive storage/KMS actions
        const destructiveActions = actions.filter((a) => DESTRUCTIVE_IAM_PATTERN.test(a));
        if (destructiveActions.length > 0) {
          findings.push(SecurityAuditor.makeFinding("IAM-010", {
            line: findLine(destructiveActions[0], stmtLine),
            resource: sid,
            evidence: `${sid}: destructive action(s) ${destructiveActions.join(", ")}`,
          }));
          copy.Action = SecurityAuditor.toArray(copy.Action).filter((a) => !DESTRUCTIVE_IAM_PATTERN.test(a));
          if (copy.Action.length === 0) copy.Action = ["s3:GetObject"];
          patchChanges.push(`${sid}: removed destructive action(s) (${destructiveActions.join(", ")})`);
        }

        // IAM-011: Cross-account sts:AssumeRole missing ExternalId
        const hasAssumeRole = actions.some((a) => a.toLowerCase() === "sts:assumerole");
        const isTrustWithPrincipal = Boolean(stmt.Principal);
        if (hasAssumeRole && isTrustWithPrincipal && !condStr.includes("ExternalId")) {
          findings.push(SecurityAuditor.makeFinding("IAM-011", {
            line: findLine("sts:AssumeRole", stmtLine),
            resource: sid,
            evidence: `${sid}: trust policy sts:AssumeRole without sts:ExternalId`,
          }));
          copy.Condition = {
            ...(copy.Condition || {}),
            StringEquals: {
              ...((copy.Condition && copy.Condition.StringEquals) || {}),
              "sts:ExternalId": "REPLACE_WITH_UNIQUE_EXTERNAL_ID",
            },
          };
          patchChanges.push(`${sid}: added sts:ExternalId condition to AssumeRole trust policy`);
        }

        // IAM-003: Wildcard Resource "*" with mutating or broad actions
        const isSensitiveOrWrite = actions.some((a) =>
          a === "*" || /:\*$/.test(a) || /:(put|create|delete|update|attach|pass|modify|write|run|invoke|assume)/i.test(a)
        );
        if (resources.includes("*") && isSensitiveOrWrite) {
          findings.push(SecurityAuditor.makeFinding("IAM-003", {
            line: findLine('"Resource": "*"', stmtLine),
            resource: sid,
            evidence: `${sid}: Resource "*" with sensitive/mutating actions`,
          }));
          if (copy.Resource === "*" || (Array.isArray(copy.Resource) && copy.Resource.includes("*"))) {
            copy.Resource = ["arn:aws:s3:::REPLACE_WITH_APP_BUCKET/*"];
            patchChanges.push(`${sid}: replaced Resource "*" with explicit ARN placeholder`);
          }
        }

        // IAM-005: Public Principal "*" without Condition
        const isPublicPrincipal = stmt.Principal === "*"
          || (stmt.Principal && typeof stmt.Principal === "object" && (
            stmt.Principal.AWS === "*"
            || (Array.isArray(stmt.Principal.AWS) && stmt.Principal.AWS.includes("*"))
          ));
        if (isPublicPrincipal && !hasCondition) {
          findings.push(SecurityAuditor.makeFinding("IAM-005", {
            line: findLine('"Principal"', stmtLine),
            resource: sid,
            evidence: `${sid}: Principal "*" without Condition`,
          }));
          copy.Principal = { AWS: "arn:aws:iam::ACCOUNT_ID_1:root" };
          copy.Condition = {
            ...(copy.Condition || {}),
            StringEquals: {
              ...((copy.Condition && copy.Condition.StringEquals) || {}),
              "aws:PrincipalOrgID": "o-REPLACE_ORG_ID",
            },
          };
          patchChanges.push(`${sid}: restricted public Principal "*" to account root + aws:PrincipalOrgID`);
        }

        // IAM-006: NotAction with Allow
        if (stmt.NotAction) {
          findings.push(SecurityAuditor.makeFinding("IAM-006", {
            line: findLine('"NotAction"', stmtLine),
            resource: sid,
            evidence: `${sid}: Effect Allow with NotAction`,
          }));
          delete copy.NotAction;
          copy.Action = ["s3:GetObject"];
          patchChanges.push(`${sid}: replaced NotAction Allow with explicit Action allow-list`);
        }

        // IAM-012: NotResource with Allow
        if (stmt.NotResource) {
          findings.push(SecurityAuditor.makeFinding("IAM-012", {
            line: findLine('"NotResource"', stmtLine),
            resource: sid,
            evidence: `${sid}: Effect Allow with NotResource`,
          }));
          delete copy.NotResource;
          copy.Resource = ["arn:aws:s3:::REPLACE_WITH_APP_BUCKET/*"];
          patchChanges.push(`${sid}: replaced NotResource Allow with explicit Resource ARN`);
        }

        // IAM-007: Missing Condition on IAM / STS actions
        const isIamOrSts = actions.some((a) => /^(iam|sts):/i.test(a));
        if (isIamOrSts && !hasCondition) {
          findings.push(SecurityAuditor.makeFinding("IAM-007", {
            line: stmtLine,
            resource: sid,
            evidence: `${sid}: IAM/STS actions without MFA or Condition guardrail`,
          }));
          copy.Condition = {
            ...(copy.Condition || {}),
            Bool: {
              ...((copy.Condition && copy.Condition.Bool) || {}),
              "aws:MultiFactorAuthPresent": "true",
            },
          };
          patchChanges.push(`${sid}: added aws:MultiFactorAuthPresent condition`);
        }
      }

      hardenedStatements.push(copy);
    }

    return {
      ok: true,
      format: "aws-iam-json",
      findings,
      hardenedConfig: JSON.stringify({ ...doc, Statement: hardenedStatements }, null, 2),
      patchChanges: [...new Set(patchChanges)],
    };
  }

  // ===========================================================================
  // 2. DOCKER AUDITOR (Docker Compose YAML + Dockerfile)
  // ===========================================================================
  static auditDocker(text) {
    if (/^\s*FROM\s+\S+/im.test(text) && !/^\s*services\s*:/m.test(text)) {
      return SecurityAuditor.auditDockerfile(text);
    }
    return SecurityAuditor.auditDockerCompose(text);
  }

  static auditDockerfile(text) {
    const lines = text.split(/\r?\n/);
    const findings = [];
    const patchChanges = [];
    const hardenedLines = [];
    let hasNonRootUser = false;
    let cmdIndex = -1;

    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i];
      const trimmed = raw.trim();
      let updated = raw;

      const fromMatch = /^FROM\s+(\S+)(.*)$/i.exec(trimmed);
      if (fromMatch) {
        const img = fromMatch[1];
        if (!img.includes("@sha256:") && (!img.includes(":") || img.endsWith(":latest"))) {
          findings.push(SecurityAuditor.makeFinding("DOC-012", {
            line: i + 1,
            resource: "FROM",
            evidence: `FROM ${img}`,
          }));
          const base = img.replace(/:latest$/, "");
          const pinned = base === "node" ? "node:22-alpine"
            : base === "python" ? "python:3.12-slim"
              : base === "nginx" ? "nginx:1.27-alpine"
                : `${base}:1.0.0-pinned`;
          updated = `FROM ${pinned}${fromMatch[2] || ""}`;
          patchChanges.push(`line ${i + 1}: pinned base image ${img} -> ${pinned}`);
        }
      }

      const userMatch = /^USER\s+(\S+)/i.exec(trimmed);
      if (userMatch) {
        const u = userMatch[1].toLowerCase();
        if (u !== "root" && u !== "0" && !u.startsWith("0:")) {
          hasNonRootUser = true;
        }
      }

      if (/^(?:ENV|ARG)\s+[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)[A-Za-z0-9_]*\s*[=\s]\s*\S+/i.test(trimmed)) {
        findings.push(SecurityAuditor.makeFinding("DOC-015", {
          line: i + 1,
          resource: trimmed.split(/\s+/)[0].toUpperCase(),
          evidence: `Build-time secret in ${trimmed.split(/[=\s]/)[1]}`,
        }));
        updated = `# Removed hardcoded secret (inject via BuildKit --mount=type=secret or runtime env)`;
        patchChanges.push(`line ${i + 1}: removed hardcoded ENV/ARG secret`);
      }

      if (/^RUN\s+.*(?:(?:curl|wget)\b.*\|\s*(?:sh|bash)|chmod\s+(?:-R\s+)?777\b)/i.test(trimmed)) {
        findings.push(SecurityAuditor.makeFinding("DOC-014", {
          line: i + 1,
          resource: "RUN",
          evidence: trimmed,
        }));
        if (/chmod\s+(?:-R\s+)?777\b/i.test(trimmed)) {
          updated = raw.replace(/chmod\s+(-R\s+)?777\b/i, "chmod $10755");
          patchChanges.push(`line ${i + 1}: replaced chmod 777 with chmod 0755`);
        } else {
          updated = `# Replace pipe-to-shell with checksum-verified package install`;
          patchChanges.push(`line ${i + 1}: replaced remote pipe-to-shell install`);
        }
      }

      const exposeMatch = /^EXPOSE\s+(.+)$/i.exec(trimmed);
      if (exposeMatch) {
        const ports = exposeMatch[1].split(/\s+/).map((p) => parseInt(p, 10)).filter(Boolean);
        const badPorts = ports.filter((p) => ADMIN_PORTS.has(p) || DB_PORTS.has(p));
        if (badPorts.length > 0) {
          findings.push(SecurityAuditor.makeFinding("DOC-006", {
            line: i + 1,
            resource: "EXPOSE",
            evidence: `EXPOSE exposes admin/DB port(s): ${badPorts.join(", ")}`,
          }));
          const clean = ports.filter((p) => !badPorts.includes(p));
          updated = clean.length > 0 ? `EXPOSE ${clean.join(" ")}` : `# Removed exposed admin/DB port(s): ${badPorts.join(", ")}`;
          patchChanges.push(`line ${i + 1}: removed EXPOSE for admin/DB port(s) ${badPorts.join(", ")}`);
        }
      }

      if (/^(?:CMD|ENTRYPOINT)\b/i.test(trimmed) && cmdIndex === -1) {
        cmdIndex = hardenedLines.length;
      }

      hardenedLines.push(updated);
    }

    if (!hasNonRootUser) {
      findings.push(SecurityAuditor.makeFinding("DOC-013", {
        line: lines.length,
        resource: "USER",
        evidence: "Dockerfile has no non-root USER instruction",
      }));
      const insertAt = cmdIndex >= 0 ? cmdIndex : hardenedLines.length;
      hardenedLines.splice(insertAt, 0, "USER 10001:10001");
      patchChanges.push("added non-root USER 10001:10001 before entrypoint");
    }

    return {
      ok: true,
      format: "dockerfile",
      findings,
      hardenedConfig: hardenedLines.join("\n"),
      patchChanges: [...new Set(patchChanges)],
    };
  }

  static parseComposeServices(text) {
    const lines = text.split(/\r?\n/);
    const services = [];
    let inServices = false;
    let serviceIndent = -1;
    let current = null;
    let currentSection = null;
    let sectionIndent = -1;

    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const indent = raw.search(/\S/);

      if (indent === 0 && /^services\s*:/i.test(trimmed)) {
        inServices = true;
        serviceIndent = -1;
        current = null;
        continue;
      }
      if (indent === 0 && /^[a-z0-9_-]+\s*:/i.test(trimmed) && !/^services\s*:/i.test(trimmed)) {
        inServices = false;
        current = null;
        continue;
      }
      if (!inServices) continue;

      if (serviceIndent === -1) serviceIndent = indent;

      if (indent === serviceIndent && /^[A-Za-z0-9_.-]+\s*:$/.test(trimmed)) {
        current = {
          name: trimmed.slice(0, -1).trim(),
          line: i + 1,
          image: null,
          imageLine: i + 1,
          privileged: false,
          privilegedLine: i + 1,
          networkMode: null,
          networkModeLine: i + 1,
          pid: null,
          pidLine: i + 1,
          ipc: null,
          ipcLine: i + 1,
          user: null,
          readOnly: false,
          hasResourceLimit: false,
          ports: [],
          volumes: [],
          environment: [],
          capAdd: [],
          capDrop: [],
          securityOpt: [],
        };
        services.push(current);
        currentSection = null;
        sectionIndent = -1;
        continue;
      }

      if (!current) continue;

      if (/\b(?:mem_limit|limits)\s*:/i.test(trimmed)) {
        current.hasResourceLimit = true;
      }

      const keyMatch = /^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(trimmed);
      if (keyMatch && (sectionIndent === -1 || indent <= sectionIndent)) {
        const key = keyMatch[1];
        const val = keyMatch[2].replace(/^["']|["']$/g, "").trim();
        if (val === "") {
          currentSection = key;
          sectionIndent = indent;
        } else {
          currentSection = null;
          sectionIndent = indent;
          if (key === "image") { current.image = val; current.imageLine = i + 1; }
          else if (key === "privileged") { current.privileged = val.toLowerCase() === "true"; current.privilegedLine = i + 1; }
          else if (key === "network_mode") { current.networkMode = val; current.networkModeLine = i + 1; }
          else if (key === "pid") { current.pid = val; current.pidLine = i + 1; }
          else if (key === "ipc") { current.ipc = val; current.ipcLine = i + 1; }
          else if (key === "user") { current.user = val; }
          else if (key === "read_only") { current.readOnly = val.toLowerCase() === "true"; }
          else if (key === "mem_limit") { current.hasResourceLimit = true; }
          else if (key === "cap_add" && val.startsWith("[")) {
            val.slice(1, -1).split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean)
              .forEach((cap) => current.capAdd.push({ value: cap, line: i + 1 }));
          } else if (key === "cap_drop" && val.startsWith("[")) {
            val.slice(1, -1).split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean)
              .forEach((cap) => current.capDrop.push(cap));
          } else if (key === "security_opt" && val.startsWith("[")) {
            val.slice(1, -1).split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean)
              .forEach((opt) => current.securityOpt.push(opt));
          }
        }
        continue;
      }

      if (currentSection && indent > sectionIndent) {
        const listVal = trimmed.startsWith("- ")
          ? trimmed.slice(2).trim().replace(/^["']|["']$/g, "")
          : trimmed;
        if (currentSection === "ports") current.ports.push({ value: listVal, line: i + 1 });
        else if (currentSection === "volumes") current.volumes.push({ value: listVal, line: i + 1 });
        else if (currentSection === "environment") current.environment.push({ value: listVal, line: i + 1 });
        else if (currentSection === "cap_add") current.capAdd.push({ value: listVal, line: i + 1 });
        else if (currentSection === "cap_drop") current.capDrop.push(listVal);
        else if (currentSection === "security_opt") current.securityOpt.push(listVal);
      }
    }

    return services;
  }

  static auditDockerCompose(text) {
    const services = SecurityAuditor.parseComposeServices(text);
    if (services.length === 0) {
      return {
        ok: false,
        reason: "Could not find a 'services:' section with Docker Compose services or a valid Dockerfile.",
        field: "config",
      };
    }

    const findings = [];
    const patchChanges = [];
    const hardenedLines = ["services:"];

    for (const svc of services) {
      if (svc.privileged) {
        findings.push(SecurityAuditor.makeFinding("DOC-001", {
          line: svc.privilegedLine,
          resource: svc.name,
          evidence: `${svc.name}: privileged: true`,
        }));
        patchChanges.push(`${svc.name}: removed privileged: true and added cap_drop: [ALL]`);
      }

      const safeVolumes = [];
      for (const vol of svc.volumes) {
        const hostPath = vol.value.split(":")[0].trim();
        if (vol.value.includes("docker.sock")) {
          findings.push(SecurityAuditor.makeFinding("DOC-002", {
            line: vol.line,
            resource: svc.name,
            evidence: `${svc.name}: volume ${vol.value}`,
          }));
          patchChanges.push(`${svc.name}: removed /var/run/docker.sock bind mount`);
        } else if (SENSITIVE_HOST_MOUNTS.has(hostPath)) {
          findings.push(SecurityAuditor.makeFinding("DOC-011", {
            line: vol.line,
            resource: svc.name,
            evidence: `${svc.name}: sensitive host mount ${vol.value}`,
          }));
          patchChanges.push(`${svc.name}: removed sensitive host bind mount (${hostPath})`);
        } else {
          safeVolumes.push(vol.value);
        }
      }

      if (svc.networkMode === "host") {
        findings.push(SecurityAuditor.makeFinding("DOC-003", {
          line: svc.networkModeLine,
          resource: svc.name,
          evidence: `${svc.name}: network_mode: host`,
        }));
        patchChanges.push(`${svc.name}: removed network_mode: host`);
      }
      if (svc.pid === "host" || svc.ipc === "host") {
        findings.push(SecurityAuditor.makeFinding("DOC-003", {
          line: svc.pid === "host" ? svc.pidLine : svc.ipcLine,
          resource: svc.name,
          evidence: `${svc.name}: host PID/IPC namespace shared`,
        }));
        patchChanges.push(`${svc.name}: removed host PID/IPC sharing`);
      }

      const badCaps = svc.capAdd.filter((c) => DANGEROUS_CAPS.has(c.value.toUpperCase()));
      if (badCaps.length > 0) {
        findings.push(SecurityAuditor.makeFinding("DOC-004", {
          line: badCaps[0].line,
          resource: svc.name,
          evidence: `${svc.name}: cap_add [${badCaps.map((c) => c.value).join(", ")}]`,
        }));
        patchChanges.push(`${svc.name}: dropped dangerous capabilities (${badCaps.map((c) => c.value).join(", ")})`);
      }

      const safeEnv = [];
      for (const env of svc.environment) {
        const eqIdx = env.value.indexOf("=");
        const colIdx = env.value.indexOf(":");
        const sep = eqIdx >= 0 ? eqIdx : colIdx;
        const k = sep >= 0 ? env.value.slice(0, sep).trim() : env.value.trim();
        const v = sep >= 0 ? env.value.slice(sep + 1).trim().replace(/^["']|["']$/g, "") : "";
        const isEnvRef = /^\$\{?[A-Za-z0-9_]+\}?$/.test(v) || v.endsWith("_FILE") || k.endsWith("_FILE");
        const hasUriRedacted = v.includes("[REDACTED_DB_PASS_");
        if ((SECRET_ENV_PATTERN.test(k) && v && !isEnvRef) || hasUriRedacted) {
          findings.push(SecurityAuditor.makeFinding("DOC-005", {
            line: env.line,
            resource: svc.name,
            evidence: `${svc.name}: plaintext credential in ${k}`,
          }));
          safeEnv.push(`${k}_FILE=/run/secrets/${k.toLowerCase()}`);
          patchChanges.push(`${svc.name}: moved ${k} to Docker secret file reference (${k}_FILE)`);
        } else {
          safeEnv.push(env.value);
        }
      }

      const safePorts = [];
      for (const p of svc.ports) {
        const parts = p.value.split(":");
        let hostIp = "0.0.0.0";
        let hostPort = null;
        if (parts.length === 3) {
          hostIp = parts[0];
          hostPort = parseInt(parts[1], 10);
        } else if (parts.length === 2) {
          hostPort = parseInt(parts[0], 10);
        } else if (parts.length === 1) {
          hostPort = parseInt(parts[0], 10);
        }
        const isExposedWildcard = hostIp === "0.0.0.0" || hostIp === "" || hostIp === "::";
        if (isExposedWildcard && (DB_PORTS.has(hostPort) || ADMIN_PORTS.has(hostPort))) {
          findings.push(SecurityAuditor.makeFinding("DOC-006", {
            line: p.line,
            resource: svc.name,
            evidence: `${svc.name}: port ${p.value} exposed on 0.0.0.0`,
          }));
          const normalized = parts.length === 3 ? `127.0.0.1:${parts[1]}:${parts[2]}` : `127.0.0.1:${p.value}`;
          safePorts.push(normalized);
          patchChanges.push(`${svc.name}: bound port ${hostPort} to 127.0.0.1 (${normalized})`);
        } else {
          safePorts.push(p.value);
        }
      }

      if (!svc.user || svc.user === "0" || svc.user === "root" || svc.user.startsWith("0:")) {
        findings.push(SecurityAuditor.makeFinding("DOC-007", {
          line: svc.line,
          resource: svc.name,
          evidence: `${svc.name}: no non-root user specified`,
        }));
        patchChanges.push(`${svc.name}: set non-root user "10001:10001"`);
      }

      let hardenedImage = svc.image || "replace/image:1.0.0";
      if (svc.image && (!svc.image.includes(":") || svc.image.endsWith(":latest"))) {
        findings.push(SecurityAuditor.makeFinding("DOC-008", {
          line: svc.imageLine,
          resource: svc.name,
          evidence: `${svc.name}: image "${svc.image}" uses mutable tag`,
        }));
        const base = svc.image.replace(/:latest$/, "");
        if (base === "postgres") hardenedImage = "postgres:16.6-alpine";
        else if (base === "redis") hardenedImage = "redis:7.4-alpine";
        else if (base === "caddy") hardenedImage = "caddy:2.8.4-alpine";
        else hardenedImage = `${base}:1.0.0-pinned`;
        patchChanges.push(`${svc.name}: pinned image ${svc.image} -> ${hardenedImage}`);
      }

      const hasNoNewPriv = svc.securityOpt.some((o) => o.includes("no-new-privileges:true"));
      if (!svc.readOnly || !hasNoNewPriv) {
        findings.push(SecurityAuditor.makeFinding("DOC-009", {
          line: svc.line,
          resource: svc.name,
          evidence: `${svc.name}: missing ${!svc.readOnly ? "read_only: true" : ""}${!svc.readOnly && !hasNoNewPriv ? " and " : ""}${!hasNoNewPriv ? "no-new-privileges:true" : ""}`,
        }));
        patchChanges.push(`${svc.name}: enabled read_only: true and no-new-privileges:true`);
      }

      if (!svc.hasResourceLimit) {
        findings.push(SecurityAuditor.makeFinding("DOC-010", {
          line: svc.line,
          resource: svc.name,
          evidence: `${svc.name}: no mem_limit or deploy.resources.limits defined`,
        }));
        patchChanges.push(`${svc.name}: added mem_limit: "512m"`);
      }

      hardenedLines.push(`  ${svc.name}:`);
      hardenedLines.push(`    image: ${hardenedImage}`);
      hardenedLines.push(`    user: "${svc.user && svc.user !== "root" && !svc.user.startsWith("0") ? svc.user : "10001:10001"}"`);
      hardenedLines.push(`    read_only: true`);
      hardenedLines.push(`    mem_limit: "512m"`);
      hardenedLines.push(`    cap_drop:`);
      hardenedLines.push(`      - ALL`);
      hardenedLines.push(`    security_opt:`);
      hardenedLines.push(`      - no-new-privileges:true`);
      if (safePorts.length > 0) {
        hardenedLines.push(`    ports:`);
        for (const p of safePorts) hardenedLines.push(`      - "${p}"`);
      }
      if (safeVolumes.length > 0) {
        hardenedLines.push(`    volumes:`);
        for (const v of safeVolumes) hardenedLines.push(`      - ${v}`);
      }
      if (safeEnv.length > 0) {
        hardenedLines.push(`    environment:`);
        for (const e of safeEnv) hardenedLines.push(`      - ${e}`);
      }
    }

    return {
      ok: true,
      format: "docker-compose",
      findings,
      hardenedConfig: hardenedLines.join("\n"),
      patchChanges: [...new Set(patchChanges)],
    };
  }

  // ===========================================================================
  // 3. FIREWALL AUDITOR (Simple SG JSON + AWS EC2 IpPermissions + OCI VCN + UFW/iptables)
  // ===========================================================================
  static parseFirewallRules(text) {
    const trimmed = text.trim();
    if (trimmed.startsWith("{")) {
      try {
        const obj = JSON.parse(trimmed);

        // AWS EC2 describe-security-groups format
        if (Array.isArray(obj.IpPermissions) || Array.isArray(obj.IpPermissionsEgress)) {
          const flatten = (perms) => {
            const out = [];
            for (const p of perms || []) {
              const proto = String(p.IpProtocol ?? "-1").toLowerCase();
              const fromPort = p.FromPort !== undefined ? Number(p.FromPort) : 0;
              const toPort = p.ToPort !== undefined ? Number(p.ToPort) : (proto === "-1" ? 65535 : fromPort);
              const ranges = [
                ...(p.IpRanges || []).map((r) => ({ cidr: r.CidrIp, desc: r.Description || "" })),
                ...(p.Ipv6Ranges || []).map((r) => ({ cidr: r.CidrIpv6, desc: r.Description || "" })),
              ];
              if (ranges.length === 0) {
                out.push({ protocol: proto, fromPort, toPort, cidr: "0.0.0.0/0", description: "" });
              } else {
                for (const rng of ranges) {
                  out.push({ protocol: proto, fromPort, toPort, cidr: rng.cidr || "0.0.0.0/0", description: rng.desc });
                }
              }
            }
            return out;
          };
          return {
            ok: true,
            format: "aws-ec2-sg",
            rawObj: obj,
            ingress: flatten(obj.IpPermissions),
            egress: flatten(obj.IpPermissionsEgress),
          };
        }

        // OCI VCN Security List JSON format
        if (Array.isArray(obj.ingressSecurityRules) || Array.isArray(obj.egressSecurityRules)) {
          const protoName = (p) => (String(p) === "6" ? "tcp" : String(p) === "17" ? "udp" : String(p).toLowerCase() === "all" ? "-1" : String(p).toLowerCase());
          const mapOci = (rules, isEgress) => (rules || []).map((r) => {
            const proto = protoName(r.protocol);
            const range = r.tcpOptions?.destinationPortRange || r.udpOptions?.destinationPortRange;
            const fromPort = range ? Number(range.min) : 0;
            const toPort = range ? Number(range.max) : (proto === "-1" ? 65535 : fromPort);
            return {
              protocol: proto,
              fromPort,
              toPort,
              cidr: String((isEgress ? r.destination : r.source) || "0.0.0.0/0"),
              description: String(r.description || ""),
            };
          });
          return {
            ok: true,
            format: "oci-vcn-seclist",
            rawObj: obj,
            ingress: mapOci(obj.ingressSecurityRules, false),
            egress: mapOci(obj.egressSecurityRules, true),
          };
        }

        // Standard simplified {ingress, egress} JSON
        const ingress = Array.isArray(obj.ingress) ? obj.ingress : [];
        const egress = Array.isArray(obj.egress) ? obj.egress : [];
        if (ingress.length === 0 && egress.length === 0) {
          return { ok: false, reason: "Firewall JSON must contain non-empty 'ingress'/'egress', 'IpPermissions', or 'ingressSecurityRules' arrays.", field: "config" };
        }
        return { ok: true, format: "simple-firewall-json", rawObj: obj, ingress, egress };
      } catch (error) {
        return { ok: false, reason: `Invalid Firewall JSON: ${error.message}`, field: "config" };
      }
    }

    // Text mode: UFW / iptables lines
    const lines = trimmed.split(/\r?\n/);
    const ingress = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line || line.startsWith("#")) continue;
      // iptables style
      const ipt = /--dport\s+(\d+)(?::(\d+))?/i.exec(line);
      if (ipt && /\bACCEPT\b/i.test(line)) {
        const proto = /-p\s+(tcp|udp|all)/i.exec(line)?.[1]?.toLowerCase() || "tcp";
        const src = /-s\s+(\S+)/i.exec(line)?.[1] || "0.0.0.0/0";
        const fromPort = parseInt(ipt[1], 10);
        ingress.push({
          protocol: proto,
          fromPort,
          toPort: ipt[2] ? parseInt(ipt[2], 10) : fromPort,
          cidr: src,
          description: "",
          _line: i + 1,
        });
        continue;
      }
      // UFW / simple text style
      const portMatch = /(\d+)(?:-(\d+))?(?:\/(tcp|udp))?/i.exec(line);
      const cidrMatch = /(\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}|::\/0|any|anywhere)/i.exec(line);
      if (portMatch) {
        const fromPort = parseInt(portMatch[1], 10);
        const toPort = portMatch[2] ? parseInt(portMatch[2], 10) : fromPort;
        const cidrRaw = cidrMatch ? cidrMatch[1] : "0.0.0.0/0";
        ingress.push({
          protocol: (portMatch[3] || "tcp").toLowerCase(),
          fromPort,
          toPort,
          cidr: /^(any|anywhere)$/i.test(cidrRaw) ? "0.0.0.0/0" : cidrRaw,
          description: "",
          _line: i + 1,
        });
      }
    }
    if (ingress.length === 0) {
      return {
        ok: false,
        reason: "Could not parse firewall rules. Use Security Group JSON, AWS IpPermissions, OCI VCN Security List, UFW, or iptables lines.",
        field: "config",
      };
    }
    return { ok: true, format: "ufw-iptables-text", rawObj: { groupName: "parsed-firewall", ingress, egress: [] }, ingress, egress: [] };
  }

  static portInRange(fromPort, toPort, target) {
    return fromPort <= target && target <= toPort;
  }

  static cidrPrefix(cidr) {
    const m = /\/(\d+)$/.exec(String(cidr || ""));
    return m ? parseInt(m[1], 10) : 32;
  }

  static auditFirewall(text) {
    const parsed = SecurityAuditor.parseFirewallRules(text);
    if (!parsed.ok) return parsed;

    const lines = text.split(/\r?\n/);
    const findPortLine = (port, fallback = 1) => {
      const idx = lines.findIndex((l) => l.includes(String(port)));
      return idx >= 0 ? idx + 1 : fallback;
    };

    const findings = [];
    const patchChanges = [];
    const hardenedIngress = [];
    const hardenedEgress = [];
    const seenKeys = new Set();

    for (let i = 0; i < parsed.ingress.length; i += 1) {
      const r = parsed.ingress[i];
      const fromPort = Number(r.fromPort ?? r.port ?? 0);
      const toPort = Number(r.toPort ?? r.port ?? fromPort);
      const proto = String(r.protocol ?? "tcp").toLowerCase();
      const cidr = String(r.cidr || "0.0.0.0/0");
      const desc = String(r.description || "").trim();
      const line = r._line || findPortLine(fromPort, i + 1);
      const isInternet = cidr === "0.0.0.0/0" || cidr === "::/0";
      const prefix = SecurityAuditor.cidrPrefix(cidr);
      const label = `ingress[${i}] ${proto}:${fromPort}${toPort !== fromPort ? `-${toPort}` : ""} from ${cidr}`;

      // FW-009: duplicate / shadowed allow rule
      const dedupeKey = `${proto}:${fromPort}-${toPort}:${cidr}`;
      if (seenKeys.has(dedupeKey)) {
        findings.push(SecurityAuditor.makeFinding("FW-009", { line, resource: label, evidence: `Duplicate rule ${dedupeKey}` }));
        patchChanges.push(`${label}: removed duplicate allow rule`);
        continue;
      }
      seenKeys.add(dedupeKey);

      let copy = { protocol: proto, fromPort, toPort, cidr, description: desc || "Reviewed allow rule" };
      let dropRule = false;

      if (isInternet && (proto === "-1" || proto === "all" || (fromPort === 0 && toPort >= 65535))) {
        findings.push(SecurityAuditor.makeFinding("FW-001", { line, resource: label, evidence: label }));
        copy = { protocol: "tcp", fromPort: 443, toPort: 443, cidr: "0.0.0.0/0", description: "Scoped to HTTPS only" };
        patchChanges.push(`${label}: replaced all-ports wildcard ingress with 443/tcp`);
      } else {
        const hitAdmin = [...ADMIN_PORTS].find((p) => SecurityAuditor.portInRange(fromPort, toPort, p));
        if (isInternet && hitAdmin !== undefined) {
          findings.push(SecurityAuditor.makeFinding("FW-002", { line, resource: label, evidence: `${label} (admin port ${hitAdmin})` }));
          copy.cidr = "10.0.0.10/32";
          copy.description = desc || `Admin port ${hitAdmin} restricted to bastion/VPN CIDR`;
          patchChanges.push(`${label}: restricted admin port ${hitAdmin} to bastion 10.0.0.10/32`);
        }

        const hitDb = [...DB_PORTS].find((p) => SecurityAuditor.portInRange(fromPort, toPort, p));
        if (isInternet && hitDb !== undefined) {
          findings.push(SecurityAuditor.makeFinding("FW-003", { line, resource: label, evidence: `${label} (database port ${hitDb})` }));
          copy.cidr = "10.0.2.0/24";
          copy.description = desc || `Database port ${hitDb} restricted to private app subnet`;
          patchChanges.push(`${label}: restricted DB port ${hitDb} to private subnet 10.0.2.0/24`);
        }

        const hitControl = [...CONTROL_PLANE_PORTS].find((p) => SecurityAuditor.portInRange(fromPort, toPort, p));
        if (isInternet && hitControl !== undefined) {
          findings.push(SecurityAuditor.makeFinding("FW-008", { line, resource: label, evidence: `${label} (control-plane/metrics port ${hitControl})` }));
          copy.cidr = "10.0.10.0/24";
          copy.description = desc || `Control-plane port ${hitControl} restricted to internal monitoring subnet`;
          patchChanges.push(`${label}: restricted control-plane port ${hitControl} to 10.0.10.0/24`);
        }

        const hitUdpAmp = proto === "udp" && [...UDP_AMP_PORTS].find((p) => SecurityAuditor.portInRange(fromPort, toPort, p));
        if (isInternet && hitUdpAmp !== false && hitUdpAmp !== undefined) {
          findings.push(SecurityAuditor.makeFinding("FW-010", { line, resource: label, evidence: `${label} (UDP amplification port ${hitUdpAmp})` }));
          copy.cidr = "10.0.0.0/24";
          copy.description = desc || `UDP port ${hitUdpAmp} restricted to VPC internal network`;
          patchChanges.push(`${label}: restricted UDP port ${hitUdpAmp} to 10.0.0.0/24`);
        }

        const hitClear = [...CLEARTEXT_PORTS].find((p) => SecurityAuditor.portInRange(fromPort, toPort, p));
        if (hitClear !== undefined) {
          findings.push(SecurityAuditor.makeFinding("FW-004", { line, resource: label, evidence: `${label} (cleartext port ${hitClear})` }));
          dropRule = true;
          patchChanges.push(`${label}: removed cleartext port ${hitClear} rule`);
        }

        const isPublicWeb = (fromPort === 443 && toPort === 443) || (fromPort === 80 && toPort === 80);
        if (!isPublicWeb && !isInternet && prefix <= 12) {
          findings.push(SecurityAuditor.makeFinding("FW-005", { line, resource: label, evidence: `${label} (broad /${prefix} CIDR)` }));
          copy.cidr = "10.0.1.0/24";
          patchChanges.push(`${label}: narrowed broad /${prefix} CIDR to /24`);
        }
      }

      if (!desc) {
        findings.push(SecurityAuditor.makeFinding("FW-007", { line, resource: label, evidence: `${label} has no description` }));
        if (!dropRule) {
          copy.description = copy.description || `Managed ingress rule for port ${copy.fromPort}`;
          patchChanges.push(`${label}: added audit description`);
        }
      }

      if (!dropRule) {
        hardenedIngress.push(copy);
      }
    }

    for (let i = 0; i < parsed.egress.length; i += 1) {
      const r = parsed.egress[i];
      const fromPort = Number(r.fromPort ?? 0);
      const toPort = Number(r.toPort ?? 65535);
      const proto = String(r.protocol ?? "-1").toLowerCase();
      const cidr = String(r.cidr || "0.0.0.0/0");
      const label = `egress[${i}] ${proto}:${fromPort}-${toPort} to ${cidr}`;

      if ((cidr === "0.0.0.0/0" || cidr === "::/0") && (proto === "-1" || proto === "all" || (fromPort === 0 && toPort >= 65535))) {
        findings.push(SecurityAuditor.makeFinding("FW-006", { line: findPortLine("egress", 1), resource: label, evidence: label }));
        hardenedEgress.push(
          { protocol: "tcp", fromPort: 443, toPort: 443, cidr: "0.0.0.0/0", description: "Outbound HTTPS API/package updates" },
          { protocol: "udp", fromPort: 53, toPort: 53, cidr: "10.0.0.2/32", description: "VPC DNS resolver" }
        );
        patchChanges.push(`${label}: scoped unrestricted egress to HTTPS (443/tcp) and VPC DNS (53/udp)`);
      } else {
        hardenedEgress.push({ ...r });
      }
    }

    // Preserve native cloud JSON format on output!
    let hardenedObj;
    if (parsed.format === "aws-ec2-sg") {
      const toAws = (arr) => arr.map((r) => ({
        IpProtocol: r.protocol,
        FromPort: r.fromPort,
        ToPort: r.toPort,
        IpRanges: [{ CidrIp: r.cidr, Description: r.description || "Hardened rule" }],
      }));
      hardenedObj = {
        ...parsed.rawObj,
        IpPermissions: toAws(hardenedIngress),
        IpPermissionsEgress: toAws(hardenedEgress),
      };
    } else if (parsed.format === "oci-vcn-seclist") {
      const ociProto = (p) => (p === "tcp" ? "6" : p === "udp" ? "17" : p);
      const toOci = (arr, isEgress) => arr.map((r) => {
        const key = r.protocol === "udp" ? "udpOptions" : "tcpOptions";
        return {
          [isEgress ? "destination" : "source"]: r.cidr,
          protocol: ociProto(r.protocol),
          description: r.description || "Hardened rule",
          [key]: { destinationPortRange: { min: r.fromPort, max: r.toPort } },
        };
      });
      hardenedObj = {
        ...parsed.rawObj,
        ingressSecurityRules: toOci(hardenedIngress, false),
        egressSecurityRules: toOci(hardenedEgress, true),
      };
    } else {
      hardenedObj = {
        ...parsed.rawObj,
        ingress: hardenedIngress,
        egress: hardenedEgress,
      };
    }

    return {
      ok: true,
      format: parsed.format,
      findings,
      hardenedConfig: JSON.stringify(hardenedObj, null, 2),
      patchChanges: [...new Set(patchChanges)],
    };
  }

  // ===========================================================================
  // 4. INDUSTRY EXPORTS: SARIF 2.1.0 & Markdown Report
  // ===========================================================================
  static toSarif(audit) {
    if (!audit || !audit.ok) return null;
    const sevToLevel = (sev) => (sev === "CRITICAL" || sev === "HIGH" ? "error" : sev === "MEDIUM" ? "warning" : "note");
    const uniqueRuleIds = [...new Set(audit.findings.map((f) => f.ruleId))];
    const rules = uniqueRuleIds.map((id) => {
      const r = RulesCatalog.getRuleById(id);
      return {
        id: r.id,
        shortDescription: { text: r.title },
        fullDescription: { text: r.rationale },
        help: { text: `${r.cisRef} — ${r.remediation}` },
        defaultConfiguration: { level: sevToLevel(r.severity) },
      };
    });
    const results = audit.findings.map((f) => ({
      ruleId: f.ruleId,
      level: sevToLevel(f.severity),
      message: { text: `${f.title} (${f.evidence})` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: `${audit.detectedFormat || audit.domain}-input` },
            region: { startLine: f.line || 1 },
          },
        },
      ],
    }));
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "LeastPriv Desk",
              version: "0.2.0",
              informationUri: "https://uphcu.github.io/leastpriv-desk/",
              rules,
            },
          },
          results,
        },
      ],
    };
  }

  static toMarkdownReport(audit) {
    if (!audit || !audit.ok) return "";
    const lines = [
      `# LeastPriv Desk Audit Report`,
      ``,
      `- **Domain / Format:** \`${audit.domain}\` (\`${audit.detectedFormat}\`)`,
      `- **Risk Score:** **${audit.riskScore}/100** (${audit.riskGrade}) -> Hardened candidate: **${audit.hardenedScore}/100** (${audit.hardenedGrade})`,
      `- **Airlock Redaction:** ${audit.airlockEnabled ? `ON (${audit.totalRedacted} scrubbed, verified=${audit.airlockVerified})` : "OFF"}`,
      `- **Findings:** ${audit.findingCount} (${audit.severityCounts.CRITICAL} CRIT, ${audit.severityCounts.HIGH} HIGH, ${audit.severityCounts.MEDIUM} MED, ${audit.severityCounts.LOW} LOW)`,
      ``,
    ];
    if (audit.attackChains && audit.attackChains.length > 0) {
      lines.push(`## Composite Attack Chains`, ``);
      for (const c of audit.attackChains) {
        lines.push(`- **${c.id} [${c.severity}] ${c.title}** (${c.mitre}) — rules: \`${c.matchedRules.join("`, `")}\``);
      }
      lines.push(``);
    }
    lines.push(`## Findings`, ``);
    for (const f of audit.findings) {
      lines.push(`- **[${f.severity}] ${f.ruleId} (line ${f.line})**: ${f.title} — _${f.cisRef}_`);
      lines.push(`  - Fix: ${f.remediation}`);
    }
    return lines.join("\n");
  }

  // ===========================================================================
  // Helpers
  // ===========================================================================
  static toArray(value) {
    if (value === undefined || value === null) return [];
    return Array.isArray(value) ? value : [value];
  }

  static computeLineDiff(beforeText, afterText) {
    const a = String(beforeText || "").split(/\r?\n/);
    const b = String(afterText || "").split(/\r?\n/);
    const n = a.length;
    const m = b.length;

    if (n * m > 40000) {
      return [
        ...a.map((text) => ({ type: "del", text })),
        ...b.map((text) => ({ type: "add", text })),
      ];
    }

    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i -= 1) {
      for (let j = m - 1; j >= 0; j -= 1) {
        dp[i][j] = a[i] === b[j]
          ? dp[i + 1][j + 1] + 1
          : Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }

    const out = [];
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) {
        out.push({ type: "ctx", text: a[i] });
        i += 1;
        j += 1;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        out.push({ type: "del", text: a[i] });
        i += 1;
      } else {
        out.push({ type: "add", text: b[j] });
        j += 1;
      }
    }
    while (i < n) { out.push({ type: "del", text: a[i] }); i += 1; }
    while (j < m) { out.push({ type: "add", text: b[j] }); j += 1; }
    return out;
  }
}
