// Stateless read-only actions that LeastPriv Desk shares with peer Open Agentic Websites
// through its action bridge. Runs in a hidden frame on this origin with no page state.
// Never imports js/app.js and never reads visitor workspace state or personal records.

import { SecurityAuditor } from "../js/auditor.js";
import { RulesCatalog } from "../js/rules-catalog.js";

class BridgeActions {
  /**
   * Both shared actions are pure stateless read-only audits/lookups over public rules
   * and caller-provided snippets, returning zero visitor data, so any peer origin may call them.
   */
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.auditSnippetAction());
    actions.register(BridgeActions.lookupRuleAction());
  }

  static auditSnippetAction() {
    return {
      name: "audit_snippet",
      description: "Run a stateless, read-only Airlock v2 redaction and deterministic CIS/OWASP audit on AWS/OCI IAM, Docker Compose, Dockerfile, AWS EC2 IpPermissions, OCI VCN Security List, or UFW/iptables rules. Returns detectedFormat, risk score, findings, attackChains, airlockVerified, and a candidate hardened config.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["configText"],
        properties: {
          domain: {
            type: "string",
            enum: ["auto", "iam", "docker", "firewall"],
            description: "Configuration domain, or auto to detect automatically.",
          },
          configText: {
            type: "string",
            minLength: 1,
            maxLength: 24000,
            description: "The configuration text to audit.",
          },
        },
      },
      execute: BridgeActions.auditSnippet,
    };
  }

  static auditSnippet(args) {
    const res = SecurityAuditor.audit(args?.configText ?? "", args?.domain || "auto", {
      airlockEnabled: true,
    });
    if (!res.ok) {
      return res;
    }
    return {
      ok: true,
      domain: res.domain,
      detectedFormat: res.detectedFormat,
      airlockEnabled: res.airlockEnabled,
      airlockVerified: res.airlockVerified,
      totalRedacted: res.totalRedacted,
      redactionSummary: res.redactionSummary,
      riskScore: res.riskScore,
      riskGrade: res.riskGrade,
      findingCount: res.findingCount,
      severityCounts: res.severityCounts,
      attackChains: res.attackChains,
      findings: res.findings,
      hardenedScore: res.hardenedScore,
      hardenedFindingCount: res.hardenedFindingCount,
      patchChanges: res.patchChanges,
      hardenedConfig: res.hardenedConfig,
    };
  }

  static lookupRuleAction() {
    return {
      name: "lookup_rule",
      description: "Look up built-in CIS/OWASP cloud, Docker, and firewall hardening rules by rule ID, domain (iam, docker, firewall), severity, or keyword.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: {
            type: "string",
            maxLength: 80,
            description: "Rule ID, domain, severity, or keyword. Omit to list all rules.",
          },
        },
      },
      execute: BridgeActions.lookupRule,
    };
  }

  static lookupRule(args) {
    const query = String(args?.query ?? "").trim();
    if (!query) {
      const rules = RulesCatalog.allRules();
      return { ok: true, totalRules: rules.length, rules };
    }
    const exact = RulesCatalog.getRuleById(query);
    if (exact) {
      return { ok: true, count: 1, rules: [exact] };
    }
    const matches = RulesCatalog.findRule(query);
    return { ok: true, count: matches.length, rules: matches };
  }
}

export const registerActions = BridgeActions.registerActions;
