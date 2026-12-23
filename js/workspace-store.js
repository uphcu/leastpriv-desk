// Pure workspace state store for LeastPriv Desk.
// Keeps raw unredacted configs strictly browser-local; agent-facing state snapshots
// expose only Airlock-redacted text, deterministic findings, and versioned receipts.

import { SecurityAuditor } from "./auditor.js";
import { DOMAINS, DOMAIN_LABELS, RulesCatalog } from "./rules-catalog.js";

export class WorkspaceStore {
  constructor() {
    this.version = 0;
    this.domain = "iam";
    this.airlockEnabled = true;
    this.rawConfig = "";
    this.activePresetId = null;
    this.currentAudit = null;
    this.stagedPatch = null; // { config, label, audit, diffLines }
    this.receipts = [];
    this.latestReceipt = null;
    this.lastAuditError = null;

    // Boot directly into a realistic demo preset with a staged hardened candidate
    // so visitors immediately see the full Zero-Key workbench in action.
    this.loadPreset("aws_iam_overbroad");
  }

  /**
   * Compute SHA-256 hex digest using Web Crypto API (browser + Node 22).
   */
  static async sha256Hex(text) {
    const data = new TextEncoder().encode(String(text));
    const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /**
   * Build the agent-safe workspace snapshot (NEVER exposes raw unredacted secrets).
   */
  getAgentState(pageFacts = {}) {
    const audit = this.currentAudit;
    const staged = this.stagedPatch;
    return {
      version: this.version,
      domain: this.domain,
      domainLabel: DOMAIN_LABELS[this.domain],
      activePresetId: this.activePresetId,
      airlockEnabled: this.airlockEnabled,
      availablePresets: RulesCatalog.listPresets(),
      supportedDomains: [...DOMAINS],
      ruleCount: RulesCatalog.allRules().length,
      redaction: audit ? {
        enabled: audit.airlockEnabled,
        verified: audit.airlockVerified,
        totalRedacted: audit.totalRedacted,
        categoryCounts: audit.categoryCounts || {},
        maskedTokens: audit.redactionSummary,
      } : { enabled: this.airlockEnabled, verified: true, totalRedacted: 0, categoryCounts: {}, maskedTokens: [] },
      currentAudit: audit ? {
        detectedFormat: audit.detectedFormat,
        riskScore: audit.riskScore,
        riskGrade: audit.riskGrade,
        findingCount: audit.findingCount,
        severityCounts: { ...audit.severityCounts },
        attackChains: (audit.attackChains || []).map((c) => ({ ...c })),
        findings: audit.findings.map((f) => ({ ...f })),
        redactedConfig: audit.redactedConfig,
      } : null,
      stagedPatch: staged ? {
        label: staged.label,
        riskScore: staged.audit.score,
        riskGrade: staged.audit.grade,
        findingCount: staged.audit.findingCount,
        riskDelta: audit ? audit.riskScore - staged.audit.score : 0,
        config: staged.config,
      } : null,
      latestReceipt: this.latestReceipt ? {
        receiptId: this.latestReceipt.receiptId,
        bundleLabel: this.latestReceipt.bundleLabel,
        domain: this.latestReceipt.domain,
        beforeScore: this.latestReceipt.beforeScore,
        afterScore: this.latestReceipt.afterScore,
        findingsFixed: this.latestReceipt.findingsFixed,
        sha256: this.latestReceipt.sha256,
        committedAt: this.latestReceipt.committedAt,
      } : null,
      receiptCount: this.receipts.length,
      pageFacts,
    };
  }

  /**
   * Load one of the built-in vulnerable presets and auto-stage its deterministic hardened patch.
   */
  loadPreset(presetId) {
    const preset = RulesCatalog.getPreset(presetId);
    if (!preset) {
      return {
        ok: false,
        reason: `Unknown preset "${presetId}". Available presets: ${RulesCatalog.presetIds().join(", ")}.`,
        field: "presetId",
      };
    }
    this.domain = preset.domain;
    this.rawConfig = preset.config;
    this.activePresetId = preset.id;
    const res = this.runAuditOnCurrent({ autoStage: true, stageLabel: `Auto-hardened ${preset.id}` });
    if (!res.ok) return res;
    return {
      ok: true,
      version: this.version,
      presetId: preset.id,
      domain: this.domain,
      riskScore: this.currentAudit.riskScore,
      findingCount: this.currentAudit.findingCount,
      totalRedacted: this.currentAudit.totalRedacted,
      stagedRiskScore: this.stagedPatch ? this.stagedPatch.audit.score : null,
    };
  }

  /**
   * Update editor config and/or domain directly (called by manual UI).
   */
  setConfig({ domain, rawConfig, airlockEnabled }) {
    if (domain !== undefined) {
      if (!DOMAINS.includes(domain)) {
        return { ok: false, reason: `Unsupported domain "${domain}".`, field: "domain" };
      }
      this.domain = domain;
    }
    if (airlockEnabled !== undefined) {
      this.airlockEnabled = Boolean(airlockEnabled);
    }
    if (rawConfig !== undefined) {
      this.rawConfig = String(rawConfig);
      this.activePresetId = null;
    }
    return this.runAuditOnCurrent({ autoStage: true, stageLabel: "Deterministic hardened candidate" });
  }

  /**
   * Run deterministic audit on current rawConfig and optionally stage the auto-hardened patch.
   */
  runAuditOnCurrent({ autoStage = false, stageLabel = "Deterministic hardened candidate" } = {}) {
    const audit = SecurityAuditor.audit(this.rawConfig, this.domain, {
      airlockEnabled: this.airlockEnabled,
    });
    if (!audit.ok) {
      this.lastAuditError = audit.reason;
      this.currentAudit = null;
      this.stagedPatch = null;
      this.version += 1;
      return audit;
    }
    this.lastAuditError = null;
    this.currentAudit = audit;
    if (autoStage) {
      const stagedAudit = SecurityAuditor.auditHardenedOnly(audit.hardenedConfig, this.domain);
      this.stagedPatch = {
        label: stageLabel,
        config: audit.hardenedConfig,
        audit: stagedAudit,
        diffLines: audit.diffLines,
      };
    }
    this.version += 1;
    return {
      ok: true,
      version: this.version,
      domain: this.domain,
      riskScore: audit.riskScore,
      findingCount: audit.findingCount,
      totalRedacted: audit.totalRedacted,
    };
  }

  /**
   * Stage a candidate hardened patch (either custom config text or the auto-hardened output).
   * Reversible write: changes preview panel only, never commits or exports.
   */
  stageHardenedPatch({ patchConfig, label }) {
    if (!this.currentAudit) {
      return {
        ok: false,
        reason: "No valid audited configuration is loaded. Load a preset or fix syntax errors first.",
        field: "config",
      };
    }
    const candidate = patchConfig && String(patchConfig).trim()
      ? String(patchConfig)
      : this.currentAudit.hardenedConfig;
    const patchLabel = String(label || "Staged hardened patch").trim();
    if (patchLabel.length > 80) {
      return {
        ok: false,
        reason: "Patch label must be 80 characters or fewer.",
        field: "label",
      };
    }

    // Re-audit candidate patch deterministically (also scrub any accidental raw secrets)
    const candidateCheck = SecurityAuditor.audit(candidate, this.domain, {
      airlockEnabled: this.airlockEnabled,
    });
    if (!candidateCheck.ok) {
      return {
        ok: false,
        reason: `Staged patch failed validation: ${candidateCheck.reason}`,
        field: "patchConfig",
      };
    }

    const diffLines = SecurityAuditor.computeLineDiff(
      this.currentAudit.redactedConfig,
      candidateCheck.redactedConfig
    );

    this.stagedPatch = {
      label: patchLabel,
      config: candidateCheck.redactedConfig,
      audit: {
        ok: true,
        score: candidateCheck.riskScore,
        grade: candidateCheck.riskGrade,
        findingCount: candidateCheck.findingCount,
        findings: candidateCheck.findings,
        severityCounts: candidateCheck.severityCounts,
      },
      diffLines,
    };
    this.version += 1;

    return {
      ok: true,
      version: this.version,
      label: this.stagedPatch.label,
      beforeScore: this.currentAudit.riskScore,
      afterScore: candidateCheck.riskScore,
      beforeFindings: this.currentAudit.findingCount,
      afterFindings: candidateCheck.findingCount,
      riskDelta: this.currentAudit.riskScore - candidateCheck.riskScore,
      remainingFindings: candidateCheck.findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        title: f.title,
      })),
    };
  }

  /**
   * Read-only validation check for the irreversible approve_and_export_bundle action.
   * Called identically by site.js reviewDetails() AND approveAndExportBundle().
   */
  checkApproveBundle(args) {
    const label = String(args?.bundleLabel ?? "").trim();
    const reviewer = String(args?.reviewerName ?? "").trim();
    const expectedVersion = args?.expectedVersion;

    if (!this.currentAudit) {
      return { ok: false, reason: "No valid configuration is audited yet. Audit a configuration first.", field: "config" };
    }
    if (!this.stagedPatch) {
      return { ok: false, reason: "No hardened patch is staged yet. Stage a hardened patch first.", field: "stagedPatch" };
    }
    if (!label) {
      return { ok: false, reason: "Provide a bundleLabel (1 to 64 characters) to name the audit bundle.", field: "bundleLabel" };
    }
    if (label.length > 64) {
      return { ok: false, reason: "bundleLabel must be 64 characters or fewer.", field: "bundleLabel" };
    }
    if (!reviewer) {
      return { ok: false, reason: "Provide reviewerName (1 to 64 characters) for the audit receipt.", field: "reviewerName" };
    }
    if (reviewer.length > 64) {
      return { ok: false, reason: "reviewerName must be 64 characters or fewer.", field: "reviewerName" };
    }
    if (typeof expectedVersion !== "number" || !Number.isInteger(expectedVersion) || expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Workspace changed (expectedVersion ${expectedVersion}, current version ${this.version}). Read the current workspace state again before approving.`,
        field: "expectedVersion",
      };
    }

    const beforeCrit = this.currentAudit.severityCounts.CRITICAL || 0;
    const afterCrit = this.stagedPatch.audit.severityCounts?.CRITICAL || 0;
    if (afterCrit > beforeCrit) {
      return {
        ok: false,
        reason: `Refused: staged patch increases CRITICAL findings (${beforeCrit} -> ${afterCrit}). Fix critical regressions before exporting.`,
        field: "stagedPatch",
      };
    }

    const findingsFixed = Math.max(0, this.currentAudit.findingCount - this.stagedPatch.audit.findingCount);
    return {
      ok: true,
      bundleLabel: label,
      reviewerName: reviewer,
      domain: this.domain,
      domainLabel: DOMAIN_LABELS[this.domain],
      beforeScore: this.currentAudit.riskScore,
      afterScore: this.stagedPatch.audit.score,
      findingsBefore: this.currentAudit.findingCount,
      findingsAfter: this.stagedPatch.audit.findingCount,
      findingsFixed,
      redactedCount: this.currentAudit.totalRedacted,
      airlockEnabled: this.airlockEnabled,
      patchLabel: this.stagedPatch.label,
    };
  }

  /**
   * Irreversible operation: finalize, SHA-256 sign, and record an audit bundle receipt.
   * Returns a private sly_data field (audit_receipt_digest) kept out of model prompts.
   */
  async approveAndExportBundle(args) {
    const check = this.checkApproveBundle(args);
    if (!check.ok) {
      return check;
    }

    const committedAt = new Date().toISOString();
    const receiptId = `LPD-${String(this.receipts.length + 1).padStart(4, "0")}`;
    const payload = JSON.stringify({
      receiptId,
      bundleLabel: check.bundleLabel,
      reviewerName: check.reviewerName,
      domain: check.domain,
      committedAt,
      beforeScore: check.beforeScore,
      afterScore: check.afterScore,
      findingsFixed: check.findingsFixed,
      hardenedConfig: this.stagedPatch.config,
    });
    const sha256 = await WorkspaceStore.sha256Hex(payload);

    const receipt = {
      receiptId,
      bundleLabel: check.bundleLabel,
      reviewerName: check.reviewerName,
      domain: check.domain,
      domainLabel: check.domainLabel,
      beforeScore: check.beforeScore,
      afterScore: check.afterScore,
      findingsBefore: check.findingsBefore,
      findingsAfter: check.findingsAfter,
      findingsFixed: check.findingsFixed,
      redactedCount: check.redactedCount,
      hardenedConfig: this.stagedPatch.config,
      sha256,
      committedAt,
    };

    this.receipts.unshift(receipt);
    this.latestReceipt = receipt;
    this.version += 1;

    return {
      ok: true,
      version: this.version,
      receiptId: receipt.receiptId,
      bundleLabel: receipt.bundleLabel,
      domain: receipt.domain,
      beforeScore: receipt.beforeScore,
      afterScore: receipt.afterScore,
      findingsFixed: receipt.findingsFixed,
      sha256Short: `${sha256.slice(0, 16)}…`,
      committedAt,
      // Kept in runtime private context (never sent to the LLM model)
      sly_data: {
        audit_receipt_digest: `${receiptId}:${sha256}`,
      },
    };
  }
}
