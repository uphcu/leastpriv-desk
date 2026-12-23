// LeastPriv Desk page controller.
// Exports App.page so both the manual UI and site-actions.js share one single source of
// truth, state, and validation rules. Uses getElementById so Node DOM stand-ins work cleanly.

import { SecurityAuditor } from "./auditor.js";
import { RulesCatalog } from "./rules-catalog.js";
import { WorkspaceStore } from "./workspace-store.js";

class WorkbenchPage {
  constructor() {
    this.store = new WorkspaceStore();
    this.severityFilter = "ALL";
    this.bindEvents();
    this.render();
  }

  /**
   * Read page-only facts from the DOM so they never drift from HTML.
   */
  getPageFacts() {
    const readText = (id) => document.getElementById(id)?.textContent?.trim() || "";
    return {
      summary: readText("hero-summary"),
      supported: readText("fact-supported"),
      unsupported: readText("fact-unsupported"),
      privacyAndPeerPolicy: readText("fact-privacy"),
    };
  }

  presetIds() {
    return RulesCatalog.presetIds();
  }

  /**
   * Agent-safe workspace state reader (never exposes raw unredacted secrets).
   */
  getState() {
    return this.store.getAgentState(this.getPageFacts());
  }

  /**
   * Pure read-only audit on an arbitrary snippet (changes zero page state).
   */
  auditSnippet(args) {
    const domain = args?.domain || "auto";
    const configText = String(args?.configText ?? "");
    const res = SecurityAuditor.audit(configText, domain, { airlockEnabled: true });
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

  /**
   * Pure read-only lookup into the CIS/OWASP rulebook.
   */
  lookupRule(args) {
    const query = String(args?.query ?? "").trim();
    if (!query) {
      return {
        ok: true,
        totalRules: RulesCatalog.allRules().length,
        rules: RulesCatalog.allRules(),
      };
    }
    const exact = RulesCatalog.getRuleById(query);
    if (exact) {
      return { ok: true, count: 1, rules: [exact] };
    }
    const matches = RulesCatalog.findRule(query);
    return { ok: true, count: matches.length, rules: matches };
  }

  /**
   * Reversible write: load a realistic vulnerable demo preset into the workbench.
   */
  loadPreset(presetId) {
    this.clearErrors();
    const res = this.store.loadPreset(presetId);
    if (!res.ok) {
      return res;
    }
    this.render();
    return res;
  }

  /**
   * Reversible write: stage a candidate hardened patch in the diff preview panel.
   */
  stageHardenedPatch(args) {
    this.clearErrors();
    const res = this.store.stageHardenedPatch({
      patchConfig: args?.patchConfig,
      label: args?.label,
    });
    if (!res.ok) {
      return res;
    }
    this.render();
    return res;
  }

  /**
   * Read-only validation check for the irreversible finalize/sign action.
   * Called identically by site.js reviewDetails() and approveAndExportBundle().
   */
  checkApproveBundle(args) {
    return this.store.checkApproveBundle(args);
  }

  /**
   * Irreversible operation: lock, SHA-256 sign, and record an audit bundle receipt.
   */
  async approveAndExportBundle(args) {
    this.clearErrors();
    const res = await this.store.approveAndExportBundle(args);
    if (!res.ok) {
      return res;
    }
    this.render();
    return res;
  }

  // =========================================================================
  // DOM Event Handlers (manual UI shares the exact same operations above)
  // =========================================================================
  bindEvents() {
    const domainSelect = document.getElementById("domain-select");
    const configInput = document.getElementById("config-input");
    const airlockToggle = document.getElementById("airlock-toggle");
    const runBtn = document.getElementById("run-audit-btn");
    const stageAutoBtn = document.getElementById("stage-auto-btn");
    const copyBtn = document.getElementById("copy-hardened-btn");
    const sarifBtn = document.getElementById("export-sarif-btn");
    const mdBtn = document.getElementById("export-md-btn");
    const approveForm = document.getElementById("approve-form");
    const downloadBtn = document.getElementById("download-latest-btn");

    for (const presetId of RulesCatalog.presetIds()) {
      const btn = document.getElementById(`preset-${presetId}`);
      if (btn) {
        btn.addEventListener("click", () => {
          this.loadPreset(presetId);
        });
      }
    }

    for (const sev of ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]) {
      const btn = document.getElementById(`filter-${sev}`);
      if (btn) {
        btn.addEventListener("click", () => {
          this.severityFilter = sev;
          this.renderFindings();
        });
      }
    }

    if (domainSelect) {
      domainSelect.addEventListener("change", () => {
        this.store.setConfig({
          domain: domainSelect.value,
          rawConfig: configInput ? configInput.value : this.store.rawConfig,
          airlockEnabled: airlockToggle ? airlockToggle.checked : true,
        });
        this.render();
      });
    }

    if (airlockToggle) {
      airlockToggle.addEventListener("change", () => {
        this.store.setConfig({
          rawConfig: configInput ? configInput.value : this.store.rawConfig,
          airlockEnabled: airlockToggle.checked,
        });
        this.render();
      });
    }

    if (runBtn) {
      runBtn.addEventListener("click", () => {
        this.clearErrors();
        const res = this.store.setConfig({
          domain: domainSelect ? domainSelect.value : this.store.domain,
          rawConfig: configInput ? configInput.value : this.store.rawConfig,
          airlockEnabled: airlockToggle ? airlockToggle.checked : true,
        });
        this.render();
        if (!res.ok) {
          this.showError("audit-error", res.reason);
        }
      });
    }

    if (stageAutoBtn) {
      stageAutoBtn.addEventListener("click", () => {
        this.stageHardenedPatch({ label: "Deterministic auto-hardened patch" });
      });
    }

    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        if (!this.store.stagedPatch || !globalThis.navigator?.clipboard) return;
        try {
          await globalThis.navigator.clipboard.writeText(this.store.stagedPatch.config);
          copyBtn.textContent = "Copied!";
          setTimeout(() => { copyBtn.textContent = "Copy Patch"; }, 1600);
        } catch {
          // Clipboard may be unavailable in restricted contexts
        }
      });
    }

    if (sarifBtn) {
      sarifBtn.addEventListener("click", () => {
        const sarif = SecurityAuditor.toSarif(this.store.currentAudit);
        if (!sarif) return;
        this.triggerDownload(
          `leastpriv-${this.store.domain}.sarif.json`,
          JSON.stringify(sarif, null, 2),
          "application/sarif+json"
        );
      });
    }

    if (mdBtn) {
      mdBtn.addEventListener("click", () => {
        const md = SecurityAuditor.toMarkdownReport(this.store.currentAudit);
        if (!md) return;
        this.triggerDownload(
          `leastpriv-${this.store.domain}-report.md`,
          md,
          "text/markdown"
        );
      });
    }

    if (approveForm) {
      approveForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        this.clearErrors();
        const labelInput = document.getElementById("bundle-label");
        const reviewerInput = document.getElementById("reviewer-name");
        const res = await this.approveAndExportBundle({
          bundleLabel: labelInput ? labelInput.value : "",
          reviewerName: reviewerInput ? reviewerInput.value : "",
          expectedVersion: this.store.version,
        });
        if (!res.ok) {
          this.showError("approve-error", res.reason);
          if (res.field === "bundleLabel" && labelInput) labelInput.focus();
          else if (res.field === "reviewerName" && reviewerInput) reviewerInput.focus();
          return;
        }
        if (labelInput) labelInput.value = "";
        if (reviewerInput) reviewerInput.value = "";
      });
    }

    if (downloadBtn) {
      downloadBtn.addEventListener("click", () => {
        const receipt = this.store.latestReceipt;
        if (!receipt) return;
        this.triggerDownload(
          `${receipt.receiptId}-${receipt.bundleLabel.replace(/[^a-zA-Z0-9_-]+/g, "-")}.json`,
          JSON.stringify(receipt, null, 2),
          "application/json"
        );
      });
    }
  }

  triggerDownload(filename, content, mimeType) {
    if (typeof Blob === "undefined" || typeof URL === "undefined") return;
    const blob = new Blob([content], { type: mimeType });
    const href = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = href;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(href);
  }

  clearErrors() {
    for (const id of ["audit-error", "approve-error"]) {
      const el = document.getElementById(id);
      if (el) {
        el.textContent = "";
        el.hidden = true;
      }
    }
  }

  showError(id, message) {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = message;
      el.hidden = false;
    }
  }

  // =========================================================================
  // Safe DOM rendering (textContent + createElement only — zero innerHTML)
  // =========================================================================
  render() {
    const domainSelect = document.getElementById("domain-select");
    const configInput = document.getElementById("config-input");
    const airlockToggle = document.getElementById("airlock-toggle");
    const versionBadge = document.getElementById("workspace-version-badge");

    if (domainSelect) domainSelect.value = this.store.domain;
    if (configInput) configInput.value = this.store.rawConfig;
    if (airlockToggle) airlockToggle.checked = this.store.airlockEnabled;
    if (versionBadge) versionBadge.textContent = `Workspace v${this.store.version}`;

    for (const presetId of RulesCatalog.presetIds()) {
      const btn = document.getElementById(`preset-${presetId}`);
      if (btn) {
        btn.className = presetId === this.store.activePresetId ? "btn-chip active" : "btn-chip";
      }
    }

    this.renderMetrics();
    this.renderAirlock();
    this.renderFindings();
    this.renderDiff();
    this.renderReceipts();
  }

  renderMetrics() {
    const audit = this.store.currentAudit;
    const staged = this.store.stagedPatch;
    const riskEl = document.getElementById("metric-risk-score");
    const gradeEl = document.getElementById("metric-risk-grade");
    const stagedEl = document.getElementById("metric-staged-score");
    const deltaEl = document.getElementById("metric-staged-delta");
    const redactedEl = document.getElementById("metric-redacted");
    const modeEl = document.getElementById("metric-airlock-mode");

    if (audit) {
      if (riskEl) riskEl.textContent = `${audit.riskScore}/100`;
      if (gradeEl) gradeEl.textContent = audit.riskGrade;
      if (redactedEl) redactedEl.textContent = String(audit.totalRedacted);
    } else {
      if (riskEl) riskEl.textContent = "--";
      if (gradeEl) gradeEl.textContent = this.store.lastAuditError ? "Syntax Error" : "Empty";
      if (redactedEl) redactedEl.textContent = "0";
    }

    if (modeEl) modeEl.textContent = this.store.airlockEnabled ? "Airlock ON" : "Airlock OFF";

    if (staged && audit) {
      const delta = audit.riskScore - staged.audit.score;
      if (stagedEl) stagedEl.textContent = `${staged.audit.score}/100`;
      if (deltaEl) deltaEl.textContent = delta >= 0 ? `-${delta} pts (${staged.audit.findingCount} left)` : `+${Math.abs(delta)} pts`;
    } else {
      if (stagedEl) stagedEl.textContent = "--";
      if (deltaEl) deltaEl.textContent = "No patch staged";
    }
  }

  renderAirlock() {
    const audit = this.store.currentAudit;
    const badge = document.getElementById("airlock-badge");
    const summary = document.getElementById("airlock-summary");
    const list = document.getElementById("airlock-list");

    if (badge) {
      const verified = audit ? audit.airlockVerified !== false : true;
      badge.textContent = this.store.airlockEnabled
        ? (verified ? "Active · Verified" : "Active · Check Warning")
        : "Bypassed";
      badge.className = this.store.airlockEnabled && verified ? "badge badge-teal" : "badge badge-warn";
    }
    if (list) list.replaceChildren();

    if (!this.store.airlockEnabled) {
      if (summary) summary.textContent = "Airlock redaction is turned off. Sensitive identifiers will appear as-is in findings.";
      return;
    }
    if (!audit || audit.totalRedacted === 0) {
      if (summary) summary.textContent = "Airlock active. No account IDs, public IPs, emails, or plaintext secrets detected in current input.";
      return;
    }
    if (summary) {
      summary.textContent = `Airlock scrubbed ${audit.totalRedacted} sensitive occurrence(s) locally before agent tools can read this config:`;
    }
    if (list) {
      for (const entry of audit.localRedactionMap) {
        const li = document.createElement("li");
        li.textContent = `${entry.kind}: ${entry.maskedSource} -> ${entry.token} (x${entry.occurrences})`;
        list.append(li);
      }
    }
  }

  renderFindings() {
    const audit = this.store.currentAudit;
    const summaryEl = document.getElementById("findings-summary");
    const listEl = document.getElementById("findings-list");
    const formatBadge = document.getElementById("format-badge");
    const chainsBox = document.getElementById("attack-chains-box");
    const chainsCount = document.getElementById("attack-chains-count");
    const chainsList = document.getElementById("attack-chains-list");

    const setCount = (id, n) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(n);
    };

    for (const sev of ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]) {
      const btn = document.getElementById(`filter-${sev}`);
      if (btn) {
        const base = sev === "ALL" ? "sev-pill sev-filter" : `sev-pill sev-${sev.toLowerCase()} sev-filter`;
        btn.className = this.severityFilter === sev ? `${base} active` : base;
      }
    }

    if (listEl) listEl.replaceChildren();
    if (chainsList) chainsList.replaceChildren();

    if (!audit) {
      setCount("count-critical", 0);
      setCount("count-high", 0);
      setCount("count-medium", 0);
      setCount("count-low", 0);
      if (formatBadge) formatBadge.textContent = this.store.domain;
      if (chainsBox) chainsBox.hidden = true;
      if (summaryEl) summaryEl.textContent = this.store.lastAuditError || "Paste a configuration to audit.";
      return;
    }

    if (formatBadge) formatBadge.textContent = audit.detectedFormat || this.store.domain;

    const chains = audit.attackChains || [];
    if (chainsBox) chainsBox.hidden = chains.length === 0;
    if (chainsCount) chainsCount.textContent = String(chains.length);
    if (chainsList) {
      for (const c of chains) {
        const li = document.createElement("li");
        li.textContent = `[${c.severity}] ${c.id}: ${c.title} (${c.mitre}) — via ${c.matchedRules.join(", ")}`;
        chainsList.append(li);
      }
    }

    setCount("count-critical", audit.severityCounts.CRITICAL || 0);
    setCount("count-high", audit.severityCounts.HIGH || 0);
    setCount("count-medium", audit.severityCounts.MEDIUM || 0);
    setCount("count-low", audit.severityCounts.LOW || 0);

    const visibleFindings = this.severityFilter === "ALL"
      ? audit.findings
      : audit.findings.filter((f) => f.severity === this.severityFilter);

    if (summaryEl) {
      summaryEl.textContent = audit.findingCount === 0
        ? "Zero findings. Configuration meets all built-in least-privilege checks."
        : `Showing ${visibleFindings.length} of ${audit.findingCount} finding(s) in ${audit.detectedFormat}.`;
    }

    if (listEl) {
      if (visibleFindings.length === 0) {
        const li = document.createElement("li");
        li.className = "finding-item";
        li.textContent = audit.findingCount === 0
          ? "All deterministic CIS/OWASP least-privilege checks passed."
          : `No ${this.severityFilter} findings in current audit.`;
        listEl.append(li);
        return;
      }
      for (const f of visibleFindings) {
        const li = document.createElement("li");
        li.className = "finding-item";

        const top = document.createElement("div");
        top.className = "finding-top";

        const sev = document.createElement("span");
        sev.className = `sev-pill sev-${f.severity.toLowerCase()}`;
        sev.textContent = f.severity;

        const id = document.createElement("span");
        id.className = "finding-id";
        id.textContent = f.ruleId;

        const title = document.createElement("span");
        title.className = "finding-title";
        title.textContent = f.title;

        top.append(sev, id, title);

        const meta = document.createElement("div");
        meta.className = "finding-meta";
        meta.textContent = `Line ${f.line} · ${f.cisRef} · Evidence: ${f.evidence}`;

        const fix = document.createElement("p");
        fix.className = "finding-fix";
        fix.textContent = `Fix: ${f.remediation}`;

        li.append(top, meta, fix);
        listEl.append(li);
      }
    }
  }

  renderDiff() {
    const staged = this.store.stagedPatch;
    const labelEl = document.getElementById("staged-patch-label");
    const viewer = document.getElementById("diff-viewer");

    if (labelEl) {
      labelEl.textContent = staged ? staged.label : "None";
    }
    if (!viewer) return;
    viewer.replaceChildren();

    if (!staged) {
      viewer.textContent = "No hardened patch staged yet.";
      return;
    }

    for (const line of staged.diffLines) {
      const span = document.createElement("span");
      const prefix = line.type === "add" ? "+ " : line.type === "del" ? "- " : "  ";
      span.className = `diff-line-${line.type}`;
      span.textContent = `${prefix}${line.text}\n`;
      viewer.append(span);
    }
  }

  renderReceipts() {
    const countEl = document.getElementById("receipt-count");
    const listEl = document.getElementById("receipts-list");
    const dlBtn = document.getElementById("download-latest-btn");

    if (countEl) countEl.textContent = String(this.store.receipts.length);
    if (dlBtn) dlBtn.disabled = !this.store.latestReceipt;
    if (!listEl) return;
    listEl.replaceChildren();

    if (this.store.receipts.length === 0) {
      const li = document.createElement("li");
      li.className = "receipt-item";
      li.textContent = "No audit bundles finalized yet.";
      listEl.append(li);
      return;
    }

    for (const r of this.store.receipts) {
      const li = document.createElement("li");
      li.className = "receipt-item";

      const head = document.createElement("strong");
      head.textContent = `${r.receiptId} · ${r.bundleLabel} (${r.domain.toUpperCase()}) — Risk ${r.beforeScore} -> ${r.afterScore} (${r.findingsFixed} fixed) · Reviewer: ${r.reviewerName}`;

      const hash = document.createElement("div");
      hash.className = "receipt-hash";
      hash.textContent = `SHA-256: ${r.sha256}`;

      li.append(head, hash);
      listEl.append(li);
    }
  }
}

export class App {
  static page = new WorkbenchPage();
}
