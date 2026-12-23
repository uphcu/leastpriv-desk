// Registers LeastPriv Desk's local website actions with the Open Agentic Web browser runtime.
// Imports ./js/app.js by the exact same URL as index.html so the manual UI and AI agents
// share one single workspace state and one set of deterministic security rules.

import { App } from "./js/app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getWorkspaceStateAction());
    actions.register(SiteActions.auditSnippetAction());
    actions.register(SiteActions.lookupRuleAction());
    actions.register(SiteActions.loadPresetAction());
    actions.register(SiteActions.stageHardenedPatchAction());
    actions.register(SiteActions.approveAndExportBundleAction());
  }

  static getWorkspaceStateAction() {
    return {
      name: "get_workspace_state",
      description: "Read the current workspace state, Airlock redaction summary, deterministic findings, risk score, staged patch, latest receipt, version, and page scope facts. Never exposes raw unredacted secrets. Call it before answering about the current workspace, and again in each turn that needs the latest version.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static auditSnippetAction() {
    return {
      name: "audit_snippet",
      description: "Run a read-only Airlock v2 redaction and deterministic CIS/OWASP audit on AWS IAM JSON, OCI IAM policy text, Docker Compose YAML, Dockerfile, AWS EC2 IpPermissions, OCI VCN Security List, or UFW/iptables rules without changing the page. Returns detectedFormat, risk score, findings, attackChains, airlockVerified, and hardened config.",
      effect: "read",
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
      execute: (args) => App.page.auditSnippet(args),
    };
  }

  static lookupRuleAction() {
    return {
      name: "lookup_rule",
      description: "Look up built-in CIS/OWASP hardening rules by rule ID (such as IAM-004, IAM-009, DOC-002, DOC-015, FW-002, FW-010), domain (iam, docker, firewall), severity, or keyword. Changes nothing on the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: {
            type: "string",
            maxLength: 80,
            description: "Rule ID, domain, severity, or keyword. Omit to list all 37 rules.",
          },
        },
      },
      execute: (args) => App.page.lookupRule(args),
    };
  }

  static loadPresetAction() {
    return {
      name: "load_preset",
      description: "Call it only when the visitor asks, with a presetId from website_get_workspace_state. Loads a built-in vulnerable IAM, Docker Compose, or Firewall demo preset into the workbench, runs the Airlock audit, and stages its auto-hardened patch. Returns the updated summary and new version.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["presetId"],
        properties: {
          presetId: {
            type: "string",
            enum: App.page.presetIds(),
            description: "Preset ID from website_get_workspace_state.",
          },
        },
      },
      execute: (args) => App.page.loadPreset(args.presetId),
    };
  }

  static stageHardenedPatchAction() {
    return {
      name: "stage_hardened_patch",
      description: "Call it only when the visitor asks to stage or update a hardened patch in the preview diff panel. Re-audits the candidate config deterministically with Airlock enabled and updates the staged diff without committing a receipt. Omit patchConfig to stage the deterministic auto-hardened candidate.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          label: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Short label describing the staged patch.",
          },
          patchConfig: {
            type: "string",
            maxLength: 24000,
            description: "Optional custom hardened configuration text; omit to use the deterministic auto-hardened config.",
          },
        },
      },
      execute: (args) => App.page.stageHardenedPatch(args),
    };
  }

  static approveAndExportBundleAction() {
    return {
      name: "approve_and_export_bundle",
      description: "Finalize and SHA-256 sign an audit receipt for the currently staged hardened patch. First ask the visitor for bundleLabel and reviewerName if missing. In the turn you call it, first call website_get_workspace_state and wait for its result: this needs the current version as expectedVersion, and results from earlier turns are not kept. The browser asks the visitor to confirm before signing. Refuses stale expectedVersion or patches that increase CRITICAL findings. Stores the full digest privately in sly_data.",
      effect: "irreversible",
      slyData: {
        writes: ["audit_receipt_digest"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["bundleLabel", "reviewerName", "expectedVersion"],
        properties: {
          bundleLabel: {
            type: "string",
            minLength: 1,
            maxLength: 64,
            description: "Name for the signed audit bundle given by the visitor.",
          },
          reviewerName: {
            type: "string",
            minLength: 1,
            maxLength: 64,
            description: "Reviewer name for the audit receipt given by the visitor.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Latest workspace version from website_get_workspace_state in this turn.",
          },
        },
      },
      execute: (args) => App.page.approveAndExportBundle(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
