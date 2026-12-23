# LeastPriv Desk

**Browser-local Cloud IAM, Docker Compose, and Firewall security hardening workbench** built for the [Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/) (Worldwide Agentic Web MVP Spec Profile 0.3).

## What It Does (v0.2.0)
- **Zero-Key Multi-Format Auditor:** Evaluates **37 built-in CIS/OWASP least-privilege rules** + **5 composite MITRE ATT&CK attack-chain checks** across:
  - **IAM:** AWS IAM Policy JSON & **OCI IAM policy statements**
  - **Containers:** Docker Compose YAML & **Dockerfiles**
  - **Firewalls:** Simple SG JSON, **AWS EC2 `IpPermissions` JSON**, **OCI VCN Security List JSON**, and UFW/iptables text
- **Browser-Local Privacy Airlock v2:** Scrubs AWS 12-digit Account IDs, **OCI OCIDs**, API/JWT keys, **DB connection URI passwords**, public IPv4/IPv6 (preserving `0.0.0.0/0`, `::/0`, `127.0.0.1`, RFC1918), emails, and plaintext secrets — with an automatic **leak-check verification** confirming zero raw values remain in redacted outputs.
- **Native Patch & Industry Exports:** Preserves native AWS/OCI/Compose/Dockerfile output formats on auto-hardening, plus one-click **SARIF 2.1.0** (GitHub Code Scanning) and **Markdown** audit report export.
- **Severity Filtering & Cross-Domain Correlation:** Filter findings by `ALL`/`CRIT`/`HIGH`/`MED`/`LOW` and inspect chained exploit paths.
- **2-Agent Permission Split (Neuro SAN JSON):**
  - `leastpriv_advisor` (front agent): reads Airlock-redacted workspace state, runs stateless snippet audits, looks up CIS/OWASP rules, loads vulnerable presets, and stages hardened patch diffs.
  - `patch_release_guard` (specialist): isolated permission boundary for the irreversible `approve_and_export_bundle` action (checks `expectedVersion` and critical-regression guard, opens an explicit confirmation dialog, signs a Web Crypto SHA-256 audit receipt, and stores the full receipt digest privately in `sly_data`).
- **Cross-Site Peer Interoperability:** Exposes stateless read-only `audit_snippet` and `lookup_rule` actions via `bridge/bridge-actions.js` (`callerOrigins: ["*"]`) so other Open Agentic Websites can audit cloud/container configs across origins.

## What It Does Not Do
- Does **not** connect to live AWS, OCI, Azure, GCP, or Docker daemon APIs.
- Does **not** run active port scans or penetration tests against remote hosts.
- Does **not** provide formal legal compliance certification.
- **Privacy note:** Deterministic checks stay 100% inside your browser. When you use the optional AI assistant, your chat messages and the *Airlock-redacted* audit data read by the assistant are sent to the LLM provider you select in **⚙ AI model settings**.

## Run Locally (Node.js 22+)

From `/home/ubuntu/things/20261223_open_agentic_web/`:

```bash
node ref-agentic-web/skills/agentify-website/scripts/serve_site.mjs leastpriv-desk --port 8080
```

Open `http://127.0.0.1:8080/`.
- To try the optional AI assistant with your own key (e.g. Mozilla Otari, OpenRouter, OpenAI, or Gemini), expand **⚙ AI model settings**, use a key with a low spending limit, and click **Save and start**.
- When finished testing on `localhost` / `127.0.0.1`, click **Delete setup** under **Advanced settings (optional)** and close the tab.

## Verify & Test

```bash
# 1. Validate HOCON -> .network.json and manifest parity
node ref-agentic-web/skills/agentify-website/scripts/build_network.mjs \
  leastpriv-desk/leastpriv_desk.hocon \
  --manifest leastpriv-desk/agent-manifest.json --check

# 2. Run unit + scripted-model integration tests
node --test "leastpriv-desk/tests/*.test.mjs"

# 3. Verify peer caller discovery (while serve_site.mjs runs on 8080)
node ref-agentic-web/skills/agentify-website/scripts/check_partner.mjs \
  http://127.0.0.1:8080/leastpriv_desk

# 4. Run the official Stage 1 conformance checker
node ref-agentic-web/conformance/check_site.mjs \
  http://127.0.0.1:8080/ --local-site
```

## Public Network & Hosting

- **Live URL (GitHub Pages):** `https://uphcu.github.io/leastpriv-desk/`
- **Network URL:** `https://uphcu.github.io/leastpriv-desk/leastpriv_desk`
- **Peer callers:** receive the stateless read-only actions `audit_snippet` and `lookup_rule` through `bridge/action-bridge.html`.
- **GitHub Pages note:** `.nojekyll` is included so `.well-known/nsdeploy.json` and `.well-known/nsdeploy-agent.json` are served directly with `Access-Control-Allow-Origin: *`.
- **Cloudflare Pages / Netlify headers:** Included in `_headers` (`Access-Control-Allow-Origin: *` on public agent files, plus the strict CSP on `runtime/sandbox-worker.js`).

## Branching & Iteration Workflow
- `main`: deployed stable branch (`v0.1.0` baseline MVP)
- `feat/*`: incremental upgrades merged via Pull Request after GitHub Actions CI (`node --test "tests/*.test.mjs"`) and `check_site.mjs` pass
- Planned iterations:
  1. `feat/deep-parsers-and-rules` — real AWS IAM/OCI Policy/AWS SG/UFW/Dockerfile/Terraform HCL parsers, attack-path correlation (e.g., IAM + Docker + FW chaining), and expanded CIS rules
  2. `feat/ui-ux-polish` — side-by-side diff, severity filtering, interactive rule explorer, attack-graph SVG visualization, and dark/light polish
  3. `feat/peer-interop-companion` — second-origin companion Open Agentic Website (e.g. `Hardening Blueprint Peer` or `Attack Surface Verifier`) proving real cross-origin consent-gated interop
  4. `feat/otari-live-e2e` — live Mozilla Otari verification, full Stage 1 `check_site.mjs` PASS on HTTPS, official `agentic_websites.md` PR, and 2-minute demo video

## Files
- `index.html`, `styles.css`, `favicon.svg` — zero-key workbench UI + embedded assistant mount
- `js/rules-catalog.js` — 24 CIS/OWASP rules + 4 vulnerable presets
- `js/airlock.js` — browser-local secret & identifier redactor
- `js/auditor.js` — IAM, Docker Compose, and Firewall deterministic auditor + auto-hardener + diff engine
- `js/workspace-store.js` — versioned workspace state + Web Crypto SHA-256 receipt signing
- `js/app.js` — page controller exporting `App.page`
- `site.js`, `site-actions.js` — runtime boot, custom confirmation dialog, and local website actions
- `leastpriv_desk.hocon`, `leastpriv_desk.network.json`, `agent-manifest.json`, `links.json`, `agent-mcp.json`, `.well-known/` — Open Agentic Web MVP 0.3 bundle
- `bridge/` — cross-origin `action-bridge.html`, `agent-manifest.json`, and stateless `bridge-actions.js`
- `runtime/` — unmodified official Open Agentic Web browser runtime
- `tests/` — deterministic unit & scripted-model integration test suites
