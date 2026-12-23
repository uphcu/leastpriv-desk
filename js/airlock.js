// Browser-local Privacy Airlock: redacts cloud account IDs, public IPs, credentials,
// and email addresses before any config text reaches an LLM agent.
// Raw values stay strictly inside the local browser memory vault and are never returned
// in agent-facing summaries.

const IPV4_REGEX = /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/g;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const AWS_ACCOUNT_ARN_REGEX = /(arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:)(\d{12})(:)/g;
const LONG_ACCOUNT_ID_REGEX = /\b(\d{12})\b/g;
const AWS_ACCESS_KEY_REGEX = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g;
const PRIVATE_KEY_BLOCK_REGEX = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const ENV_SECRET_REGEX = /^(\s*(?:-\s*)?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|TOKEN|ENCRYPTION_KEY|PRIVATE_KEY)[A-Za-z0-9_]*\s*[:=]\s*)(["']?)([^"'\r\n#]+)\2/gim;
const JSON_SECRET_REGEX = /("(?:[^"]*(?:password|secret|api_key|apikey|token|private_key|encryption_key)[^"]*)"\s*:\s*")([^"]+)(")/gi;

export class AirlockRedactor {
  /**
   * Returns true if an IPv4 address is a non-public, loopback, link-local, or
   * security-wildcard address that must stay visible for firewall/port analysis.
   */
  static isPreservedIp(ip) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some(Number.isNaN)) {
      return true;
    }
    const [a, b] = parts;
    if (ip === "0.0.0.0" || ip === "255.255.255.255") return true;
    if (a === 127) return true; // loopback
    if (a === 10) return true; // RFC1918
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 169 && b === 254) return true; // link-local / IMDS
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
    return false;
  }

  /**
   * Redact sensitive identifiers & credentials in a configuration text.
   * Returns both the redacted string and a safe summary (zero raw values exposed).
   *
   * :param rawText: Raw configuration text entered by the user.
   * :param options: Optional { enabled: boolean }.
   * :return: { enabled, redactedText, redactionSummary, totalRedacted, localMap }
   */
  static redact(rawText, options = {}) {
    const enabled = options.enabled !== false;
    const text = String(rawText ?? "");
    if (!enabled) {
      return {
        enabled: false,
        redactedText: text,
        redactionSummary: [],
        totalRedacted: 0,
        localMap: [],
      };
    }

    const valueToToken = new Map();
    const counters = {
      SECRET: 0,
      AWS_KEY: 0,
      PRIVATE_KEY: 0,
      ACCOUNT_ID: 0,
      PUBLIC_IP: 0,
      EMAIL: 0,
    };
    const entries = []; // { token, kind, count, rawPreview }

    const register = (rawValue, kind, prefix) => {
      const key = `${kind}:${rawValue}`;
      if (valueToToken.has(key)) {
        const existing = valueToToken.get(key);
        existing.count += 1;
        return existing.token;
      }
      counters[kind] += 1;
      const token = `${prefix}_${counters[kind]}`;
      const record = {
        token,
        kind,
        count: 1,
        rawValue,
      };
      valueToToken.set(key, record);
      entries.push(record);
      return token;
    };

    let out = text;

    // 1. Private key blocks
    out = out.replace(PRIVATE_KEY_BLOCK_REGEX, (match) => `[REDACTED_${register(match, "PRIVATE_KEY", "PRIVATE_KEY")}]`);

    // 2. AWS-style access key IDs
    out = out.replace(AWS_ACCESS_KEY_REGEX, (match) => `[REDACTED_${register(match, "AWS_KEY", "AWS_KEY")}]`);

    // 3. Plaintext secrets in env / YAML lines (skip already-redacted or env-var refs like ${VAR})
    out = out.replace(ENV_SECRET_REGEX, (full, head, quote, value) => {
      const trimmed = value.trim();
      if (!trimmed || /^\$\{?[A-Za-z0-9_]+\}?$/.test(trimmed) || /^\[REDACTED_/.test(trimmed)) {
        return full;
      }
      const token = register(trimmed, "SECRET", "SECRET");
      return `${head}${quote}[REDACTED_${token}]${quote}`;
    });

    // 4. Plaintext secrets in JSON key/value pairs
    out = out.replace(JSON_SECRET_REGEX, (full, head, value, tail) => {
      const trimmed = value.trim();
      if (!trimmed || /^\$\{?[A-Za-z0-9_]+\}?$/.test(trimmed) || /^\[REDACTED_/.test(trimmed)) {
        return full;
      }
      const token = register(trimmed, "SECRET", "SECRET");
      return `${head}[REDACTED_${token}]${tail}`;
    });

    // 5. AWS 12-digit account IDs inside ARNs first, then standalone 12-digit account numbers
    out = out.replace(AWS_ACCOUNT_ARN_REGEX, (_full, pre, acct, post) => {
      const token = register(acct, "ACCOUNT_ID", "ACCOUNT_ID");
      return `${pre}${token}${post}`;
    });
    out = out.replace(LONG_ACCOUNT_ID_REGEX, (acct) => {
      const token = register(acct, "ACCOUNT_ID", "ACCOUNT_ID");
      return token;
    });

    // 6. Email addresses
    out = out.replace(EMAIL_REGEX, (email) => register(email, "EMAIL", "EMAIL"));

    // 7. Public IPv4 addresses (preserving 0.0.0.0, 127.x, RFC1918 for accurate firewall rules)
    out = out.replace(IPV4_REGEX, (ip) => {
      if (AirlockRedactor.isPreservedIp(ip)) {
        return ip;
      }
      return register(ip, "PUBLIC_IP", "PUBLIC_IP");
    });

    // Safe summary for LLM / agent tools: strictly omits rawValue!
    const redactionSummary = entries.map((e) => ({
      token: e.kind === "SECRET" || e.kind === "AWS_KEY" || e.kind === "PRIVATE_KEY"
        ? `[REDACTED_${e.token}]`
        : e.token,
      kind: e.kind,
      occurrences: e.count,
    }));

    // Browser-local preview map (masked snippet only, for the user's on-screen Airlock panel)
    const localMap = entries.map((e) => ({
      token: e.kind === "SECRET" || e.kind === "AWS_KEY" || e.kind === "PRIVATE_KEY"
        ? `[REDACTED_${e.token}]`
        : e.token,
      kind: e.kind,
      occurrences: e.count,
      maskedSource: e.rawValue.length <= 4
        ? "****"
        : `${e.rawValue.slice(0, 3)}…${e.rawValue.slice(-2)}`,
    }));

    const totalRedacted = entries.reduce((sum, e) => sum + e.count, 0);

    return {
      enabled: true,
      redactedText: out,
      redactionSummary,
      totalRedacted,
      localMap,
    };
  }
}
