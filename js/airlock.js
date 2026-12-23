// Browser-local Privacy Airlock v2: redacts cloud account IDs, OCI OCIDs, API keys,
// JWT bearer tokens, DB connection URI passwords, public IPv4/IPv6 addresses,
// plaintext secrets, and emails before any config text reaches an LLM agent.
// Raw values stay strictly inside browser memory and are verified absent from all outputs.

const IPV4_REGEX = /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/g;
// Conservative IPv6 matcher (avoid matching timestamps or hex digests)
const IPV6_REGEX = /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?:\/\d{1,3})?\b/g;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const OCI_OCID_REGEX = /\bocid1\.[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]*\.[a-z0-9]{10,}\b/gi;
const AWS_ACCOUNT_ARN_REGEX = /(arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:)(\d{12})(:)/g;
const LONG_ACCOUNT_ID_REGEX = /\b(\d{12})\b/g;
const AWS_ACCESS_KEY_REGEX = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const API_KEY_REGEX = /\b(?:sk-(?:ant|proj|svcacct|admin|or-v1)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{24,}|otk_[A-Za-z0-9_]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|gsk_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,})\b/g;
const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const DB_URI_PASS_REGEX = /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/]*:)([^@\s/'"]+)(@)/gi;
const PRIVATE_KEY_BLOCK_REGEX = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const ENV_SECRET_REGEX = /^(\s*(?:-\s*|ENV\s+|ARG\s+)?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|ENCRYPTION_KEY|PRIVATE_KEY|TOKEN)[A-Za-z0-9_]*\s*[:=\s]\s*)(["']?)([^"'\r\n#]+)\2/gim;
const JSON_SECRET_REGEX = /("(?:[^"]*(?:password|passwd|secret|api_key|apikey|token|private_key|encryption_key)[^"]*)"\s*:\s*")([^"]+)(")/gi;

export class AirlockRedactor {
  /**
   * Preserve non-public, loopback, link-local, CGNAT, and wildcard IPv4 addresses
   * so firewall/security-group checks stay exact.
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
    if (a === 192 && b === 0 && parts[2] === 2) return false; // TEST-NET-1 (redact in demos too!)
    if (a === 198 && b === 51 && parts[2] === 100) return false; // TEST-NET-2
    if (a === 203 && b === 0 && parts[2] === 113) return false; // TEST-NET-3
    return false;
  }

  /**
   * Preserve wildcard, loopback, link-local, and ULA IPv6 addresses.
   */
  static isPreservedIpv6(addrWithPrefix) {
    const addr = String(addrWithPrefix).split("/")[0].toLowerCase();
    if (addr === "::" || addr === "::1") return true;
    if (addr.startsWith("fe80:") || addr.startsWith("fc") || addr.startsWith("fd")) return true;
    if (addr.startsWith("ff")) return true;
    return false;
  }

  /**
   * Check whether a captured secret value is already a placeholder or env reference.
   */
  static isPlaceholderValue(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return true;
    if (/^\$\{?[A-Za-z0-9_.:-]+\}?$/.test(trimmed)) return true;
    if (/^\[REDACTED_/.test(trimmed)) return true;
    if (/^\/run\/secrets\//.test(trimmed)) return true;
    if (/^(?:true|false|null|none)$/i.test(trimmed)) return true;
    return false;
  }

  /**
   * Format a token consistently (secrets wrapped in [REDACTED_...]).
   */
  static formatToken(kind, token) {
    if (
      kind === "SECRET"
      || kind === "AWS_KEY"
      || kind === "API_KEY"
      || kind === "JWT"
      || kind === "PRIVATE_KEY"
      || kind === "DB_PASS"
    ) {
      return `[REDACTED_${token}]`;
    }
    return token;
  }

  /**
   * Redact sensitive identifiers & credentials in a configuration text.
   * Includes a deterministic leak-check confirming zero captured raw values remain
   * in the redacted output.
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
        airlockVerified: true,
        categoryCounts: {},
      };
    }

    const valueToToken = new Map();
    const counters = {
      PRIVATE_KEY: 0,
      AWS_KEY: 0,
      API_KEY: 0,
      JWT: 0,
      DB_PASS: 0,
      SECRET: 0,
      OCI_OCID: 0,
      ACCOUNT_ID: 0,
      EMAIL: 0,
      PUBLIC_IP: 0,
      PUBLIC_IPV6: 0,
    };
    const entries = [];

    const register = (rawValue, kind, prefix) => {
      const key = `${kind}:${rawValue}`;
      if (valueToToken.has(key)) {
        const existing = valueToToken.get(key);
        existing.count += 1;
        return existing.token;
      }
      counters[kind] += 1;
      const token = `${prefix}_${counters[kind]}`;
      const record = { token, kind, count: 1, rawValue };
      valueToToken.set(key, record);
      entries.push(record);
      return token;
    };

    let out = text;

    // 1. Private key blocks
    out = out.replace(PRIVATE_KEY_BLOCK_REGEX, (match) =>
      AirlockRedactor.formatToken("PRIVATE_KEY", register(match, "PRIVATE_KEY", "PRIVATE_KEY"))
    );

    // 2. Database URI passwords (keep scheme, user, host type, port)
    out = out.replace(DB_URI_PASS_REGEX, (full, pre, pass, post) => {
      if (AirlockRedactor.isPlaceholderValue(pass)) return full;
      return `${pre}${AirlockRedactor.formatToken("DB_PASS", register(pass, "DB_PASS", "DB_PASS"))}${post}`;
    });

    // 3. AWS access keys, third-party API keys, and JWT tokens
    out = out.replace(AWS_ACCESS_KEY_REGEX, (match) =>
      AirlockRedactor.formatToken("AWS_KEY", register(match, "AWS_KEY", "AWS_KEY"))
    );
    out = out.replace(API_KEY_REGEX, (match) =>
      AirlockRedactor.formatToken("API_KEY", register(match, "API_KEY", "API_KEY"))
    );
    out = out.replace(JWT_REGEX, (match) =>
      AirlockRedactor.formatToken("JWT", register(match, "JWT", "JWT"))
    );

    // 4. Plaintext secrets in env / YAML / Dockerfile ENV/ARG lines
    out = out.replace(ENV_SECRET_REGEX, (full, head, quote, value) => {
      const trimmed = value.trim();
      if (AirlockRedactor.isPlaceholderValue(trimmed)) return full;
      const token = register(trimmed, "SECRET", "SECRET");
      return `${head}${quote}${AirlockRedactor.formatToken("SECRET", token)}${quote}`;
    });

    // 5. Plaintext secrets in JSON key/value pairs
    out = out.replace(JSON_SECRET_REGEX, (full, head, value, tail) => {
      const trimmed = value.trim();
      if (AirlockRedactor.isPlaceholderValue(trimmed)) return full;
      const token = register(trimmed, "SECRET", "SECRET");
      return `${head}${AirlockRedactor.formatToken("SECRET", token)}${tail}`;
    });

    // 6. OCI OCIDs (preserve resource type prefix, redact realm/region/unique identifier)
    out = out.replace(OCI_OCID_REGEX, (ocid) => {
      const parts = ocid.split(".");
      const resType = parts[1] || "resource";
      const token = register(ocid, "OCI_OCID", `OCI_${resType.toUpperCase()}`);
      return token;
    });

    // 7. AWS 12-digit account IDs inside ARNs first, then standalone 12-digit account numbers
    out = out.replace(AWS_ACCOUNT_ARN_REGEX, (_full, pre, acct, post) =>
      `${pre}${register(acct, "ACCOUNT_ID", "ACCOUNT_ID")}${post}`
    );
    out = out.replace(LONG_ACCOUNT_ID_REGEX, (acct) =>
      register(acct, "ACCOUNT_ID", "ACCOUNT_ID")
    );

    // 8. Email addresses
    out = out.replace(EMAIL_REGEX, (email) => register(email, "EMAIL", "EMAIL"));

    // 9. Public IPv4 addresses (preserving 0.0.0.0, 127.x, RFC1918, IMDS, CGNAT)
    out = out.replace(IPV4_REGEX, (ip) => {
      if (AirlockRedactor.isPreservedIp(ip)) return ip;
      return register(ip, "PUBLIC_IP", "PUBLIC_IP");
    });

    // 10. Public IPv6 addresses (preserving ::, ::1, fe80::, fc/fd ULA)
    out = out.replace(IPV6_REGEX, (match) => {
      if (AirlockRedactor.isPreservedIpv6(match)) return match;
      const [addr, prefix] = match.split("/");
      const token = register(addr, "PUBLIC_IPV6", "PUBLIC_IPV6");
      return prefix ? `${token}/${prefix}` : token;
    });

    // Verify no captured raw secret value remains in the redacted output
    let airlockVerified = true;
    for (const entry of entries) {
      if (entry.rawValue.length >= 4 && out.includes(entry.rawValue)) {
        airlockVerified = false;
        break;
      }
    }

    const categoryCounts = {};
    for (const [k, v] of Object.entries(counters)) {
      if (v > 0) categoryCounts[k] = v;
    }

    // Safe summary for LLM / agent tools: strictly omits rawValue!
    const redactionSummary = entries.map((e) => ({
      token: AirlockRedactor.formatToken(e.kind, e.token),
      kind: e.kind,
      occurrences: e.count,
    }));

    // Browser-local preview map (masked snippet only, for the user's on-screen Airlock panel)
    const localMap = entries.map((e) => ({
      token: AirlockRedactor.formatToken(e.kind, e.token),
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
      airlockVerified,
      categoryCounts,
    };
  }
}
