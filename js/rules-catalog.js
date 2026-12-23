// Deterministic CIS / OWASP Cloud, Container, and Firewall hardening rulebook and presets.
// Zero browser-DOM dependencies so both the main page and bridge/bridge-actions.js share it.

export const DOMAINS = ["iam", "docker", "firewall"];

export const DOMAIN_LABELS = {
  iam: "Cloud IAM Policy (JSON)",
  docker: "Docker Compose (YAML)",
  firewall: "Firewall / Security Group",
};

export const SEVERITY_WEIGHTS = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
  LOW: 3,
};

export const RULES = [
  // --- IAM Policy Rules ---
  {
    id: "IAM-001",
    domain: "iam",
    severity: "CRITICAL",
    title: "Full wildcard action (Action: \"*\")",
    cisRef: "CIS AWS 1.16 / OWASP Cloud-IAM-01",
    rationale: "Granting '*' allows every API action across all cloud services, giving full administrative takeover if credentials leak.",
    remediation: "Replace '*' with explicit least-privilege service actions (for example s3:GetObject, s3:PutObject) scoped to the workload.",
  },
  {
    id: "IAM-002",
    domain: "iam",
    severity: "HIGH",
    title: "Service-wide wildcard action (e.g. iam:*, s3:*, ec2:*)",
    cisRef: "CIS AWS 1.16 / AWS IAM Best Practices",
    rationale: "Service wildcards grant destructive and administrative actions (such as deleting buckets, modifying policies, or spinning up instances) alongside normal reads.",
    remediation: "Enumerate only the specific read or write actions required by the application.",
  },
  {
    id: "IAM-003",
    domain: "iam",
    severity: "HIGH",
    title: "Wildcard resource (Resource: \"*\") on mutating or sensitive actions",
    cisRef: "CIS AWS 1.16 / Least Privilege",
    rationale: "Allowing write, delete, or administrative actions against '*' widens the blast radius to every resource in the account.",
    remediation: "Restrict Resource to exact ARN prefixes (for example arn:aws:s3:::app-bucket/prefix/*).",
  },
  {
    id: "IAM-004",
    domain: "iam",
    severity: "CRITICAL",
    title: "Unrestricted iam:PassRole privilege escalation path",
    cisRef: "MITRE ATT&CK T1098 / Cloud PrivEsc",
    rationale: "Unrestricted iam:PassRole on '*' lets an attacker attach an admin role to a compute service (EC2, Lambda, ECS) and escalate privileges.",
    remediation: "Scope iam:PassRole to specific target role ARNs and add an iam:PassedToService Condition key.",
  },
  {
    id: "IAM-005",
    domain: "iam",
    severity: "CRITICAL",
    title: "Public Principal (\"*\") without restricting Condition",
    cisRef: "CIS AWS 2.1.5 / Resource Policy Hardening",
    rationale: "A resource policy allowing Principal '*' with no Condition opens the resource to any anonymous or external AWS identity on the internet.",
    remediation: "Restrict Principal to specific account/role ARNs or enforce aws:PrincipalOrgID / aws:SourceArn conditions.",
  },
  {
    id: "IAM-006",
    domain: "iam",
    severity: "HIGH",
    title: "Allow statement uses NotAction",
    cisRef: "AWS IAM Policy Evaluation Hardening",
    rationale: "Combining Effect: Allow with NotAction implicitly grants every current and future cloud action except the excluded list.",
    remediation: "Rewrite the statement with an explicit Action allow-list and use separate Deny statements for exclusions.",
  },
  {
    id: "IAM-007",
    domain: "iam",
    severity: "MEDIUM",
    title: "Sensitive IAM or STS statement lacks Condition guardrail",
    cisRef: "CIS AWS 1.10 / Zero-Trust IAM",
    rationale: "Privileged IAM or AssumeRole statements without MFA, SourceIp, or ExternalId conditions are vulnerable to stolen-token replay.",
    remediation: "Require aws:MultiFactorAuthPresent: true, aws:SourceIp, or sts:ExternalId in the Condition block.",
  },
  {
    id: "IAM-008",
    domain: "iam",
    severity: "HIGH",
    title: "Broad secret or KMS decryption across wildcard resources",
    cisRef: "OWASP Secrets Management / CIS AWS 3.x",
    rationale: "Allowing secretsmanager:GetSecretValue, ssm:GetParameter*, or kms:Decrypt on '*' lets a compromised app read unrelated production secrets.",
    remediation: "Pin Resource ARNs to the single secret or KMS key owned by this workload.",
  },

  // --- Docker Compose Rules ---
  {
    id: "DOC-001",
    domain: "docker",
    severity: "CRITICAL",
    title: "Privileged container mode enabled (privileged: true)",
    cisRef: "CIS Docker Benchmark 5.4",
    rationale: "Privileged mode disables container isolation and grants access to all host devices, making container escape trivial.",
    remediation: "Remove privileged: true and drop all capabilities (cap_drop: [ALL]), adding back only the minimal capability required.",
  },
  {
    id: "DOC-002",
    domain: "docker",
    severity: "CRITICAL",
    title: "Host Docker socket mounted (/var/run/docker.sock)",
    cisRef: "CIS Docker Benchmark 5.31",
    rationale: "Mounting docker.sock gives the container root-equivalent control over the host by allowing it to spawn privileged host-mounted containers.",
    remediation: "Remove the /var/run/docker.sock bind mount or place a read-only, least-privilege socket proxy in front of it.",
  },
  {
    id: "DOC-003",
    domain: "docker",
    severity: "HIGH",
    title: "Host namespace sharing (network_mode / pid / ipc: host)",
    cisRef: "CIS Docker Benchmark 5.9, 5.15, 5.16",
    rationale: "Sharing host network, PID, or IPC namespaces exposes host processes, loopback services, and firewall bypasses to the container.",
    remediation: "Use an isolated bridge network and explicit localhost port mappings instead of host namespace sharing.",
  },
  {
    id: "DOC-004",
    domain: "docker",
    severity: "HIGH",
    title: "Dangerous Linux capability granted in cap_add",
    cisRef: "CIS Docker Benchmark 5.3",
    rationale: "Capabilities such as ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or DAC_OVERRIDE enable kernel/host manipulation and breakout paths.",
    remediation: "Use cap_drop: [ALL] and remove broad capabilities unless strictly justified and isolated.",
  },
  {
    id: "DOC-005",
    domain: "docker",
    severity: "CRITICAL",
    title: "Plaintext secret or credential in environment variables",
    cisRef: "OWASP Docker Security / CWE-798",
    rationale: "Hardcoded passwords, tokens, or API keys in docker-compose.yml leak into git history, docker inspect output, and container logs.",
    remediation: "Move secrets into Docker secrets (/run/secrets/...) or an untracked runtime secret manager referenced outside the compose file.",
  },
  {
    id: "DOC-006",
    domain: "docker",
    severity: "HIGH",
    title: "Database or internal admin port published on all interfaces (0.0.0.0)",
    cisRef: "CIS Docker Benchmark 5.13 / OCI-Docker UFW Bypass",
    rationale: "Publishing ports like '5432:5432' or '6379:6379' binds 0.0.0.0 and bypasses host UFW rules via Docker iptables chains, exposing DBs publicly.",
    remediation: "Bind internal services strictly to 127.0.0.1 (e.g. '127.0.0.1:5432:5432') or keep them on an internal Docker network without host ports.",
  },
  {
    id: "DOC-007",
    domain: "docker",
    severity: "MEDIUM",
    title: "Service runs as default root user (missing user: directive)",
    cisRef: "CIS Docker Benchmark 4.1 / 5.x",
    rationale: "Running container processes as UID 0 increases impact if an RCE or volume misconfiguration occurs.",
    remediation: "Specify an explicit non-root UID:GID (for example user: \"10001:10001\").",
  },
  {
    id: "DOC-008",
    domain: "docker",
    severity: "MEDIUM",
    title: "Mutable image tag (:latest or untagged image)",
    cisRef: "CIS Docker / Supply-Chain Integrity",
    rationale: "Pulling :latest or an untagged image makes builds non-reproducible and can silently pull breaking or compromised upstream layers.",
    remediation: "Pin images to an explicit version tag or immutable SHA-256 digest.",
  },
  {
    id: "DOC-009",
    domain: "docker",
    severity: "MEDIUM",
    title: "Missing runtime hardening (no-new-privileges / read_only)",
    cisRef: "CIS Docker Benchmark 5.12, 5.25",
    rationale: "Without no-new-privileges:true and read_only: true, a compromised process can abuse setuid binaries or tamper with the container filesystem.",
    remediation: "Add security_opt: [no-new-privileges:true], read_only: true, and tmpfs mounts for writable temp paths.",
  },

  // --- Firewall / Security Group Rules ---
  {
    id: "FW-001",
    domain: "firewall",
    severity: "CRITICAL",
    title: "All-ports ingress exposed to the internet (0.0.0.0/0 or ::/0)",
    cisRef: "CIS Cloud Networking 5.x / Zero-Trust Ingress",
    rationale: "Opening all TCP/UDP ports or protocol -1 to 0.0.0.0/0 exposes every listening daemon on the host to global automated scanning.",
    remediation: "Replace all-port allow rules with explicit allow rules only for required public ports (such as 443/tcp).",
  },
  {
    id: "FW-002",
    domain: "firewall",
    severity: "CRITICAL",
    title: "Remote admin port (SSH/RDP/Docker/K8s) open to the internet",
    cisRef: "CIS AWS 5.2 / CIS OCI 2.1",
    rationale: "Exposing ports 22 (SSH), 3389 (RDP), 5900 (VNC), 2375/2376 (Docker API), or 6443 (Kubernetes API) to 0.0.0.0/0 invites brute-force and exploit bots.",
    remediation: "Restrict admin ports to a bastion/VPN CIDR (/32) or use Identity-Aware/SSM/Tailscale tunnel access.",
  },
  {
    id: "FW-003",
    domain: "firewall",
    severity: "CRITICAL",
    title: "Database or cache port exposed to the internet",
    cisRef: "CIS Cloud Networking / Data Plane Isolation",
    rationale: "Exposing MySQL (3306), Postgres (5432), Redis (6379), MongoDB (27017), Elasticsearch (9200), or Memcached (11211) to 0.0.0.0/0 risks direct data theft.",
    remediation: "Restrict database ports to the private VPC/app subnet CIDR (e.g. 10.0.2.0/24) or security-group source reference.",
  },
  {
    id: "FW-004",
    domain: "firewall",
    severity: "HIGH",
    title: "Cleartext legacy protocol allowed (Telnet/FTP/unencrypted SQL)",
    cisRef: "OWASP Transport Security / CWE-319",
    rationale: "Protocols like Telnet (23), FTP (21), and raw SQL (1433) expose credentials and payloads in cleartext over untrusted networks.",
    remediation: "Remove cleartext ports and use encrypted alternatives (SSH/SFTP over VPN, TLS on 443).",
  },
  {
    id: "FW-005",
    domain: "firewall",
    severity: "MEDIUM",
    title: "Overly broad non-web CIDR range (/0 through /12)",
    cisRef: "Least-Privilege Network Segmentation",
    rationale: "Wide CIDRs (/0 to /12) allow millions of unrelated hosts to reach internal or non-public services.",
    remediation: "Narrow the source CIDR to the exact office/VPN IP (/32) or private application subnet (/24).",
  },
  {
    id: "FW-006",
    domain: "firewall",
    severity: "LOW",
    title: "Unrestricted outbound egress (all ports to 0.0.0.0/0)",
    cisRef: "CIS Cloud Networking / Egress Filtering",
    rationale: "Allowing unrestricted egress simplifies data exfiltration and reverse-shell command-and-control callbacks after a compromise.",
    remediation: "Constrain egress to required HTTPS (443/tcp), DNS (53), and private subnet destinations where practical.",
  },
  {
    id: "FW-007",
    domain: "firewall",
    severity: "LOW",
    title: "Ingress rule lacks description or audit owner",
    cisRef: "Cloud Security Governance / Change Auditability",
    rationale: "Undocumented firewall openings become stale permanent holes because engineers are afraid to remove unknown rules.",
    remediation: "Add a short description stating the service owner, purpose, and ticket reference for every allow rule.",
  },
];

export const PRESETS = [
  {
    id: "aws_iam_overbroad",
    domain: "iam",
    label: "AWS App Deployer Role (Over-Permissive)",
    summary: "Over-broad CI/CD IAM policy with Action:*, PassRole escalation, public bucket policy, and embedded account ID.",
    config: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "FullAdminDeploy",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    },
    {
      "Sid": "PassAnyRoleToCompute",
      "Effect": "Allow",
      "Action": [
        "iam:PassRole",
        "secretsmanager:GetSecretValue",
        "kms:Decrypt"
      ],
      "Resource": "*"
    },
    {
      "Sid": "PublicArtifactsBucket",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": "arn:aws:s3:::acme-prod-123456789012-artifacts/*"
    }
  ]
}`,
  },
  {
    id: "docker_compose_prod_leak",
    domain: "docker",
    label: "Docker Compose Stack (Privileged + DB Exposed)",
    summary: "Self-hosted web + Postgres + Redis stack with docker.sock mount, privileged mode, plaintext passwords, and 0.0.0.0 DB ports.",
    config: `services:
  web:
    image: ghcr.io/acme/web-portal:latest
    privileged: true
    network_mode: host
    ports:
      - "8080:8080"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      - APP_ENV=production
      - DB_PASSWORD=SuperSecretProdPass99!
      - OPS_CONTACT=ops-admin@corp.example
      - ADMIN_ALLOW_IP=203.0.113.42
  postgres:
    image: postgres:latest
    ports:
      - "5432:5432"
    environment:
      - POSTGRES_PASSWORD=PgRootDemoPassword2026!
  redis:
    image: redis:latest
    cap_add:
      - SYS_ADMIN
    ports:
      - "6379:6379"`,
  },
  {
    id: "cloud_firewall_exposed",
    domain: "firewall",
    label: "Cloud Security Group (SSH + DBs Open to World)",
    summary: "AWS/OCI security group JSON exposing SSH, Postgres, Redis, and all-egress to 0.0.0.0/0 with a leaked admin IP.",
    config: `{
  "groupName": "prod-web-sg-123456789012",
  "owner": "infra-lead@corp.example",
  "ingress": [
    { "protocol": "tcp", "fromPort": 443, "toPort": 443, "cidr": "0.0.0.0/0", "description": "Public HTTPS" },
    { "protocol": "tcp", "fromPort": 22, "toPort": 22, "cidr": "0.0.0.0/0", "description": "" },
    { "protocol": "tcp", "fromPort": 5432, "toPort": 5432, "cidr": "0.0.0.0/0", "description": "Temp DB debug from 203.0.113.42" },
    { "protocol": "tcp", "fromPort": 6379, "toPort": 6379, "cidr": "::/0" },
    { "protocol": "tcp", "fromPort": 23, "toPort": 23, "cidr": "198.51.100.0/8", "description": "Legacy telnet" }
  ],
  "egress": [
    { "protocol": "-1", "fromPort": 0, "toPort": 65535, "cidr": "0.0.0.0/0", "description": "Allow all outbound" }
  ]
}`,
  },
  {
    id: "oci_caddy_stack",
    domain: "docker",
    label: "OCI ARM Server (Caddy + App + n8n)",
    summary: "Typical Oracle Cloud A1 Flex self-hosted stack with root containers, exposed n8n/admin port, and plaintext token.",
    config: `services:
  caddy:
    image: caddy:latest
    ports:
      - "80:80"
      - "443:443"
  n8n:
    image: n8nio/n8n:latest
    ports:
      - "5678:5678"
    environment:
      - N8N_BASIC_AUTH_ACTIVE=true
      - N8N_ENCRYPTION_KEY=DemoEncryptionKeyValue2026
      - WEBHOOK_URL=https://203.0.113.77/hooks
  agent-worker:
    image: python:3.12-slim
    cap_add:
      - NET_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock`,
  },
];

export class RulesCatalog {
  static allRules() {
    return RULES.map((rule) => ({ ...rule }));
  }

  static rulesForDomain(domain) {
    return RULES.filter((r) => r.domain === domain).map((r) => ({ ...r }));
  }

  static findRule(query) {
    const q = String(query || "").trim().toLowerCase();
    if (!q) {
      return [];
    }
    return RULES.filter((r) =>
      r.id.toLowerCase() === q
      || r.domain.toLowerCase() === q
      || r.severity.toLowerCase() === q
      || r.title.toLowerCase().includes(q)
      || r.cisRef.toLowerCase().includes(q)
      || r.rationale.toLowerCase().includes(q)
    ).map((r) => ({ ...r }));
  }

  static getRuleById(id) {
    const found = RULES.find((r) => r.id.toUpperCase() === String(id || "").toUpperCase());
    return found ? { ...found } : null;
  }

  static listPresets() {
    return PRESETS.map((p) => ({
      id: p.id,
      domain: p.domain,
      label: p.label,
      summary: p.summary,
    }));
  }

  static presetIds() {
    return PRESETS.map((p) => p.id);
  }

  static getPreset(id) {
    const found = PRESETS.find((p) => p.id === id);
    return found ? { ...found } : null;
  }
}
