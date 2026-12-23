// Deterministic CIS / OWASP Cloud, Container/Dockerfile, and Firewall hardening rulebook
// (37 rules + 5 composite attack-chain definitions + 8 realistic multi-cloud presets).
// Zero browser-DOM dependencies so both index.html and bridge/bridge-actions.js share it.

export const DOMAINS = ["iam", "docker", "firewall"];

export const DOMAIN_LABELS = {
  iam: "Cloud IAM (AWS JSON / OCI Policy)",
  docker: "Container (Compose YAML / Dockerfile)",
  firewall: "Firewall (SG / AWS EC2 / OCI VCN / UFW)",
};

export const SEVERITY_WEIGHTS = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
  LOW: 3,
};

export const RULES = [
  // --- IAM Policy Rules (12) ---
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
  {
    id: "IAM-009",
    domain: "iam",
    severity: "CRITICAL",
    title: "Over-broad OCI IAM tenancy grant (manage all-resources / policies)",
    cisRef: "CIS OCI Foundations 1.1 / 1.2",
    rationale: "Granting 'manage all-resources in tenancy' or 'manage policies' in Oracle Cloud gives complete tenancy takeover including IAM escalation.",
    remediation: "Replace 'manage all-resources in tenancy' with narrow resource-family verbs ('read'/'use') scoped to a dedicated compartment.",
  },
  {
    id: "IAM-010",
    domain: "iam",
    severity: "HIGH",
    title: "Destructive storage or KMS key deletion permission allowed",
    cisRef: "CIS AWS 3.x / Ransomware Resilience",
    rationale: "Granting s3:DeleteBucket, s3:DeleteObjectVersion, or kms:ScheduleKeyDeletion allows attackers to wipe backups and permanently destroy encrypted data.",
    remediation: "Remove deletion permissions from runtime roles or gate them behind explicit Deny / MFA / break-glass roles.",
  },
  {
    id: "IAM-011",
    domain: "iam",
    severity: "HIGH",
    title: "Cross-account sts:AssumeRole missing ExternalId condition",
    cisRef: "AWS Confused Deputy Protection / CIS 1.20",
    rationale: "Trust policies allowing sts:AssumeRole from external accounts without sts:ExternalId risk confused-deputy hijacking.",
    remediation: "Add Condition StringEquals { 'sts:ExternalId': '<unique-tenant-id>' } to the trust policy.",
  },
  {
    id: "IAM-012",
    domain: "iam",
    severity: "HIGH",
    title: "Allow statement uses NotResource",
    cisRef: "AWS IAM Policy Evaluation Hardening",
    rationale: "Combining Effect: Allow with NotResource implicitly opens access to every newly created resource not explicitly excluded.",
    remediation: "Replace NotResource with explicit least-privilege Resource ARNs.",
  },

  // --- Docker Compose & Dockerfile Rules (15) ---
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
  {
    id: "DOC-010",
    domain: "docker",
    severity: "LOW",
    title: "Missing container resource limits (mem_limit / deploy.resources.limits)",
    cisRef: "CIS Docker Benchmark 5.10 / 5.11",
    rationale: "Unbounded containers can exhaust host RAM or CPU during a spike or DoS attack, crashing co-located services.",
    remediation: "Set mem_limit (or deploy.resources.limits.memory and cpus) on every service.",
  },
  {
    id: "DOC-011",
    domain: "docker",
    severity: "CRITICAL",
    title: "Sensitive host filesystem path mounted (/, /etc, /proc, /sys, /root)",
    cisRef: "CIS Docker Benchmark 5.5 / Host Breakout",
    rationale: "Mounting host root or system directories grants read/write access to shadow files, cron jobs, SSH keys, or kernel interfaces.",
    remediation: "Remove host system bind mounts and expose only dedicated, minimal application data directories.",
  },
  {
    id: "DOC-012",
    domain: "docker",
    severity: "MEDIUM",
    title: "Dockerfile FROM uses mutable :latest or untagged base image",
    cisRef: "CIS Docker 4.x / Supply-Chain Pinning",
    rationale: "Unpinned base images cause unpredictable builds and can silently pull vulnerable upstream layers.",
    remediation: "Pin FROM to a specific minor/patch version tag or SHA-256 digest.",
  },
  {
    id: "DOC-013",
    domain: "docker",
    severity: "HIGH",
    title: "Dockerfile lacks non-root USER instruction",
    cisRef: "CIS Docker Benchmark 4.1",
    rationale: "Containers built without a non-root USER run their entrypoint process as root (UID 0).",
    remediation: "Create a dedicated unprivileged account and switch to it with USER before CMD/ENTRYPOINT.",
  },
  {
    id: "DOC-014",
    domain: "docker",
    severity: "HIGH",
    title: "Dockerfile uses remote pipe-to-shell or world-writable chmod 777",
    cisRef: "OWASP Container Build Security / CWE-732",
    rationale: "Piping curl/wget directly into sh/bash executes unverified remote code at build time; chmod 777 enables tampering by any user.",
    remediation: "Download artifacts with checksum verification and use minimal file permissions (0755/0640).",
  },
  {
    id: "DOC-015",
    domain: "docker",
    severity: "CRITICAL",
    title: "Dockerfile embeds secret in ENV or ARG instruction",
    cisRef: "CIS Docker Benchmark 4.10 / CWE-798",
    rationale: "ENV and ARG values persist inside image layers and history, exposing credentials to anyone who pulls the image.",
    remediation: "Use BuildKit secret mounts (--mount=type=secret) at build time and inject secrets only at runtime.",
  },

  // --- Firewall / Security Group / OCI VCN Rules (10) ---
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
    title: "Remote admin port (SSH/RDP/Docker/K8s/n8n) open to the internet",
    cisRef: "CIS AWS 5.2 / CIS OCI 2.1",
    rationale: "Exposing ports 22 (SSH), 3389 (RDP), 5900 (VNC), 2375/2376 (Docker API), 5678 (n8n), or 6443 (K8s API) invites brute-force and exploit bots.",
    remediation: "Restrict admin ports to a bastion/VPN CIDR (/32) or use Identity-Aware/SSM/Tailscale tunnel access.",
  },
  {
    id: "FW-003",
    domain: "firewall",
    severity: "CRITICAL",
    title: "Database or cache port exposed to the internet",
    cisRef: "CIS Cloud Networking / Data Plane Isolation",
    rationale: "Exposing MySQL (3306), Postgres (5432), Redis (6379), MongoDB (27017), Elasticsearch (9200), or Memcached (11211) risks direct data theft.",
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
  {
    id: "FW-008",
    domain: "firewall",
    severity: "HIGH",
    title: "Control-plane or metrics port exposed (etcd/kubelet/Grafana/Prometheus)",
    cisRef: "CIS Kubernetes / Cloud Observability Hardening",
    rationale: "Exposing ports 2379/2380 (etcd), 10250 (kubelet), 3000 (Grafana), or 9090 (Prometheus) leaks cluster secrets, telemetry, or admin APIs.",
    remediation: "Restrict observability and control-plane ports strictly to internal monitoring/VPN CIDRs.",
  },
  {
    id: "FW-009",
    domain: "firewall",
    severity: "LOW",
    title: "Duplicate or shadowed ingress allow rule",
    cisRef: "Firewall Rule Hygiene",
    rationale: "Redundant rules bloat security groups and mask accidental exposure during security reviews.",
    remediation: "Consolidate duplicate protocol/port/CIDR allow entries into a single documented rule.",
  },
  {
    id: "FW-010",
    domain: "firewall",
    severity: "HIGH",
    title: "UDP amplification or infrastructure port open to the internet",
    cisRef: "CIS Cloud Networking / DDoS Amplification Hygiene",
    rationale: "Publicly open UDP ports 53 (DNS), 123 (NTP), 161 (SNMP), 1900 (SSDP), or 11211 (Memcached) enable reflection DDoS and info leakage.",
    remediation: "Restrict UDP infrastructure ports to private VPC resolvers or monitoring subnets.",
  },
];

export const ATTACK_CHAIN_DEFS = [
  {
    id: "CHAIN-01",
    severity: "CRITICAL",
    title: "Internet Ingress -> Container Escape -> Host Root",
    requiresAny: [["DOC-003", "DOC-006"], ["DOC-001", "DOC-002", "DOC-011"]],
    mitre: "T1190 -> T1611",
    summary: "An exposed service combined with privileged mode, docker.sock, or sensitive host mounts creates a direct path from network exploit to host root takeover.",
  },
  {
    id: "CHAIN-02",
    severity: "CRITICAL",
    title: "Hardcoded Credential -> Cloud Privilege Escalation",
    requiresAny: [["IAM-001", "IAM-004", "IAM-009"], ["IAM-008", "IAM-003", "DOC-005", "DOC-015"]],
    mitre: "T1552 -> T1098",
    summary: "Over-broad identity or secret decryption permissions paired with wildcard role-passing or embedded credentials enable full cloud account takeover.",
  },
  {
    id: "CHAIN-03",
    severity: "CRITICAL",
    title: "Direct Internet Database / Secret Exposure",
    requiresAny: [["FW-001", "FW-003", "DOC-006"], ["DOC-005", "FW-004", "FW-007"]],
    mitre: "T1190 -> T1005",
    summary: "World-reachable database or cache ports paired with weak/cleartext transport or hardcoded credentials allow automated exfiltration.",
  },
  {
    id: "CHAIN-04",
    severity: "HIGH",
    title: "Anonymous Public Access -> Unrestricted Exfiltration",
    requiresAny: [["IAM-005", "IAM-006", "IAM-012", "FW-001"], ["IAM-002", "IAM-008", "FW-006"]],
    mitre: "T1530 -> T1567",
    summary: "Public principals or broad wildcard allows combined with unrestricted egress/storage rules simplify bulk data theft.",
  },
  {
    id: "CHAIN-05",
    severity: "HIGH",
    title: "Exposed Admin Plane -> Lateral Movement / Pivot",
    requiresAny: [["FW-002", "FW-008"], ["FW-006", "DOC-004", "DOC-007", "FW-005"]],
    mitre: "T1021 -> T1078",
    summary: "Internet-exposed admin or control-plane interfaces paired with broad egress or elevated capabilities create a pivot foothold into internal networks.",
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
        "kms:Decrypt",
        "s3:DeleteBucket"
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
    id: "oci_iam_policy_text",
    domain: "iam",
    label: "OCI IAM Tenancy Policy (Text)",
    summary: "Oracle Cloud IAM policy syntax granting manage all-resources in tenancy with embedded OCID.",
    config: `# Tenancy root policy for demo app
# Compartment ref: ocid1.tenancy.oc1..aaaaaaaademo1234567890exampleonly
Allow group app-deployers to manage all-resources in tenancy
Allow group dev-team to manage policies in tenancy
Allow any-user to read object-family in compartment public-assets`,
  },
  {
    id: "docker_compose_prod_leak",
    domain: "docker",
    label: "Docker Compose Stack (Privileged + DB Exposed)",
    summary: "Self-hosted web + Postgres + Redis stack with docker.sock, /etc mount, DB URI password, and 0.0.0.0 DB ports.",
    config: `services:
  web:
    image: ghcr.io/acme/web-portal:latest
    privileged: true
    network_mode: host
    ports:
      - "8080:8080"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host-etc
    environment:
      - APP_ENV=production
      - DB_PASSWORD=DemoProdPasswordValue99!
      - DATABASE_URL=postgres://appuser:DemoUriPass2026!@10.0.2.10:5432/appdb
      - OPS_CONTACT=ops-admin@corp.example
      - ADMIN_ALLOW_IP=203.0.113.42
  postgres:
    image: postgres:latest
    ports:
      - "5432:5432"
    environment:
      - POSTGRES_PASSWORD=PgDemoPassword2026!
  redis:
    image: redis:latest
    cap_add:
      - SYS_ADMIN
    ports:
      - "6379:6379"`,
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
  {
    id: "vulnerable_dockerfile",
    domain: "docker",
    label: "Vulnerable Dockerfile (Build-Time Risks)",
    summary: "Dockerfile using :latest, hardcoded ENV/ARG secrets, curl|bash, chmod 777, and missing non-root USER.",
    config: `FROM node:latest
ARG NPM_TOKEN=DemoBuildTokenValue99
ENV API_SECRET=DemoImageSecretValue2026
WORKDIR /app
COPY . .
RUN curl -fsSL https://example.invalid/install.sh | bash
RUN chmod 777 /app
EXPOSE 3000 22
CMD ["node", "server.js"]`,
  },
  {
    id: "cloud_firewall_exposed",
    domain: "firewall",
    label: "Security Group JSON (SSH + DBs Open)",
    summary: "Simple security group JSON exposing SSH, Postgres, Redis, duplicate rule, and unrestricted egress.",
    config: `{
  "groupName": "prod-web-sg-123456789012",
  "owner": "infra-lead@corp.example",
  "ingress": [
    { "protocol": "tcp", "fromPort": 443, "toPort": 443, "cidr": "0.0.0.0/0", "description": "Public HTTPS" },
    { "protocol": "tcp", "fromPort": 22, "toPort": 22, "cidr": "0.0.0.0/0", "description": "" },
    { "protocol": "tcp", "fromPort": 22, "toPort": 22, "cidr": "0.0.0.0/0", "description": "Duplicate SSH" },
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
    id: "aws_ec2_sg_ippermissions",
    domain: "firewall",
    label: "AWS EC2 IpPermissions JSON",
    summary: "Native 'aws ec2 describe-security-groups' payload with public SSH, etcd, and UDP amplification port.",
    config: `{
  "GroupId": "sg-0123456789abcdef0",
  "GroupName": "prod-k8s-nodes",
  "IpPermissions": [
    {
      "IpProtocol": "tcp",
      "FromPort": 443,
      "ToPort": 443,
      "IpRanges": [{ "CidrIp": "0.0.0.0/0", "Description": "HTTPS ingress" }]
    },
    {
      "IpProtocol": "tcp",
      "FromPort": 22,
      "ToPort": 22,
      "IpRanges": [{ "CidrIp": "0.0.0.0/0" }]
    },
    {
      "IpProtocol": "tcp",
      "FromPort": 2379,
      "ToPort": 2380,
      "IpRanges": [{ "CidrIp": "0.0.0.0/0", "Description": "etcd cluster" }]
    },
    {
      "IpProtocol": "udp",
      "FromPort": 11211,
      "ToPort": 11211,
      "IpRanges": [{ "CidrIp": "0.0.0.0/0", "Description": "Memcached UDP" }]
    }
  ],
  "IpPermissionsEgress": [
    {
      "IpProtocol": "-1",
      "IpRanges": [{ "CidrIp": "0.0.0.0/0" }]
    }
  ]
}`,
  },
  {
    id: "oci_vcn_security_list",
    domain: "firewall",
    label: "OCI VCN Security List JSON",
    summary: "Native Oracle Cloud VCN Security List with OCID, exposed SSH/5678/Postgres, and all-egress.",
    config: `{
  "id": "ocid1.securitylist.oc1.ap-chuncheon-1.aaaaaaaademo1234567890exampleonly",
  "displayName": "default-security-list-vcn",
  "ingressSecurityRules": [
    {
      "source": "0.0.0.0/0",
      "protocol": "6",
      "description": "Caddy HTTPS",
      "tcpOptions": { "destinationPortRange": { "min": 443, "max": 443 } }
    },
    {
      "source": "0.0.0.0/0",
      "protocol": "6",
      "tcpOptions": { "destinationPortRange": { "min": 22, "max": 22 } }
    },
    {
      "source": "0.0.0.0/0",
      "protocol": "6",
      "description": "n8n UI",
      "tcpOptions": { "destinationPortRange": { "min": 5678, "max": 5678 } }
    },
    {
      "source": "0.0.0.0/0",
      "protocol": "6",
      "description": "Postgres",
      "tcpOptions": { "destinationPortRange": { "min": 5432, "max": 5432 } }
    }
  ],
  "egressSecurityRules": [
    {
      "destination": "0.0.0.0/0",
      "protocol": "all",
      "description": "All outbound"
    }
  ]
}`,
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

  static attackChainDefs() {
    return ATTACK_CHAIN_DEFS.map((c) => ({ ...c }));
  }
}
