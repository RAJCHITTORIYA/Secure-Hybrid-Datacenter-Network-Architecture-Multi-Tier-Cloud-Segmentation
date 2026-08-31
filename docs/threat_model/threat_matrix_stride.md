# Threat Model Matrix (STRIDE Framework)

## 1. Overview & Threat Assessment
The threat model follows the industry-standard **STRIDE** methodology (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) mapped specifically to the Hybrid Datacenter and Cloud architecture.

---

## 2. Comprehensive STRIDE Threat Analysis Matrix

| Threat Category | Threat Scenario | Attack Path | Security Control Implemented | Expected Result | Residual Risk & Ongoing Defense |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Spoofing** | Stolen user or faculty credentials used to access internal resources. | Attacker logs in with phished passwords. | FIDO2 / TOTP Multi-Factor Authentication + Short-lived STS Tokens (1 hour). | **BLOCKED**: Authentication rejected without valid MFA token. | Low (Mitigated via conditional access & impossible travel detection). |
| **Tampering** | Rogue container process attempting to tamper with root filesystem or binaries. | Attacker drops rootkit or coin-miner onto pod. | `readOnlyRootFilesystem: true` + `allowPrivilegeEscalation: false` in PodSecurity. | **BLOCKED**: OS rejects write operations to root disk. | Low (Requires ephemeral `/tmp` directory runtime scanning). |
| **Repudiation** | Malicious admin modifies firewall rules and deletes audit trails. | Admin executes deletions to cover tracks. | Centralized immutable CloudTrail + Syslog to dedicated Security Hub VPC with Deny delete policy. | **BLOCKED**: SecOps policy prevents CloudTrail / Log deletion. | Very Low (Write-once-read-many WORM storage). |
| **Information Disclosure** | Student pod attempts to read research datasets or faculty gradebooks. | Lateral traversal over TCP to internal database ports. | Kubernetes Default-Deny NetworkPolicy + Non-overlapping VPCs + SG source referencing. | **BLOCKED**: TCP packets dropped at container CNI and ENI layer. | Negligible (Multi-layered network filtering). |
| **Denial of Service** | Layer 7 HTTP flood targeting public Student & LMS portals. | Distributed botnet sends high-volume requests. | AWS WAF rate-limiting rules + Application Load Balancer autoscaling. | **MITIGATED**: Malicious IPs throttled; legitimate users served. | Low (Requires WAF managed rule tuning during peak registration). |
| **Elevation of Privilege** | Compromised student application attempts to assume Cloud Administrator IAM role. | Attacker calls AWS STS API with student credentials. | Role boundaries, explicit Deny statements in `student_app_role.json`, zero K8s API token mount. | **BLOCKED**: AWS IAM rejects `sts:AssumeRole` or SG modification requests. | Negligible (Least-privilege policy boundary enforced). |
| **Lateral Movement** | Attacker pivoting from compromised Cloud VPC into On-Premises Core Datacenter. | Attacker routes traffic across Transit Gateway over VPN. | Transit Gateway Route Domains (No DC route) + Datacenter Edge Cisco ASA Rule #104. | **BLOCKED**: Datacenter firewall drops and logs unsolicited packets. | Negligible (Hardened stateful edge inspection). |
| **Database Exposure** | Unauthenticated Internet scanner querying PostgreSQL databases directly. | Mass-port scanning `0.0.0.0/0` on TCP 5432. | Isolated Subnet (No Internet Gateway route) + SG-DB ingress accepting only App SG ID. | **BLOCKED**: No route to Internet; connection drops with zero response. | Zero (Complete physical and logical isolation). |
