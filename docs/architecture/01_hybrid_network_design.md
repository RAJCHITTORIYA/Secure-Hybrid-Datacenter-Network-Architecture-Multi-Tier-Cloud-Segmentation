# Hybrid Network Design & Trust Boundaries

## 1. Network Philosophy: Zero Trust Architecture (ZTA)
In traditional network design, organizations relied on a "castle-and-moat" paradigm where everything inside the enterprise datacenter was implicitly trusted, and the perimeter firewall was the sole line of defense. 

Under our **Zero Trust Hybrid Architecture**:
1. **Never Trust, Always Verify**: Internal network packets are scrutinized with the same rigor as packets originating from the public Internet.
2. **Explicit Verification**: Access decisions are based on all available data points—including user identity, service identity, workload tags, and protocol port enforcement.
3. **Assume Breach**: Systems are designed under the premise that an attacker already controls an endpoint or application pod. The architecture is engineered to minimize blast radius and completely halt lateral traversal.

---

## 2. Defined Network Zones & Trust Boundaries

| Zone Name | Physical / Cloud Location | Subnet Range | Trust Level | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Zone 0: Public Ingress** | AWS Edge / VPC Public Subnets | `10.100.1.0/24`, `10.101.1.0/24` | **Untrusted** | Terminating public user connections via AWS WAF and Application Load Balancers. |
| **Zone 1: Student Workloads** | AWS Private Subnets | `10.100.10.0/24`, `10.100.20.0/24` | **Medium-Low** | Public student portal, LMS student view, course feedback microservices. Isolated from core systems. |
| **Zone 2: Teaching / Faculty** | AWS Private Subnets | `10.101.10.0/24`, `10.101.20.0/24` | **Medium-High** | Faculty portals, automated grading engines, exam repositories. Authenticates via On-Premises LDAP. |
| **Zone 3: Research Workloads** | AWS Isolated Subnets | `10.102.10.0/24`, `10.102.20.0/24` | **Confidential** | Air-gapped research data, AI/ML compute clusters. No public internet ingress routes allowed. |
| **Zone 4: Security & Ops Hub**| AWS Management VPC | `10.103.1.0/24`, `10.103.10.0/24` | **High / Privileged** | Centralized SIEM syslog aggregation, bastion jumping with mandatory MFA. |
| **Zone 5: Enterprise Datacenter** | On-Premises Private DC | `172.16.0.0/16` | **Mission-Critical** | Core LDAP Identity directory (`172.16.10.10`) and Registrar / ERP Core DB (`172.16.20.50`). |

---

## 3. Hybrid Connectivity: Dual IPsec Site-to-Site VPN
To bridge AWS Cloud with the On-Premises Enterprise Datacenter without passing unencrypted traffic over the public internet, a **Dual IPsec VPN Tunnel** is established between AWS Transit Gateway (TGW) and the Datacenter Edge Cisco ASA Firewall.

### Technical Cryptographic Profile:
- **Protocol**: IPsec IKEv2 (Internet Key Exchange version 2)
- **Phase 1 (IKE SA)**:
  - Encryption: `AES-256-GCM`
  - Integrity / PRF: `SHA-384`
  - Diffie-Hellman Group: `Group 20 (384-bit ECP)`
  - Lifetime: 28,800 seconds (8 hours)
- **Phase 2 (IPsec / ESP SA)**:
  - Encryption: `AES-256-GCM`
  - Perfect Forward Secrecy (PFS): `Group 20`
  - Lifetime: 3,600 seconds (1 hour)
- **Routing Protocol**: Dynamic BGP (Border Gateway Protocol, ASN 64512 on AWS, ASN 65000 on DC Edge) with route filters preventing route leaking of Student VPC CIDRs.

---

## 4. Cross-Zone Traffic Control Matrix

```
Source Zone        -> Destination Zone     -> Protocol / Port  -> Verdict  -> Security Control
--------------------------------------------------------------------------------------------------
Internet           -> Student Ingress ALB  -> HTTPS / 443      -> ALLOW    -> AWS WAF + ALB SG
Internet           -> Student Database     -> TCP / 5432       -> DENY     -> No IGW Route + DB SG
Student Web Tier   -> Student App Tier     -> TCP / 8080       -> ALLOW    -> Chained App SG
Student Web Tier   -> Student Database     -> TCP / 5432       -> DENY     -> DB SG rejects Web SG
Student App Tier   -> Student Database     -> TCP / 5432       -> ALLOW    -> DB SG allows App SG
Student App Tier   -> Research VPC         -> Any              -> DENY     -> TGW Route Table Isolation
Student App Tier   -> On-Premises Core DC  -> Any              -> DENY     -> TGW Route Filter & DC FW
Teaching App Tier  -> On-Premises LDAP     -> LDAPS / 636      -> ALLOW    -> DC Edge FW Rule #102
Admin Bastion      -> Research Compute     -> SSH / 22         -> ALLOW    -> MFA + Bastion SG
```
