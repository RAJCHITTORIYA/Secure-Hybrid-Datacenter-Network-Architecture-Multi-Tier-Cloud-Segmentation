# Security Groups & Micro-Segmentation Matrix

## 1. Security Group Design Principles
AWS Security Groups act as stateful virtual firewalls at the Elastic Network Interface (ENI) level. In accordance with Zero Trust:
1. **No Broad Ingress**: Rules never specify `0.0.0.0/0` except on public ALB HTTPS listeners (Port 443).
2. **Security Group Chaining / Source Referencing**: Backend instances do not open ports to entire IP subnets; instead, they reference the specific Security Group ID of the upstream tier (e.g., `sg-student-app` only accepts traffic originating from `sg-student-alb`).
3. **Database Isolation**: Database Security Groups (`sg-*-db`) strictly block direct ingress from public web tiers or developer workstations.
4. **Default Deny Egress Restrictions**: Egress is explicitly constrained to required ports (e.g., DNS port 53, database port 5432, HTTPS 443) rather than allowing unrestricted outbound (`0.0.0.0/0 ALL`).

---

## 2. Granular Tier-by-Tier Security Group Matrix

### 2.1 Student Services Tier
| Security Group ID | Tier | Inbound Rule (Type / Port / Source) | Outbound Rule (Type / Port / Dest) | Security Justification |
| :--- | :--- | :--- | :--- | :--- |
| `sg-student-alb` | Public ALB | `HTTPS (443)` from `0.0.0.0/0` | `Custom TCP (8080)` to `sg-student-app` | Terminates public SSL/TLS. Forwards inspected traffic to App pods only. |
| `sg-student-app` | App Pods | `Custom TCP (8080)` from `sg-student-alb` | `PostgreSQL (5432)` to `sg-student-db`<br>`Syslog (514)` to `sg-siem`<br>`HTTPS (443)` to AWS API | Rejects all direct Internet connections. Communicates only with DB and SIEM. |
| `sg-student-db` | Database | `PostgreSQL (5432)` from `sg-student-app` | None (All outbound denied) | Strictly isolates student records from external networks and other VPCs. |

### 2.2 Teaching & LMS Tier
| Security Group ID | Tier | Inbound Rule (Type / Port / Source) | Outbound Rule (Type / Port / Dest) | Security Justification |
| :--- | :--- | :--- | :--- | :--- |
| `sg-teaching-alb` | Public ALB | `HTTPS (443)` from `0.0.0.0/0` | `Custom TCP (8443)` to `sg-teaching-app` | Ingress for faculty and students accessing LMS course modules. |
| `sg-teaching-app` | App Pods | `Custom TCP (8443)` from `sg-teaching-alb` | `PostgreSQL (5432)` to `sg-teaching-db`<br>`LDAPS (636)` to `172.16.10.10/32` | Queries On-Premises LDAP over encrypted VPN tunnel for staff authentication. |
| `sg-teaching-db` | Database | `PostgreSQL (5432)` from `sg-teaching-app` | None (All outbound denied) | Stores grades and exams; strictly accessible by LMS backend only. |

### 2.3 Research Tier (Air Gapped)
| Security Group ID | Tier | Inbound Rule (Type / Port / Source) | Outbound Rule (Type / Port / Dest) | Security Justification |
| :--- | :--- | :--- | :--- | :--- |
| `sg-research-hpc` | HPC Nodes | `SSH (22)` from `sg-bastion`<br>`Custom TCP (9000)` from HPC Cluster | `Custom TCP (9000)` to HPC Cluster<br>`NFS / Data (2049)` to `sg-research-vault` | High-security enclave. Accessible solely via MFA-authenticated Bastion. |
| `sg-research-vault`| Data Vault | `NFS / Data (2049)` from `sg-research-hpc` | None (All outbound denied) | Stores sensitive datasets; completely isolated from Internet and other VPCs. |

### 2.4 Security & Management Tier
| Security Group ID | Tier | Inbound Rule (Type / Port / Source) | Outbound Rule (Type / Port / Dest) | Security Justification |
| :--- | :--- | :--- | :--- | :--- |
| `sg-bastion` | Bastion Host | `SSH (22)` from `Admin_Static_IP/32` | `SSH (22)` to `sg-teaching-app`, `sg-research-hpc`, `172.16.10.0/24` | Single gated jump point requiring cryptographic keys and hardware MFA. |
| `sg-siem` | Central SIEM | `Syslog UDP (514)` & `HTTPS (443)` from `10.100.0.0/14` | None (Local SIEM indexing) | Centralized immutable audit trail. |
