# Cisco–AICTE Virtual Internship 2026: Cyber Security Project

# Secure Hybrid Datacenter Network Architecture & Multi-Tier Cloud Segmentation
### *Zero Trust Architecture, AWS Multi-VPC Isolation, IAM Least Privilege, Kubernetes Micro-segmentation & Threat Mitigation*

---

## 1. Project Overview
This repository contains the complete design, declarative configurations, security matrices, threat models, validation scripts, and report documentation for the **Cisco–AICTE Virtual Internship Program 2026 (Cyber Security Domain)**.

- **Author / Intern**: Individual Cyber Security Intern
- **Domain**: Cyber Security
- **Track**: Cisco–AICTE Virtual Internship 2026
- **Architecture Model**: Zero Trust Hybrid Enterprise Network (Private Datacenter + AWS Multi-VPC Cloud + Multi-Tenant Kubernetes)
- **Primary Deliverables**: Architecture Blueprint, Declarative Security Group/IAM/Kubernetes configs, Automated 10-Point Security Test Engine, Threat Matrix (STRIDE), and Comprehensive Internship Report.

---

## 2. Official Problem Statement
> "After your impressive audit in Part 1, the college IT department has invited you to contribute to a new project: working on the data center security.
> Many applications are hosted in the enterprise datacenter as well as public cloud today... Since data has to exit the private data center to reach the public cloud, there must be strong network security and segmentation...
> Faculty members also now work flexibly from home or campus, and require uninterrupted, secure access to teaching tools, research repositories, and internal services...
> Your task is to design a secure hybrid datacenter network architecture that supports applications connecting or using services between private datacenter and public cloud."

---

## 3. High-Level Hybrid Architecture Diagram

```
                              [ PUBLIC INTERNET ]
                                      |
                     [ AWS WAF / Ingress Security (TLS 1.3) ]
                                      |
         +----------------------------+----------------------------+
         |                            |                            |
  [ Student VPC ]              [ Teaching VPC ]             [ Research VPC ]
  (10.100.0.0/16)              (10.101.0.0/16)             (10.102.0.0/16)
  +------------------+         +------------------+        +------------------+
  | Public ALB Subnet|         | Public ALB Subnet|        | NO Public Subnet |
  | (10.100.1.0/24)  |         | (10.101.1.0/24)  |        | (Air-Gapped In)  |
  +--------+---------+         +--------+---------+        +--------+---------+
           |                            |                           |
  +--------v---------+         +--------v---------+        +--------v---------+
  | App Pods Subnet  |         | App Pods Subnet  |        | HPC Compute      |
  | (10.100.10.0/24) |         | (10.101.10.0/24) |        | (10.102.10.0/24) |
  +--------+---------+         +--------+---------+        +--------+---------+
           |                            |                           |
  +--------v---------+         +--------v---------+        +--------v---------+
  | DB Tier Subnet   |         | DB Tier Subnet   |        | Encrypted Data DB|
  | (10.100.20.0/24) |         | (10.101.20.0/24) |        | (10.102.20.0/24) |
  +------------------+         +------------------+        +------------------+
         |                            |                            |
         +----------------------------+----------------------------+
                                      |
                           [ Transit Gateway (TGW) ]
                                      |
                       [ Security & Monitoring Hub VPC ]
                               (10.103.0.0/16)
                       - Central SIEM / Log Aggregator
                       - MFA-Gated Bastion Host
                                      |
              ==================================================
                 HYBRID IPsec VPN TUNNEL (AES-256-GCM / IKEv2)
              ==================================================
                                      |
                        [ Datacenter Edge Firewall ]
                                      |
                     [ Enterprise Private Datacenter ]
                               (172.16.0.0/16)
                     - Identity Services (LDAP / AD: 172.16.10.10)
                     - Enterprise Core DB & ERP (172.16.20.50)
```

---

## 4. Key Security Controls & Architecture Principles

| Domain | Implemented Controls | Security Benefit |
| :--- | :--- | :--- |
| **Edge & Ingress** | AWS WAF, TLS 1.3 Termination, Rate Limiting | Mitigates OWASP Top 10, Layer 7 DDoS, and direct server exposure. |
| **Network Segmentation** | Non-overlapping VPCs, Isolated Subnets | Strict boundary isolation between Student, Teaching, and Research workloads. |
| **Traffic Filtering** | Statefully chained AWS Security Groups & Stateless NACLs | Web cannot talk to DB; DB only accepts connections from authorized backend SGs. |
| **Hybrid Connectivity** | IPsec Site-to-Site VPN Tunnel over Transit Gateway | Encrypted transit; only authorized traffic routes to on-prem LDAP. |
| **Cloud IAM** | Role-based least privilege, MFA condition keys, temporary STS tokens | Prevents credential theft escalation; disables persistent admin keys. |
| **Kubernetes Security** | Namespace isolation, RBAC, Default-Deny `NetworkPolicy` | Stops pod-level lateral traversal across namespaces and blocks K8s API abuse. |
| **Monitoring & Audit** | Centralized VPC Flow Logs, CloudTrail, Syslog forwarder | Full visibility and forensic auditability for security incidents. |

---

## 5. Repository Directory Layout

```
cisco_project/
├── PROJECT_PLAN.md                     # Roadmap, architecture blueprint, milestone tracker
├── README.md                           # Master project documentation
├── demo_security.py                    # Interactive Zero-Trust Security Demonstration CLI
├── docs/                               # Detailed technical documentation
│   ├── architecture/                   # Network, VPC, SG, IAM, K8s design specs
│   ├── threat_model/                   # STRIDE matrix & lateral movement analysis
│   ├── testing/                        # Test plans, acceptance criteria, and matrices
│   └── report/                         # Final 28-section internship report draft
├── architecture/                       # Topology diagrams and IP addressing plans
├── cloud/                              # Declarative AWS VPC, SG, and IAM policy definitions
├── kubernetes/                         # Namespaces, RBAC, NetworkPolicies, Workloads
├── datacenter/                         # On-premise firewall rules and identity specs
├── tests/                              # Automated Python Zero-Trust Verification Engine
└── evidence/                           # Real test execution logs and audit artifacts
```

---

## 6. Testing & Validation (10 Core Security Test Cases)

The project includes an automated, local Python 3.10 verification engine ([tests/run_all_security_tests.py](file:///c:/Users/hp/OneDrive/Desktop/cisco_project/tests/run_all_security_tests.py)) that validates the complete Zero Trust matrix:

1. **TEST 1**: Internet Ingress $\rightarrow$ Public HTTPS ALB (`Port 443`) $\implies$ **ALLOW**
2. **TEST 2**: Internet Ingress $\rightarrow$ Private Database (`Port 5432 / 3306`) $\implies$ **DENY (BLOCKED)**
3. **TEST 3**: Frontend Web Tier $\rightarrow$ Backend App API $\implies$ **ALLOW**
4. **TEST 4**: Frontend Web Tier $\rightarrow$ Private Database Direct $\implies$ **DENY (BLOCKED)**
5. **TEST 5**: Backend App API $\rightarrow$ Database $\implies$ **ALLOW**
6. **TEST 6**: Student VPC $\rightarrow$ Research VPC Lateral Movement $\implies$ **DENY (BLOCKED)**
7. **TEST 7**: Student VPC $\rightarrow$ Datacenter Core Identity/ERP $\implies$ **DENY (BLOCKED)**
8. **TEST 8**: Unauthorized Cross-Namespace Kubernetes Pod Communication $\implies$ **DENY (BLOCKED)**
9. **TEST 9**: Authorized Intra-Namespace Microservice Traffic $\implies$ **ALLOW**
10. **TEST 10**: Unauthorized IAM Role Assumption & Admin Escalation $\implies$ **DENY (BLOCKED)**

---

## 7. Implementation vs. Simulation Transparency
To uphold academic integrity and zero financial cost:
- **Fully Implemented Locally**:
  - All declarative configuration files (`cloud/vpc/*.json`, `cloud/security_groups/*.json`, `cloud/iam_policies/*.json`, `datacenter/*.json`).
  - All Kubernetes multi-tenant manifests (`kubernetes/01_namespaces/`, `kubernetes/02_rbac/`, `kubernetes/03_network_policies/`, `kubernetes/04_workloads/`).
  - The **Interactive CLI Security Demonstration Tool** ([demo_security.py](file:///c:/Users/hp/OneDrive/Desktop/cisco_project/demo_security.py)) and **Automated Verification Engine** ([tests/run_all_security_tests.py](file:///c:/Users/hp/OneDrive/Desktop/cisco_project/tests/run_all_security_tests.py)) which dynamically load and audit actual configuration ASTs without hardcoded answers.
- **Simulated / Conceptual**:
  - The physical Cisco datacenter hardware and live AWS cloud infrastructure (VPCs, Transit Gateway, live EKS cluster) are represented as declarative infrastructure models and validated via our policy audit engine so no student cloud bills or physical hardware are required.

---

## 8. Quick Start Guide for Beginners

### Prerequisites
- **Operating System**: Windows / Linux / macOS
- **Runtime**: Python 3.10+ (Verified on system)
- **Git**: Installed

### Option A: Launch Interactive Security Demonstration CLI
Run the menu-driven interactive tool to step through individual scenarios, run all scenarios, or trigger the lateral movement attack simulation:
```powershell
# Navigate to project root
cd c:\Users\hp\OneDrive\Desktop\cisco_project

# Launch interactive menu
python demo_security.py

# Or run all 10 scenarios in batch mode
python demo_security.py --all

# Or run the lateral movement compromise simulation
python demo_security.py --attack
```

### Option B: Run Automated 10-Point Security Test Suite
```powershell
# Run automated verification suite & generate certified evidence log
python tests/run_all_security_tests.py
```

---
*Documentation prepared for Cisco–AICTE Virtual Internship 2026.*
