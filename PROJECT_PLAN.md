# Cisco–AICTE Virtual Internship 2026: Cyber Security Project Plan

## Project Title
**Secure Hybrid Datacenter Network Architecture & Multi-Tier Cloud Segmentation (Zero Trust, AWS VPC/IAM Simulation, Kubernetes Network Isolation, Threat Modeling & Blast Radius Containment)**

---

## 1. Executive Summary & Problem Context
Modern enterprise and educational institutions operate in a **hybrid computing model** where sensitive records, identity services, and core databases reside in private on-premises datacenters, while customer-facing, teaching, and research applications are deployed across public cloud environments (such as AWS) and container platforms (such as Kubernetes).

Without rigorous network segmentation and least-privilege controls, a security compromise in a public-facing application (e.g., a vulnerable student portal) can allow attackers to perform **lateral movement**, traversing VPC boundaries and penetrating the private datacenter to exfiltrate critical research or administrative databases.

This project delivers a **defense-in-depth, Zero Trust hybrid architecture** that enforces strict isolation across network, cloud, identity, and container layers.

---

## 2. Core Security Principles Applied
1. **Zero Trust Architecture (ZTA)**: Never trust any packet by default, regardless of whether it originates inside or outside the network perimeter; always authenticate and authorize.
2. **Least Privilege**: Users, services, and workloads receive strictly the minimum permissions required to perform their designated functions.
3. **Defense in Depth**: Layered security controls spanning Edge WAF, VPC Network ACLs, Security Groups, Host Firewalls, Kubernetes NetworkPolicies, and IAM boundaries.
4. **Network Segmentation & Micro-segmentation**: Isolation of application tiers (Web, App, DB) and distinct organizational domains (Student, Teaching, Research, Management).
5. **Blast Radius Containment**: Ensuring that if a single pod or VPC is compromised, the breach is trapped within that isolated segment with zero lateral pathways.
6. **Complete Auditability & Monitoring**: Centralized telemetry, logging, and state inspection for all cross-zone traffic.

---

## 3. Architecture Blueprint

### 3.1 Network Topology & Zone Classification

```
                          [ PUBLIC INTERNET ]
                                  |
                        [ AWS WAF / Edge TLS ]
                                  |
        +-------------------------+-------------------------+
        |                         |                         |
  [ Student VPC ]          [ Teaching VPC ]          [ Research VPC ]
 (10.100.0.0/16)          (10.101.0.0/16)          (10.102.0.0/16)
  - Public ALB Subnet       - Public ALB Subnet       - Isolated HPC Subnet
  - Private App Subnet      - Private App Subnet      - Secure Data Subnet
  - Private DB Subnet       - Private DB Subnet       (NO Public Ingress)
        |                         |                         |
        +-------------------------+-------------------------+
                                  |
                       [ Transit Gateway (TGW) ]
                                  |
                   [ Security & Monitoring Hub VPC ]
                            (10.103.0.0/16)
                   - Central SIEM / Syslog Forwarder
                   - MFA-Gated Bastion Host
                                  |
            =============================================
             HYBRID ENCRYPTED IPsec VPN TUNNEL (IKEv2)
            =============================================
                                  |
                    [ Datacenter Edge Firewall ]
                                  |
                 [ Enterprise Private Datacenter ]
                            (172.16.0.0/16)
                 - Core Identity Service (LDAP/AD: 172.16.10.10)
                 - Enterprise Legacy DB & ERP (172.16.20.50)
```

---

## 4. Implementation Strategy: Real vs. Simulated vs. Conceptual

To ensure **100% academic honesty, zero cost, and complete reproducibility** on your machine:

| Component | Nature | Execution / Delivery Mechanism |
| :--- | :--- | :--- |
| **Directory Hierarchy & Documentation** | **Implemented** | Full repository structure with extensive architectural documentation. |
| **IP Addressing & Subnetting Plan** | **Implemented** | Non-overlapping CIDR plan in structured CSV and Markdown format. |
| **AWS VPC & Security Group Rules** | **Implemented** | Complete declarative JSON / IaC specifications with inbound/outbound matrices. |
| **IAM Least-Privilege Policies** | **Implemented** | Syntactically valid JSON IAM policies with condition keys and role boundaries. |
| **Kubernetes Security Manifests** | **Implemented** | Production-grade YAML for Namespaces, RBAC, PodSecurity, and NetworkPolicies. |
| **Datacenter Firewall & Identity Config** | **Implemented** | Stateful rule definitions for perimeter firewall and LDAP access control. |
| **10-Point Security Test Suite** | **Implemented** | Automated Python 3.10 verification engine executing all ALLOW/DENY tests locally. |
| **Threat Matrix & Attack Scenario** | **Implemented** | Step-by-step STRIDE threat model and lateral movement containment proof. |
| **Live AWS Cloud Infrastructure** | **Conceptual / Simulated** | Modeled via declarative IaC and policy verification to avoid student cloud bills. |
| **Physical Cisco Datacenter Hardware** | **Conceptual / Simulated** | Modeled via exact rule definitions and tested via local policy simulation. |

---

## 5. Phased Implementation Milestones

### Milestone 1: Foundation & Planning (Current Step)
- [x] Workspace inspection and confirmation of environment (Python 3.10, Git available).
- [x] Create `PROJECT_PLAN.md` and `README.md`.
- [x] Establish project directory skeleton.

### Milestone 2: Hybrid Network & VPC Segmentation Design
- [ ] Document IP addressing scheme (`ip_addressing_plan.csv`).
- [ ] Create detailed network flow and zone boundary guides (`docs/architecture/`).
- [ ] Implement declarative VPC and route table specifications (`cloud/vpc/`).

### Milestone 3: Security Groups & Perimeter Firewall Controls
- [ ] Implement least-privilege Security Group definitions for Web, App, and DB tiers.
- [ ] Implement On-Premises Datacenter Edge Firewall rules (`datacenter/firewall_rules.json`).
- [ ] Map communication matrices showing allowed vs. denied protocols and ports.

### Milestone 4: Identity & Access Management (IAM) Architecture
- [ ] Define role personas (Student, Faculty, DevOps, DBA, SecOps Auditor).
- [ ] Write granular IAM policy JSON files with condition blocks (`cloud/iam_policies/`).
- [ ] Document MFA enforcement, temporary STS tokens, and privileged session handling.

### Milestone 5: Kubernetes Multi-Tenant & Network Security
- [ ] Write YAML manifests for Namespaces: `student`, `teaching`, `research`, `security`.
- [ ] Implement Kubernetes RBAC (`Role`, `RoleBinding`, `ServiceAccount`).
- [ ] Implement Default-Deny and tier-specific `NetworkPolicy` manifests (`kubernetes/03_network_policies/`).

### Milestone 6: Automated Security Test Harness & Execution
- [ ] Implement `tests/run_all_security_tests.py` in Python 3.10.
- [ ] Execute all 10 standard test cases (testing Internet ingress, tiered isolation, cross-VPC blocking, cross-namespace drops, and IAM escalation prevention).
- [ ] Capture genuine execution outputs in `evidence/test_execution_log.txt`.

### Milestone 7: Threat Modeling & Attack Scenario Demonstration
- [ ] Document STRIDE analysis covering all 8 specified attack vectors.
- [ ] Step-by-step documentation of the Student Pod compromise and attempted lateral movement attack scenario.
- [ ] Visual attack graphs and mitigation explanation.

### Milestone 8: Final Internship Report Compilation
- [ ] Assemble the full 28-section individual internship report ready for submission.
- [ ] Include guidelines for certificate attachment and submission formatting.

---

## 6. Verification and Acceptance Criteria
Every deliverable will be verified against the following criteria:
1. **Zero Plagiarism / Custom Architecture**: Tailored for the Cisco-AICTE 2026 Cyber Security problem statement.
2. **Technical Rigor**: Every open port, CIDR block, policy statement, and YAML rule has an explicit security justification.
3. **Reproducibility**: Any reviewer can run `python tests/run_all_security_tests.py` and observe the exact test results without needing external cloud accounts or paid software.
