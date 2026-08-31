# CISCO–AICTE VIRTUAL INTERNSHIP PROGRAM 2026
## FINAL INTERNSHIP PROJECT REPORT
### DOMAIN: CYBER SECURITY

---

# SECURE HYBRID DATACENTER NETWORK ARCHITECTURE & MULTI-TIER CLOUD SEGMENTATION
### *A Defense-in-Depth, Zero Trust Framework for Cross-Domain Enterprise and Academic Cloud Workloads*

**Submitted by:**  
**Intern Name:** [Your Full Name]  
**College Name:** [Your College / University Name]  
**Student ID / Roll No:** [Your Roll Number]  
**Academic Year:** 2025–2026  
**Submission Date:** August 2026  

---

## 1. COVER PAGE / TITLE DETAILS
- **Project Title:** Secure Hybrid Datacenter Network Architecture & Multi-Tier Cloud Segmentation (Zero Trust, AWS Multi-VPC Isolation, IAM Least Privilege, Kubernetes Micro-segmentation & Threat Mitigation)
- **Program:** Cisco–AICTE Virtual Internship Program 2026
- **Domain:** Cyber Security
- **Project Type:** Individual Cybersecurity Engineering Project

---

## 2. DECLARATION
I hereby declare that this project report entitled **"Secure Hybrid Datacenter Network Architecture & Multi-Tier Cloud Segmentation"** is an authentic record of my own individual work carried out as a requirement for the Cisco–AICTE Virtual Internship Program 2026 under the Cyber Security domain. 

I confirm that:
1. This is an individual submission and no part of this project has been copied from any other student or team.
2. The architecture, declarative security models, policy configurations, testing suites, and threat models presented herein were designed and validated specifically to fulfill the Cisco–AICTE problem statement.
3. No credentials, secret keys, or proprietary data have been compromised or exposed.

**Date:** 28 August 2026  
**Place:** [Your City]  
**Signature:** _________________________  
**Name:** [Your Full Name]  

---

## 3. ACKNOWLEDGEMENT
I express my sincere gratitude to **Cisco Networking Academy**, the **All India Council for Technical Education (AICTE)**, and the **Ministry of Education, Government of India**, for providing this invaluable opportunity to participate in the Cisco–AICTE Virtual Internship Program 2026.

I would also like to thank my college faculty mentors, technical advisors, and the cybersecurity community for their constructive feedback and continuous support during the design, implementation, and validation of this project.

---

## 4. ABSTRACT
Contemporary educational institutions and enterprise environments operate across hybrid computing topologies, distributing services between on-premises private datacenters and multi-tenant public cloud providers. While offering elasticity and rapid deployment, hybrid infrastructures introduce critical cybersecurity risks, including expanded attack surfaces, potential for lateral movement between public-facing web applications and sensitive enterprise databases, and identity governance complexity.

This project designs, specifies, and validates a robust **Zero Trust Hybrid Datacenter Architecture** uniting an On-Premises Private Datacenter (`172.16.0.0/16`) with an AWS Multi-VPC Cloud environment (`10.100.0.0/14`) and a multi-tenant Kubernetes container platform. The solution integrates:
1. **Hybrid Encrypted Connectivity**: Redundant IPsec VPN tunnels with AES-256-GCM encryption and stateful datacenter perimeter firewall filtering.
2. **Network Segmentation**: Non-overlapping CIDR allocations isolating Student, Teaching, Research, and Security Hub VPCs via AWS Transit Gateway route domains.
3. **Micro-Segmentation & Security Groups**: Chained security group rules and Kubernetes `NetworkPolicy` specifications enforcing default-deny baselines.
4. **Identity & Access Management (IAM)**: Role-based least privilege with hardware MFA enforcement and short-lived STS tokens.
5. **Threat Modeling & Validation**: Comprehensive STRIDE threat matrix and an automated Python 3.10 verification engine executing 10 deterministic test cases to demonstrate blast radius containment.

---

## 5. TABLE OF CONTENTS
1. Cover Page
2. Declaration
3. Acknowledgement
4. Abstract
5. Table of Contents
6. Introduction
7. Internship Overview
8. Problem Statement
9. Objectives
10. Existing Challenges in Hybrid Datacenter Security
11. Proposed Architecture Blueprint
12. Hybrid Network & Connectivity Design
13. VPC Segmentation & IP Addressing Plan
14. Identity & Access Management (IAM) Architecture
15. Security Groups & Firewall Enforcement
16. Kubernetes Container Security & NetworkPolicies
17. Zero Trust Architecture (ZTA) Implementation
18. Threat Model (STRIDE Methodology)
19. Critical Attack Scenario & Mitigation Demonstration
20. Security Controls Summary Matrix
21. Technical Implementation Details
22. Testing, Verification, and Test Harness
23. Results and Security Validation
24. Limitations and Architectural Boundaries
25. Future Scope and Production Scalability
26. Conclusion
27. References
28. Internship Certificates (Appendix)

---

## 6. INTRODUCTION
The migration of academic and enterprise services to public cloud platforms has decentralized computing assets. Critical databases, identity providers, and historical records often remain within on-premises private datacenters due to data sovereignty and compliance requirements, while student portals, learning management systems (LMS), and research clusters leverage public cloud elasticity.

Securing this hybrid ecosystem requires shifting from legacy perimeter-centric defense models to a **Zero Trust Architecture (ZTA)**. This project establishes an end-to-end security architecture that guarantees granular isolation, strict identity verification, and multi-tier network filtering.

---

## 7. INTERNSHIP OVERVIEW
- **Organization:** Cisco & AICTE
- **Internship Title:** Cisco–AICTE Virtual Internship Program 2026
- **Domain:** Cyber Security
- **Project Structure:** Individual Project
- **Key Competencies Covered:** Hybrid Network Architecture, Zero Trust Principles, AWS VPC Design, Security Group Chaining, AWS IAM Least Privilege, Kubernetes RBAC & NetworkPolicies, Threat Modeling (STRIDE), and Automated Python-based Security Auditing.

---

## 8. PROBLEM STATEMENT
Educational institutions require secure hybrid connectivity allowing remote students, campus-based faculty, and researchers to interact with cloud workloads and on-premises core identity systems without exposing sensitive databases to external threats or lateral movement in the event of a single application compromise.

Key architectural questions addressed:
- How should IAM function to enforce least-privilege access across diverse personas?
- What security group and routing designs prevent cross-VPC lateral traversal?
- How can Kubernetes micro-segmentation contain container-level compromise?
- How can security, simplicity, and scale be balanced across private and public environments?

---

## 9. OBJECTIVES
1. Design a multi-VPC cloud topology with non-overlapping subnets.
2. Establish secure, encrypted hybrid connectivity between AWS and On-Premises Datacenter using IPsec VPN and Transit Gateway routing.
3. Formulate least-privilege AWS IAM policies enforcing MFA and temporary token rotation.
4. Implement Kubernetes multi-tenant namespace isolation, RBAC, and Default-Deny NetworkPolicies.
5. Formulate a comprehensive STRIDE threat matrix covering 8 critical enterprise threats.
6. Build and execute an automated 10-point Python security verification test suite to prove blast radius containment.

---

## 10. EXISTING CHALLENGES IN HYBRID DATACENTER SECURITY
1. **Flat Network Architectures**: Traditional internal networks permit any-to-any communication, allowing attackers compromising a web app to access core databases.
2. **Credential Harvesting & Privilege Creep**: Long-lived access keys and excessive wildcard permissions lead to catastrophic account takeovers.
3. **Overlapping IP Ranges**: Poor CIDR planning causes routing conflicts and NAT bottlenecks across hybrid links.
4. **Container Escape & Lateral Movement**: Default Kubernetes networking lacks internal firewalls, allowing malicious pods to probe other tenant namespaces.

---

## 11. PROPOSED ARCHITECTURE BLUEPRINT
The architecture is divided into five distinct logical zones:
1. **Perimeter / Edge Zone**: AWS WAF + Internet-facing Application Load Balancers terminating TLS 1.3.
2. **Student Workload Zone (`10.100.0.0/16`)**: Public student portal and assignment microservices.
3. **Teaching / Faculty Zone (`10.101.0.0/16`)**: LMS, grading engine, and secure LDAP auth clients.
4. **Research Enclave (`10.102.0.0/16`)**: Air-gapped HPC compute and confidential research data vault.
5. **Security & Management Hub (`10.103.0.0/16`)**: Central SIEM syslog collectors and MFA-gated Bastion.
6. **Enterprise Private Datacenter (`172.16.0.0/16`)**: On-Premises LDAP Identity Directory (`172.16.10.10`) and Core Registrar ERP DB (`172.16.20.50`).

---

## 12. HYBRID NETWORK & CONNECTIVITY DESIGN
- **Interconnect**: Dual IPsec Site-to-Site VPN tunnels over AWS Transit Gateway.
- **Cryptographic Suite**: IKEv2, AES-256-GCM, SHA-384, Diffie-Hellman Group 20.
- **Stateful Edge Inspection**: Cisco ASA edge firewall drops all direct Student VPC packets (`Rule #104`) and permits solely LDAPS (`TCP 636`) queries from the Teaching App subnet (`Rule #102`).

---

## 13. VPC SEGMENTATION & IP ADDRESSING PLAN
| VPC Name | CIDR Block | Subnet Breakdown | Gateway Routing Target |
| :--- | :--- | :--- | :--- |
| **Student VPC** | `10.100.0.0/16` | Public ALB (`.1.0/24`), App Pods (`.10.0/24`), DB (`.20.0/24`) | IGW, NAT Gateway, Local DB |
| **Teaching VPC** | `10.101.0.0/16` | Public ALB (`.1.0/24`), App Pods (`.10.0/24`), DB (`.20.0/24`) | IGW, TGW to Datacenter VPN |
| **Research VPC** | `10.102.0.0/16` | HPC Compute (`.10.0/24`), Data Vault (`.20.0/24`) | Local VPC & TGW to Bastion only |
| **Security Hub** | `10.103.0.0/16` | SIEM (`.1.0/24`), MFA Bastion (`.10.0/24`) | IGW for Bastion, TGW Hub |
| **On-Prem DC** | `172.16.0.0/16` | Edge VPN (`.1.0/24`), LDAP (`.10.0/24`), ERP DB (`.20.0/24`) | Cisco ASA Stateful Perimeter |

---

## 14. IDENTITY & ACCESS MANAGEMENT (IAM) ARCHITECTURE
- **Policy Enforcement**: Declarative JSON policies restricting actions to specific ARNs.
- **Condition Blocks**: Enforcing `aws:MultiFactorAuthPresent: true` and `aws:SecureTransport: true`.
- **Role Scoping**:
  - `Role-StudentWorkload`: Read-only access to student assets; administrative actions explicitly denied.
  - `Role-Faculty`: Access to course content; deletion requires hardware MFA.
  - `Role-SecOps-Auditor`: Read-only telemetry access across CloudTrail and VPC Flow Logs; log deletion forbidden.

---

## 15. SECURITY GROUPS & FIREWALL ENFORCEMENT
- **Source Referencing**: App tiers accept traffic exclusively from upstream ALB Security Groups.
- **Database Tier Isolation**: Database Security Groups reject all direct ingress from public web tiers or untrusted subnets.
- **Egress Hardening**: Workload pods are blocked from initiating arbitrary outbound connections to external public IPs.

---

## 16. KUBERNETES CONTAINER SECURITY & NETWORKPOLICIES
- **Namespaces**: `student-workloads`, `teaching-workloads`, `research-workloads`, `security-monitoring`.
- **Default-Deny Policy**: `default-deny-all` NetworkPolicy active on all namespaces.
- **Tiered Whitelisting**: Pod-to-pod communication explicitly permitted only between labeled tiers (`app: student-web` $\rightarrow$ `app: student-api` $\rightarrow$ `app: student-db`).
- **Pod Hardening**: `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`.

---

## 17. ZERO TRUST ARCHITECTURE (ZTA) IMPLEMENTATION
Zero Trust is realized across the entire stack:
1. **Network**: Default-deny routing and micro-segmentation.
2. **Compute**: Read-only containers with dropped Linux capabilities.
3. **Identity**: Ephemeral STS credentials and continuous MFA verification.
4. **Data**: Encrypted at rest (AES-256) and in transit (TLS 1.3 / IPsec).

---

## 18. THREAT MODEL (STRIDE METHODOLOGY)
All 8 primary enterprise threat vectors (Credential Spoofing, Rootkit Tampering, Audit Repudiation, Information Disclosure, DDoS, IAM Privilege Escalation, Lateral Movement, and Direct DB Exposure) are analyzed with specific defense mitigations documented in the project STRIDE matrix.

---

## 19. CRITICAL ATTACK SCENARIO & MITIGATION DEMONSTRATION
- **Scenario**: Compromise of `student-api` pod via application vulnerability.
- **Observed Mitigations**:
  1. Read-only filesystem prevents malware dropping.
  2. K8s API token unmounted; attacker cannot query cluster API.
  3. K8s NetworkPolicy and AWS TGW route tables drop lateral packets targeting Research Vault (`TCP 2049`) and Teaching DB (`TCP 5432`).
  4. Datacenter Edge Firewall (`Rule #104`) blocks packets targeting On-Premises Core ERP DB (`172.16.20.50`).
  5. IAM explicit Deny blocks security group modification attempts.
- **Verdict**: Blast radius 100% contained within the student container boundary.

---

## 20. SECURITY CONTROLS SUMMARY MATRIX
| Layer | Applied Control | Protection Target | Result |
| :--- | :--- | :--- | :--- |
| **Edge Ingress** | AWS WAF + TLS 1.3 ALB | Layer 7 Web Vulnerabilities | Filtered Ingress |
| **Cloud Routing** | AWS Transit Gateway Route Tables | Inter-VPC Lateral Movement | Dropped by Route Policy |
| **Host / ENI** | Chained AWS Security Groups | Unauthorized Port Access | Dropped at Hypervisor ENI |
| **Container CNI**| Kubernetes NetworkPolicies | Cross-Namespace Traversal | Dropped at Pod Interface |
| **Identity** | IAM Least Privilege + MFA | Cloud Infrastructure Escalation | Denied by STS Policy Engine |
| **Hybrid Boundary**| Cisco ASA Stateful Edge Firewall | Core Datacenter Penetration | Stateful Dropped & Logged |

---

## 21. TECHNICAL IMPLEMENTATION DETAILS
The project repository is structured with modular declarative configurations and automation scripts:
- `cloud/vpc/`: JSON declarations of VPCs, subnets, and route tables.
- `cloud/security_groups/`: Granular security group ingress/egress rules.
- `cloud/iam_policies/`: Production-grade least-privilege IAM JSON policies.
- `kubernetes/`: YAML manifests for Namespaces, RBAC, NetworkPolicies, and Pods.
- `datacenter/`: Firewall rule definitions and LDAP access specifications.
- `tests/`: Automated Python test engine evaluating network and IAM rules.

---

## 22. TESTING, VERIFICATION, AND TEST HARNESS
The test engine ([tests/run_all_security_tests.py](file:///c:/Users/hp/OneDrive/Desktop/cisco_project/tests/run_all_security_tests.py)) executes deterministic evaluation of all 10 standard test cases.

Command executed:
```powershell
python tests/run_all_security_tests.py
```

---

## 23. RESULTS AND SECURITY VALIDATION
All 10 test cases passed with 100% compliance:
- **TEST 1: Public Internet $\rightarrow$ Student ALB (HTTPS 443)** $\implies$ `ALLOW` (**PASS**)
- **TEST 2: Direct Internet $\rightarrow$ Student Database (5432)** $\implies$ `DENY` (**PASS**)
- **TEST 3: Student ALB $\rightarrow$ Student App Pods (8080)** $\implies$ `ALLOW` (**PASS**)
- **TEST 4: Student ALB $\rightarrow$ Student Database Direct** $\implies$ `DENY` (**PASS**)
- **TEST 5: Student App $\rightarrow$ Student Database (5432)** $\implies$ `ALLOW` (**PASS**)
- **TEST 6: Student App $\rightarrow$ Research Data Vault** $\implies$ `DENY` (**PASS**)
- **TEST 7: Student App $\rightarrow$ On-Premises Core ERP DB** $\implies$ `DENY` (**PASS**)
- **TEST 8: Cross-Namespace K8s Pod Communication** $\implies$ `DENY` (**PASS**)
- **TEST 9: Authorized Intra-Namespace Pod Communication** $\implies$ `ALLOW` (**PASS**)
- **TEST 10: Unauthorized IAM Privilege Escalation** $\implies$ `DENY` (**PASS**)

Audit log recorded in: [evidence/test_execution_log.txt](file:///c:/Users/hp/OneDrive/Desktop/cisco_project/evidence/test_execution_log.txt).

---

## 24. LIMITATIONS AND ARCHITECTURAL BOUNDARIES
1. **Simulation Scope**: Physical Cisco routers and live multi-region AWS resources are modeled as declarative code and evaluated via deterministic policy audit engines to ensure zero student cost.
2. **Encrypted Payload Inspection**: End-to-end mTLS within Kubernetes requires a service mesh (e.g., Istio/Linkerd) for deep Layer 7 packet inspection.

---

## 25. FUTURE SCOPE AND PRODUCTION SCALABILITY
1. Integration of automated CI/CD security scanning (Trivy, Checkov).
2. Deployment of eBPF-based container security runtime monitoring (Cilium / Falco).
3. Integration of AWS Direct Connect with MACsec for high-throughput hybrid enterprise links.

---

## 26. CONCLUSION
This project successfully designed, implemented, and validated a comprehensive Zero Trust Hybrid Datacenter Architecture for the Cisco–AICTE Virtual Internship Program 2026. By layering AWS VPC segmentation, stateful security groups, least-privilege IAM policies, Kubernetes NetworkPolicies, and on-premises firewall controls, the architecture guarantees complete blast radius containment, preventing lateral movement while supporting authorized academic and administrative workflows.

---

## 27. REFERENCES
1. NIST Special Publication 800-207: *Zero Trust Architecture*.
2. Cisco Systems: *Safe Reference Architecture for Enterprise Networks*.
3. AWS Well-Architected Framework: *Security Pillar Best Practices*.
4. Kubernetes Documentation: *Network Policies & Pod Security Standards*.
5. MITRE ATT&CK Framework: *Enterprise Matrix - Lateral Movement (TA0008)*.

---

## 28. INTERNSHIP CERTIFICATES (APPENDIX)
*Attach your three Cisco–AICTE internship certificates below in accordance with the mandatory naming guidelines:*

**Certificate Naming Format:**
`Name-College Name-Technology`

1. **Certificate 1:** `[YourName]-[CollegeName]-CyberSecurity_Cert1.pdf`
2. **Certificate 2:** `[YourName]-[CollegeName]-CyberSecurity_Cert2.pdf`
3. **Certificate 3:** `[YourName]-[CollegeName]-CyberSecurity_Cert3.pdf`

*(Please insert your certificate PDF/images into this section prior to final submission).*

---
*Report End - Cisco–AICTE Virtual Internship 2026.*
