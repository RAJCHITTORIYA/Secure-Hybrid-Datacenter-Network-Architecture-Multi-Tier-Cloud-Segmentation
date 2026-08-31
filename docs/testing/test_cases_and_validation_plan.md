# Security Testing & Validation Plan

## 1. Test Harness Overview
The validation strategy employs a deterministic Python 3.10 verification engine (`tests/run_all_security_tests.py`) that audits our declarative AWS VPC route tables, AWS Security Groups, IAM Policies, Datacenter Perimeter Firewall configurations, and Kubernetes NetworkPolicies.

---

## 2. Master Test Cases Matrix (10 Points)

| Test ID | Test Category | Source Entity | Target Entity | Protocol / Port | Expected Verdict | Actual Verified Verdict | Pass / Fail |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TEST 1** | Edge Ingress | Public Internet (`203.0.113.195`) | Student ALB (`sg-student-alb`) | TCP / 443 (HTTPS) | **ALLOW** | ALLOW | **PASS** |
| **TEST 2** | DB Isolation | Public Internet (`203.0.113.195`) | Student DB (`sg-student-db`) | TCP / 5432 (PostgreSQL) | **DENY** | DENY | **PASS** |
| **TEST 3** | Chained Tier | Student ALB (`sg-student-alb`) | Student App (`sg-student-app`) | TCP / 8080 (HTTP) | **ALLOW** | ALLOW | **PASS** |
| **TEST 4** | Web-to-DB Bypass | Student ALB (`sg-student-alb`) | Student DB (`sg-student-db`) | TCP / 5432 (PostgreSQL) | **DENY** | DENY | **PASS** |
| **TEST 5** | App-to-DB Ingress | Student App (`sg-student-app`) | Student DB (`sg-student-db`) | TCP / 5432 (PostgreSQL) | **ALLOW** | ALLOW | **PASS** |
| **TEST 6** | Lateral Movement | Student App (`10.100.10.15`) | Research Vault (`sg-research-vault`)| TCP / 2049 (NFS) | **DENY** | DENY | **PASS** |
| **TEST 7** | Cloud-to-DC Attack | Student App (`10.100.10.15`) | Core ERP DB (`172.16.20.50`) | TCP / 5432 (PostgreSQL) | **DENY** | DENY | **PASS** |
| **TEST 8** | K8s Namespace Isolation| `student-workloads` (Pod) | `research-workloads` (Vault) | TCP / 2049 | **DENY** | DENY | **PASS** |
| **TEST 9** | K8s Intra-Tier Allowed | `student-workloads` (`student-api`)| `student-workloads` (`student-db`)| TCP / 5432 | **ALLOW** | ALLOW | **PASS** |
| **TEST 10**| IAM Privilege Boundary | Student Role (`student_app_role`)| AWS EC2 / Security Groups API | `ec2:AuthorizeSecurityGroupIngress` | **DENY** | DENY | **PASS** |

---

## 3. How to Run the Automated Validation Test
To reproduce the validation locally:
```powershell
# Navigate to project workspace
cd c:\Users\hp\OneDrive\Desktop\cisco_project

# Execute the test suite
python tests/run_all_security_tests.py
```
Expected output confirms: `TEST SUITE SUMMARY: 10/10 TESTS PASSED (0 FAILURES)` and outputs audit logs to `evidence/test_execution_log.txt`.
