# Critical Attack Scenario: Lateral Movement & Blast Radius Containment

## 1. Scenario Background
In this simulated real-world attack scenario, an external adversary discovers a Remote Code Execution (RCE) vulnerability in a third-party dependency running inside the public-facing **Student Workloads** container (`student-api: 10.100.10.15`).

The adversary's objective is to:
1. Establish initial foothold.
2. Traverse laterally across network boundaries into the high-value **Research Enclave (`10.102.0.0/16`)** and **Faculty LMS Database (`10.101.20.50`)**.
3. Penetrate the **On-Premises Datacenter (`172.16.0.0/16`)** to dump the enterprise registrar and ERP database.
4. Escalate privileges to full Cloud Infrastructure Administrator.

---

## 2. Step-by-Step Attack Path & Defense Reaction

```
+-----------------------------------------------------------------------------------------------+
| PHASE 1: INITIAL COMPROMISE                                                                   |
| Action: Attacker sends malicious HTTP payload via Public Ingress (Port 443).                  |
| Result: Payload reaches Student API Pod (10.100.10.15). Shell spawned as UID 10001.           |
| Defense Status: Pod runs as non-root with read-only root FS. Attacker cannot modify binaries. |
+-----------------------------------------------------------------------------------------------+
                                               |
                                               v
+-----------------------------------------------------------------------------------------------+
| PHASE 2: ATTEMPTED RECONNAISSANCE & KUBERNETES ESCALATION                                     |
| Action: Attacker attempts to read /var/run/secrets/kubernetes.io/serviceaccount/token.        |
| Defense Reaction: Directory is empty (automountServiceAccountToken: false).                  |
| Action: Attacker scans cluster DNS (CoreDNS) for 'research-vault' and 'teaching-db'.          |
| Defense Result: Attacker locates DNS names but cannot establish TCP handshake.                |
+-----------------------------------------------------------------------------------------------+
                                               |
                                               v
+-----------------------------------------------------------------------------------------------+
| PHASE 3: ATTEMPTED LATERAL MOVEMENT TO RESEARCH & TEACHING VPCS                               |
| Action: Attacker sends TCP SYN packets to 10.102.20.100:2049 (Research Vault).                |
| Defense Reaction:                                                                             |
|   1. K8s Container CNI NetworkPolicy 'default-deny-all' drops packet at pod veth interface.  |
|   2. AWS Transit Gateway route table does not propagate Research VPC CIDR to Student VPC.    |
|   3. SG-Research-Vault drops all packets not originating from SG-Research-HPC.                |
| Verdict: PACKET DROPPED (ZERO LATERAL TRAVERSAL).                                             |
+-----------------------------------------------------------------------------------------------+
                                               |
                                               v
+-----------------------------------------------------------------------------------------------+
| PHASE 4: ATTEMPTED PENETRATION INTO ON-PREMISES DATACENTER                                    |
| Action: Attacker sends database query packets to 172.16.20.50:5432 (Core Datacenter ERP DB).  |
| Defense Reaction:                                                                             |
|   1. AWS Student VPC routing table lacks route to 172.16.0.0/16.                             |
|   2. Datacenter Edge Firewall (Cisco ASA) Stateful Rule #104 explicitly DENIES Student CIDR. |
|   3. Security Incident logged and forwarded to SIEM (10.103.1.50).                           |
| Verdict: ACCESS DENIED AND INCIDENT FLAGGED.                                                  |
+-----------------------------------------------------------------------------------------------+
                                               |
                                               v
+-----------------------------------------------------------------------------------------------+
| PHASE 5: ATTEMPTED IAM PRIVILEGE ESCALATION                                                   |
| Action: Attacker executes AWS CLI 'ec2:AuthorizeSecurityGroupIngress' to open firewall.      |
| Defense Reaction: AWS IAM evaluates 'student_app_role.json' and matches explicit Deny         |
|                   statement 'DenyAdministrativeIAMActions'.                                   |
| Verdict: 403 ACCESS DENIED (UNAUTHORIZED API CALL).                                          |
+-----------------------------------------------------------------------------------------------+
```

---

## 3. Legitimate Traffic Verification (Co-Existence Test)
While malicious lateral movement is 100% blocked, legitimate authorized business flows continue uninterrupted:
- **Authorized Faculty Member**:
  `Remote Faculty` $\rightarrow$ `AWS WAF` $\rightarrow$ `Teaching ALB (443)` $\rightarrow$ `Teaching LMS App (8443)` $\rightarrow$ `VPN Tunnel` $\rightarrow$ `On-Premises LDAP (636)` $\implies$ **ALLOWED (200 OK)**.
- **Authorized Student**:
  `Student Browser` $\rightarrow$ `AWS WAF` $\rightarrow$ `Student ALB (443)` $\rightarrow$ `Student App Pod (8080)` $\rightarrow$ `Student DB (5432)` $\implies$ **ALLOWED (200 OK)**.

---

## 4. Blast Radius Containment Proof
The blast radius of a total Student Pod compromise is strictly limited to **Zone 1 (Student Workload Pod itself)**. The attacker cannot:
- Read student database directly (without going through API service).
- Read or write faculty grades or exam materials.
- Access high-value confidential research vaults.
- Touch on-premises enterprise identity (LDAP) or core ERP servers.
- Escalate IAM permissions to cloud administrative level.
