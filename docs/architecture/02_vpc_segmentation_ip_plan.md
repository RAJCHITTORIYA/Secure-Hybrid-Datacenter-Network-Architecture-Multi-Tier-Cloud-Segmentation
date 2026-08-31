# VPC Segmentation & IP Addressing Plan

## 1. Non-Overlapping CIDR Strategy
In multi-VPC hybrid cloud environments, IP address overlap is a severe anti-pattern that breaks routing and prevents precise security segmentation. We use a structured, non-overlapping IPv4 addressing hierarchy across `10.100.0.0/14` (Cloud) and `172.16.0.0/16` (On-Premises Datacenter).

---

## 2. Comprehensive Subnet Allocation Breakdown

### 2.1 Student Services VPC (`10.100.0.0/16`)
| Subnet Name | CIDR Block | Available IPs | Tier Type | Attached Route Table | Gateway Target |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `student-public-alb-1a` | `10.100.1.0/24` | 251 | Public Ingress | `rt-student-public` | Internet Gateway (`igw-student`) |
| `student-public-alb-1b` | `10.100.2.0/24` | 251 | Public Ingress | `rt-student-public` | Internet Gateway (`igw-student`) |
| `student-private-app-1a` | `10.100.10.0/24`| 251 | Private Workload | `rt-student-private` | NAT Gateway (`nat-student-1a`) |
| `student-private-app-1b` | `10.100.11.0/24`| 251 | Private Workload | `rt-student-private` | NAT Gateway (`nat-student-1b`) |
| `student-private-db-1a` | `10.100.20.0/24`| 251 | Isolated Database | `rt-student-isolated`| Local VPC Only (`10.100.0.0/16`) |
| `student-private-db-1b` | `10.100.21.0/24`| 251 | Isolated Database | `rt-student-isolated`| Local VPC Only (`10.100.0.0/16`) |

### 2.2 Teaching & LMS Services VPC (`10.101.0.0/16`)
| Subnet Name | CIDR Block | Available IPs | Tier Type | Attached Route Table | Gateway Target |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `teaching-public-alb-1a` | `10.101.1.0/24` | 251 | Public Ingress | `rt-teaching-public` | Internet Gateway (`igw-teaching`) |
| `teaching-private-app-1a` | `10.101.10.0/24`| 251 | Private Workload | `rt-teaching-private` | Transit Gateway (`tgw-hub`) |
| `teaching-private-db-1a` | `10.101.20.0/24`| 251 | Isolated Database | `rt-teaching-isolated`| Local VPC Only (`10.101.0.0/16`) |

### 2.3 Research Services VPC (`10.102.0.0/16`) - Air Gapped
| Subnet Name | CIDR Block | Available IPs | Tier Type | Attached Route Table | Gateway Target |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `research-compute-1a` | `10.102.10.0/24`| 251 | Isolated Compute | `rt-research-isolated` | TGW (Filtered to Admin/Security only) |
| `research-data-vault-1a`| `10.102.20.0/24`| 251 | Isolated Vault | `rt-research-vault` | Local VPC Only (`10.102.0.0/16`) |

### 2.4 Security & Management Hub VPC (`10.103.0.0/16`)
| Subnet Name | CIDR Block | Available IPs | Tier Type | Attached Route Table | Gateway Target |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sec-inspection-1a` | `10.103.1.0/24` | 251 | Private SIEM | `rt-sec-inspection` | Transit Gateway (`tgw-hub`) |
| `sec-bastion-1a` | `10.103.10.0/24`| 251 | Public Bastion | `rt-sec-bastion` | Internet Gateway (`igw-sec`) |

### 2.5 Enterprise Private Datacenter (`172.16.0.0/16`)
| Subnet Name | CIDR Block | Available IPs | Purpose | Default Security Policy |
| :--- | :--- | :--- | :--- | :--- |
| `dc-perimeter-edge` | `172.16.1.0/24` | 251 | VPN Termination & Edge ASA | Drop all unsolicited traffic |
| `dc-identity-tier` | `172.16.10.0/24` | 251 | Central LDAP / Active Directory | Allow LDAPS (636) from Teaching VPC only |
| `dc-enterprise-core-db` | `172.16.20.0/24`| 251 | University Core ERP DB | Strictly isolated from all cloud VPCs |

---

## 3. Transit Gateway (TGW) Route Domain Architecture
AWS Transit Gateway utilizes multiple **Route Tables** (Route Domains) to prevent unauthorized cross-talk between VPCs:

1. **Student TGW Route Table**:
   - `0.0.0.0/0` $\rightarrow$ NAT Gateway / IGW
   - `10.103.1.0/24` (SIEM) $\rightarrow$ Allowed (Syslog telemetry export)
   - `10.102.0.0/16` (Research) $\rightarrow$ **BLACKHOLE / NOT PROPAGATED**
   - `172.16.0.0/16` (Datacenter) $\rightarrow$ **BLACKHOLE / NOT PROPAGATED**
2. **Teaching TGW Route Table**:
   - `10.103.0.0/16` (Security Hub) $\rightarrow$ Allowed
   - `172.16.10.0/24` (DC Identity) $\rightarrow$ Routed to VPN Gateway
   - `10.102.0.0/16` (Research) $\rightarrow$ **NOT PROPAGATED**
3. **Research TGW Route Table**:
   - `10.103.10.0/24` (Admin Bastion) $\rightarrow$ Allowed (SSH with MFA)
   - `10.100.0.0/16` (Student VPC) $\rightarrow$ **BLACKHOLE**
   - `10.101.0.0/16` (Teaching VPC) $\rightarrow$ **BLACKHOLE**
