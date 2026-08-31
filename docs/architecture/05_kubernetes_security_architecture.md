# Kubernetes Security & Zero Trust Micro-Segmentation

## 1. Kubernetes Threat Profile & Attack Surface
In containerized environments, default Kubernetes networking operates as a **flat, open network**: any pod in any namespace can send packets to any other pod or query the Kubernetes Master API server (`10.96.0.1:443`).

If an attacker exploits an application vulnerability (such as an unauthenticated Remote Code Execution or SQL Injection in a student portal container), they can:
1. Query the internal Kubernetes DNS server (`kube-dns`) to discover all cluster services.
2. Port-scan and connect to backend databases in other namespaces.
3. Access internal cloud metadata endpoints (`169.254.169.254`) or Kubernetes API service tokens mounted at `/var/run/secrets/kubernetes.io/serviceaccount`.

---

## 2. Layered Kubernetes Security Controls

### 2.1 Multi-Tenant Namespace Isolation
Workloads are isolated into distinct administrative namespaces:
- `student-workloads`: Unprivileged student web apps and assignments.
- `teaching-workloads`: LMS, faculty portals, and exam processing engines.
- `research-workloads`: High-security computational modeling containers.
- `security-monitoring`: Prometheus, Falco runtime monitors, and Fluentbit log forwarders.

### 2.2 Role-Based Access Control (RBAC)
- **Least Privilege Roles**: Developers are restricted to `view` and `create` pods/deployments strictly within their own namespace.
- **Cluster-Admin Restriction**: Cluster-wide privileges are forbidden for developer accounts and service accounts.
- **Automounter Token Disabled**: Default ServiceAccount token automounting is explicitly disabled on pods that do not require Kubernetes API access (`automountServiceAccountToken: false`).

### 2.3 Zero Trust NetworkPolicies (Micro-Segmentation)
1. **Default-Deny All**: Every namespace starts with a baseline `default-deny-all` NetworkPolicy that drops 100% of ingress and egress traffic.
2. **Explicit Whitelisting**:
   - Web pods only accept ingress on their HTTP port from the Ingress Controller.
   - Database pods only accept ingress on Port 5432 from backend application pods with matching label `app: student-api`.
   - All cross-namespace traffic is dropped by the Container Network Interface (CNI) eBPF/iptables engine.
3. **Egress Lockdown**: Workloads cannot initiate outbound connections to arbitrary Internet IPs or the cloud metadata service; egress is permitted only to CoreDNS (`UDP 53`) and the designated database pod.

### 2.4 Pod Security Standards (PSS)
Every workload enforces `restricted` Pod Security Standards:
- `runAsNonRoot: true` (Runs as UID 10001)
- `readOnlyRootFilesystem: true` (Prevents malware from persisting to container disk)
- `allowPrivilegeEscalation: false`
- `capabilities: drop: ["ALL"]`
