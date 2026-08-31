"""
Dynamic Kubernetes NetworkPolicy Evaluation Engine
Cisco–AICTE Virtual Internship 2026: Cyber Security Domain

Dynamically parses and evaluates standard Kubernetes NetworkPolicy YAML manifests
from kubernetes/03_network_policies/ against multi-tenant container traffic flows.
"""
import os
import yaml

class K8sNetworkPolicyEvaluator:
    def __init__(self, base_dir=None):
        if base_dir is None:
            base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        self.base_dir = base_dir
        self.policies = []
        self.namespaces = {}
        self._load_namespaces()
        self._load_policies()

    def _load_namespaces(self):
        """Loads namespace definitions and their labels from kubernetes/01_namespaces/"""
        ns_dir = os.path.join(self.base_dir, "kubernetes", "01_namespaces")
        if os.path.exists(ns_dir):
            for f in os.listdir(ns_dir):
                if f.endswith(".yaml") or f.endswith(".yml"):
                    path = os.path.join(ns_dir, f)
                    with open(path, "r", encoding="utf-8") as fp:
                        for doc in yaml.safe_load_all(fp):
                            if doc and doc.get("kind") == "Namespace":
                                name = doc.get("metadata", {}).get("name")
                                labels = doc.get("metadata", {}).get("labels", {})
                                if name:
                                    self.namespaces[name] = labels

    def _load_policies(self):
        """Dynamically loads and parses all NetworkPolicy manifests from kubernetes/03_network_policies/"""
        pol_dir = os.path.join(self.base_dir, "kubernetes", "03_network_policies")
        self.policies = []
        if os.path.exists(pol_dir):
            for f in os.listdir(pol_dir):
                if f.endswith(".yaml") or f.endswith(".yml"):
                    path = os.path.join(pol_dir, f)
                    with open(path, "r", encoding="utf-8") as fp:
                        for doc in yaml.safe_load_all(fp):
                            if doc and doc.get("kind") == "NetworkPolicy":
                                self.policies.append(doc)

    def _matches_pod_selector(self, selector, pod_labels):
        """Checks if a pod's labels match a podSelector"""
        if selector is None or selector == {}:
            return True
        match_labels = selector.get("matchLabels", {})
        if not match_labels:
            return True
        for k, v in match_labels.items():
            if pod_labels.get(k) != v:
                return False
        return True

    def _matches_namespace_selector(self, selector, ns_name):
        """Checks if a namespace's labels match a namespaceSelector"""
        if selector is None or selector == {}:
            return True
        match_labels = selector.get("matchLabels", {})
        if not match_labels:
            return True
        ns_labels = self.namespaces.get(ns_name, {"kubernetes.io/metadata.name": ns_name})
        for k, v in match_labels.items():
            if ns_labels.get(k) != v:
                return False
        return True

    def _matches_port(self, rule_ports, target_port, target_proto="TCP"):
        """Checks if a port/protocol matches rule ports"""
        if not rule_ports:
            return True
        for p in rule_ports:
            proto = p.get("protocol", "TCP").upper()
            port_val = p.get("port")
            if proto == target_proto.upper():
                if port_val is None or int(port_val) == int(target_port):
                    return True
        return False

    def evaluate_ingress(self, src_ns, src_pod_labels, dst_ns, dst_pod_labels, port, protocol="TCP"):
        """
        Dynamically evaluates whether ingress traffic to dst_pod in dst_ns is permitted by dst_ns NetworkPolicies.
        """
        # Find all policies in dst_ns that select dst_pod
        matching_policies = []
        for pol in self.policies:
            if pol.get("metadata", {}).get("namespace") == dst_ns:
                spec = pol.get("spec", {})
                if self._matches_pod_selector(spec.get("podSelector"), dst_pod_labels):
                    types = spec.get("policyTypes", ["Ingress"])
                    if "Ingress" in types:
                        matching_policies.append(pol)

        # If no policy selects dst_pod for Ingress, ingress is unisolated (allowed by default in K8s)
        if not matching_policies:
            return True, f"No NetworkPolicy isolates ingress on destination pod in namespace '{dst_ns}'"

        # If isolated, at least one policy must explicitly allow the ingress traffic
        for pol in matching_policies:
            pol_name = pol.get("metadata", {}).get("name", "unnamed")
            ingress_rules = pol.get("spec", {}).get("ingress", [])
            for rule in ingress_rules:
                # Check ports
                if not self._matches_port(rule.get("ports", []), port, protocol):
                    continue

                from_clauses = rule.get("from", [])
                if not from_clauses:
                    # An ingress rule with no 'from' allows all sources matching the port
                    return True, f"Allowed by policy '{pol_name}' (rule with empty 'from' allows all sources)"

                for fc in from_clauses:
                    has_pod_sel = "podSelector" in fc
                    has_ns_sel = "namespaceSelector" in fc

                    if has_ns_sel and has_pod_sel:
                        # Cross-namespace pod selector
                        if self._matches_namespace_selector(fc["namespaceSelector"], src_ns) and \
                           self._matches_pod_selector(fc["podSelector"], src_pod_labels):
                            return True, f"Allowed by policy '{pol_name}' (matched namespaceSelector and podSelector)"
                    elif has_ns_sel:
                        # Entire namespace allowed
                        if self._matches_namespace_selector(fc["namespaceSelector"], src_ns):
                            return True, f"Allowed by policy '{pol_name}' (matched namespaceSelector)"
                    elif has_pod_sel:
                        # Intra-namespace pod selector
                        if src_ns == dst_ns and self._matches_pod_selector(fc["podSelector"], src_pod_labels):
                            return True, f"Allowed by policy '{pol_name}' (matched intra-namespace podSelector)"

        return False, f"DENIED: Destination pod in '{dst_ns}' is isolated and no ingress rule permitted traffic from '{src_ns}' on port {port}"

    def evaluate_egress(self, src_ns, src_pod_labels, dst_ns, dst_pod_labels, port, protocol="TCP"):
        """
        Dynamically evaluates whether egress traffic from src_pod in src_ns is permitted by src_ns NetworkPolicies.
        """
        matching_policies = []
        for pol in self.policies:
            if pol.get("metadata", {}).get("namespace") == src_ns:
                spec = pol.get("spec", {})
                if self._matches_pod_selector(spec.get("podSelector"), src_pod_labels):
                    types = spec.get("policyTypes", [])
                    if "Egress" in types:
                        matching_policies.append(pol)

        # If no policy isolates egress, it's allowed
        if not matching_policies:
            return True, f"No NetworkPolicy isolates egress on source pod in namespace '{src_ns}'"

        for pol in matching_policies:
            pol_name = pol.get("metadata", {}).get("name", "unnamed")
            egress_rules = pol.get("spec", {}).get("egress", [])
            for rule in egress_rules:
                if not self._matches_port(rule.get("ports", []), port, protocol):
                    continue

                to_clauses = rule.get("to", [])
                if not to_clauses:
                    return True, f"Allowed by policy '{pol_name}' (empty 'to' allows all destinations)"

                for tc in to_clauses:
                    has_pod_sel = "podSelector" in tc
                    has_ns_sel = "namespaceSelector" in tc

                    if has_ns_sel and has_pod_sel:
                        if self._matches_namespace_selector(tc["namespaceSelector"], dst_ns) and \
                           self._matches_pod_selector(tc["podSelector"], dst_pod_labels):
                            return True, f"Allowed by policy '{pol_name}' (matched namespaceSelector and podSelector)"
                    elif has_ns_sel:
                        if self._matches_namespace_selector(tc["namespaceSelector"], dst_ns):
                            return True, f"Allowed by policy '{pol_name}' (matched namespaceSelector)"
                    elif has_pod_sel:
                        if src_ns == dst_ns and self._matches_pod_selector(tc["podSelector"], dst_pod_labels):
                            return True, f"Allowed by policy '{pol_name}' (matched intra-namespace podSelector)"

        return False, f"DENIED: Source pod in '{src_ns}' is isolated and no egress rule permitted traffic to '{dst_ns}' on port {port}"

    def evaluate_pod_traffic(self, src_namespace, src_pod_name_or_label, dst_namespace, dst_pod_name_or_label, port, protocol="TCP"):
        """
        Unified evaluation checking both source egress isolation and destination ingress isolation.
        Both must allow for the connection to succeed (Kubernetes standard behavior).
        """
        # Convert simple names into label dicts if needed
        src_labels = {"app": src_pod_name_or_label} if isinstance(src_pod_name_or_label, str) else src_pod_name_or_label
        dst_labels = {"app": dst_pod_name_or_label} if isinstance(dst_pod_name_or_label, str) else dst_pod_name_or_label

        # 1. Evaluate Egress at Source Pod
        egress_ok, egress_msg = self.evaluate_egress(src_namespace, src_labels, dst_namespace, dst_labels, port, protocol)
        if not egress_ok:
            return False, f"EGRESS BLOCKED: {egress_msg}"

        # 2. Evaluate Ingress at Destination Pod
        ingress_ok, ingress_msg = self.evaluate_ingress(src_namespace, src_labels, dst_namespace, dst_labels, port, protocol)
        if not ingress_ok:
            return False, f"INGRESS BLOCKED: {ingress_msg}"

        return True, f"ALLOWED: Egress permitted ({egress_msg}) and Ingress permitted ({ingress_msg})"
