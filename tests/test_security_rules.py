"""
Security Rules Evaluation Engine
Evaluates AWS Security Group and VPC Route Table definitions against network traffic tuples:
(src_ip, src_sg, dst_ip, dst_sg, protocol, port)
"""
import json
import ipaddress
import os

class SecurityRuleEvaluator:
    def __init__(self, base_dir=None):
        if base_dir is None:
            base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        self.base_dir = base_dir
        self.security_groups = {}
        self.vpc_configs = {}
        self.firewall_rules = {}
        self._load_configs()

    def _load_configs(self):
        # Load Security Groups
        sg_dir = os.path.join(self.base_dir, "cloud", "security_groups")
        for f in os.listdir(sg_dir):
            if f.endswith(".json"):
                with open(os.path.join(sg_dir, f), "r") as fp:
                    data = json.load(fp)
                    for sg in data.get("security_groups", []):
                        self.security_groups[sg["group_id"]] = sg

        # Load VPCs
        vpc_dir = os.path.join(self.base_dir, "cloud", "vpc")
        for f in os.listdir(vpc_dir):
            if f.endswith(".json"):
                with open(os.path.join(vpc_dir, f), "r") as fp:
                    data = json.load(fp)
                    self.vpc_configs[data["vpc_id"]] = data

        # Load DC Firewall
        fw_file = os.path.join(self.base_dir, "datacenter", "firewall_rules.json")
        with open(fw_file, "r") as fp:
            self.firewall_rules = json.load(fp)

    def evaluate_sg_ingress(self, dst_sg_id, src_sg_id=None, src_ip=None, protocol="tcp", port=80):
        if dst_sg_id not in self.security_groups:
            return False, f"Destination SG {dst_sg_id} not found"
        
        sg = self.security_groups[dst_sg_id]
        for rule in sg.get("inbound_rules", []):
            if rule["protocol"].lower() != protocol.lower():
                continue
            if not (rule["from_port"] <= port <= rule["to_port"]):
                continue
            
            # Check source SG reference
            if "source_group_id" in rule:
                if src_sg_id and rule["source_group_id"] == src_sg_id:
                    return True, f"Allowed by rule: {rule.get('description', '')}"
            
            # Check source CIDR
            if "source" in rule or "source_cidr" in rule:
                cidr_str = rule.get("source") or rule.get("source_cidr")
                if cidr_str == "0.0.0.0/0":
                    return True, f"Allowed from 0.0.0.0/0: {rule.get('description', '')}"
                if src_ip:
                    src_net = ipaddress.ip_network(cidr_str)
                    src_addr = ipaddress.ip_address(src_ip)
                    if src_addr in src_net:
                        return True, f"Allowed from source CIDR {cidr_str}: {rule.get('description', '')}"

        return False, f"No matching inbound rule in {dst_sg_id} for port {port}"

    def evaluate_datacenter_firewall(self, src_ip, dst_ip, protocol="TCP", port=636):
        src_addr = ipaddress.ip_address(src_ip)
        dst_addr = ipaddress.ip_address(dst_ip)
        
        for rule in self.firewall_rules.get("rules", []):
            rule_src = ipaddress.ip_network(rule["source_cidr"])
            rule_dst = ipaddress.ip_network(rule["destination_cidr"])
            
            if src_addr in rule_src and dst_addr in rule_dst:
                if rule["protocol"] == "ANY" or rule["protocol"].lower() == protocol.lower():
                    if not rule.get("ports") or port in rule.get("ports"):
                        if rule["action"] == "ALLOW":
                            return True, f"Firewall Rule #{rule['rule_id']} ALLOW: {rule['description']}"
                        else:
                            return False, f"Firewall Rule #{rule['rule_id']} DENY: {rule['description']}"

        return False, "Default firewall action DENY_AND_LOG"
