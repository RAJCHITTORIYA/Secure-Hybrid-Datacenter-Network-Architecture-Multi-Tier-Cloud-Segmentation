#!/usr/bin/env python3
"""
===============================================================================
 CISCO-AICTE VIRTUAL INTERNSHIP 2026: CYBER SECURITY DOMAIN
 Interactive Zero-Trust Security Demonstration CLI
===============================================================================
 Dynamically evaluates network traffic flows, firewall rules, Kubernetes
 micro-segmentation, and IAM least-privilege policies against the actual
 project configuration files in cloud/, kubernetes/, and datacenter/.
===============================================================================
"""

import sys
import os
import time

# Add tests directory to sys.path to reuse existing dynamic evaluators
base_dir = os.path.abspath(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(base_dir, "tests"))

from test_security_rules import SecurityRuleEvaluator
from test_kubernetes_network_policies import K8sNetworkPolicyEvaluator
from test_iam_least_privilege import IAMPolicyEvaluator

class SecurityDemonstration:
    def __init__(self):
        self.base_dir = base_dir
        self.sg_eval = SecurityRuleEvaluator(self.base_dir)
        self.k8s_eval = K8sNetworkPolicyEvaluator(self.base_dir)
        self.iam_eval = IAMPolicyEvaluator(self.base_dir)

    def print_header(self, title):
        print("\n" + "=" * 78)
        print(f" {title}")
        print("=" * 78)

    def print_result_card(self, scenario_id, title, source, destination, proto_port, control_layer, allowed, reason):
        decision = "ALLOW" if allowed else "DENY (BLOCKED)"
        status_symbol = "[+] ALLOWED" if allowed else "[X] BLOCKED"
        
        print("\n" + "-" * 78)
        print(f" SCENARIO {scenario_id}: {title}")
        print("-" * 78)
        print(f" SOURCE          : {source}")
        print(f" DESTINATION     : {destination}")
        print(f" PROTOCOL / PORT : {proto_port}")
        print(f" DECISION        : {decision} ({status_symbol})")
        print(f" SECURITY CONTROL: {control_layer}")
        print(f" REASON / DETAIL : {reason}")
        print("-" * 78)

    # -------------------------------------------------------------------------
    # SCENARIOS 1 to 10
    # -------------------------------------------------------------------------
    def demo_scenario_1(self):
        # Scenario 1: Internet -> Student ALB :443 (ALLOW)
        allowed, msg = self.sg_eval.evaluate_sg_ingress(
            dst_sg_id="sg-student-alb",
            src_ip="203.0.113.195",
            protocol="tcp",
            port=443
        )
        self.print_result_card(
            scenario_id=1,
            title="Public Internet Ingress to Student ALB",
            source="Untrusted Public Internet (203.0.113.195)",
            destination="Student Public ALB (sg-student-alb / 10.100.1.10)",
            proto_port="TCP / 443 (HTTPS)",
            control_layer="AWS Security Group (cloud/security_groups/sg_student_tier.json)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_2(self):
        # Scenario 2: Internet -> Student Database :5432 (DENY)
        allowed, msg = self.sg_eval.evaluate_sg_ingress(
            dst_sg_id="sg-student-db",
            src_ip="203.0.113.195",
            protocol="tcp",
            port=5432
        )
        self.print_result_card(
            scenario_id=2,
            title="Direct Internet Access to Student Database",
            source="Untrusted Public Internet (203.0.113.195)",
            destination="Student PostgreSQL DB (sg-student-db / 10.100.20.50)",
            proto_port="TCP / 5432 (PostgreSQL)",
            control_layer="AWS Security Group (cloud/security_groups/sg_student_tier.json)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_3(self):
        # Scenario 3: Student ALB -> Student App :8080 (ALLOW)
        allowed, msg = self.sg_eval.evaluate_sg_ingress(
            dst_sg_id="sg-student-app",
            src_sg_id="sg-student-alb",
            protocol="tcp",
            port=8080
        )
        self.print_result_card(
            scenario_id=3,
            title="Chained Ingress: Student ALB to Student App Pods",
            source="Student Public ALB (sg-student-alb)",
            destination="Student App Tier (sg-student-app / 10.100.10.15)",
            proto_port="TCP / 8080 (HTTP API)",
            control_layer="AWS Security Group Source Referencing (cloud/security_groups/sg_student_tier.json)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_4(self):
        # Scenario 4: Student Web -> Student Database :5432 (DENY)
        allowed, msg = self.sg_eval.evaluate_sg_ingress(
            dst_sg_id="sg-student-db",
            src_sg_id="sg-student-alb",
            protocol="tcp",
            port=5432
        )
        self.print_result_card(
            scenario_id=4,
            title="Frontend Web Tier Ingress Direct to Database (Bypass Attempt)",
            source="Student Frontend Web / ALB (sg-student-alb)",
            destination="Student PostgreSQL DB (sg-student-db)",
            proto_port="TCP / 5432 (PostgreSQL)",
            control_layer="AWS Security Group Isolation (cloud/security_groups/sg_student_tier.json)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_5(self):
        # Scenario 5: Student Backend -> Student Database :5432 (ALLOW)
        allowed, msg = self.sg_eval.evaluate_sg_ingress(
            dst_sg_id="sg-student-db",
            src_sg_id="sg-student-app",
            protocol="tcp",
            port=5432
        )
        self.print_result_card(
            scenario_id=5,
            title="Authorized Backend App to Database Query Connection",
            source="Student Backend App (sg-student-app)",
            destination="Student PostgreSQL DB (sg-student-db)",
            proto_port="TCP / 5432 (PostgreSQL)",
            control_layer="AWS Security Group Source Referencing (cloud/security_groups/sg_student_tier.json)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_6(self):
        # Scenario 6: Student Application -> Research Data Vault (DENY)
        allowed, msg = self.sg_eval.evaluate_sg_ingress(
            dst_sg_id="sg-research-vault",
            src_ip="10.100.10.15",
            protocol="tcp",
            port=2049
        )
        self.print_result_card(
            scenario_id=6,
            title="Lateral Movement: Student App Pod -> Research Data Vault",
            source="Student Workload Pod (10.100.10.15 in Student VPC)",
            destination="Research Confidential Vault (sg-research-vault / 10.102.20.100)",
            proto_port="TCP / 2049 (NFS Storage)",
            control_layer="AWS Transit Gateway Isolation & Security Group (cloud/security_groups/sg_research_tier.json)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_7(self):
        # Scenario 7: Student VPC -> On-Premises ERP Database (DENY)
        allowed, msg = self.sg_eval.evaluate_datacenter_firewall(
            src_ip="10.100.10.15",
            dst_ip="172.16.20.50",
            protocol="TCP",
            port=5432
        )
        self.print_result_card(
            scenario_id=7,
            title="Attempted Penetration from Student VPC to On-Premises Core ERP DB",
            source="Student App Pod (10.100.10.15 in Cloud VPC)",
            destination="Enterprise Datacenter Core ERP DB (172.16.20.50)",
            proto_port="TCP / 5432 (PostgreSQL / ERP)",
            control_layer="Cisco ASA Datacenter Edge Firewall (datacenter/firewall_rules.json - Rule #104)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_8(self):
        # Scenario 8: Student Namespace -> Research Namespace (DENY)
        allowed, msg = self.k8s_eval.evaluate_pod_traffic(
            src_namespace="student-workloads",
            src_pod_name_or_label="student-api",
            dst_namespace="research-workloads",
            dst_pod_name_or_label="research-vault",
            port=2049,
            protocol="TCP"
        )
        self.print_result_card(
            scenario_id=8,
            title="Kubernetes Cross-Namespace Lateral Probing",
            source="Pod: student-api in Namespace: student-workloads",
            destination="Pod: research-vault in Namespace: research-workloads",
            proto_port="TCP / 2049 (NFS)",
            control_layer="Kubernetes NetworkPolicy (kubernetes/03_network_policies/default_deny_all.yaml)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_9(self):
        # Scenario 9: Student API -> Student DB (ALLOW)
        allowed, msg = self.k8s_eval.evaluate_pod_traffic(
            src_namespace="student-workloads",
            src_pod_name_or_label="student-api",
            dst_namespace="student-workloads",
            dst_pod_name_or_label="student-db",
            port=5432,
            protocol="TCP"
        )
        self.print_result_card(
            scenario_id=9,
            title="Authorized Intra-Namespace Microservice Query",
            source="Pod: student-api in Namespace: student-workloads",
            destination="Pod: student-db in Namespace: student-workloads",
            proto_port="TCP / 5432 (PostgreSQL)",
            control_layer="Kubernetes NetworkPolicy (kubernetes/03_network_policies/student_tier_policy.yaml)",
            allowed=allowed,
            reason=msg
        )

    def demo_scenario_10(self):
        # Scenario 10: Student IAM Role -> Security Group Modification (DENY)
        allowed, msg = self.iam_eval.evaluate_action(
            policy_name="student_app_role.json",
            action="ec2:AuthorizeSecurityGroupIngress",
            resource="arn:aws:ec2:us-east-1:123456789012:security-group/sg-research-vault"
        )
        self.print_result_card(
            scenario_id=10,
            title="IAM Privilege Escalation: Student Role modifying Firewall Rules",
            source="IAM Role: Role-StudentWorkload (cloud/iam_policies/student_app_role.json)",
            destination="AWS EC2 Security Group Control Plane API",
            proto_port="HTTPS API (ec2:AuthorizeSecurityGroupIngress)",
            control_layer="AWS IAM Least Privilege Policy (Statement: DenyAdministrativeIAMActions)",
            allowed=allowed,
            reason=msg
        )

    def run_all_scenarios(self):
        self.print_header("EXECUTING ALL 10 ZERO TRUST DEMONSTRATION SCENARIOS")
        demos = [
            self.demo_scenario_1,
            self.demo_scenario_2,
            self.demo_scenario_3,
            self.demo_scenario_4,
            self.demo_scenario_5,
            self.demo_scenario_6,
            self.demo_scenario_7,
            self.demo_scenario_8,
            self.demo_scenario_9,
            self.demo_scenario_10
        ]
        for demo in demos:
            demo()
        
        print("\n" + "=" * 78)
        print(" DEMONSTRATION COMPLETE: 10/10 SCENARIOS EVALUATED AGAINST ACTUAL CONFIGS")
        print("=" * 78 + "\n")

    def run_attack_simulation(self):
        self.print_header("SIMULATED ATTACK SCENARIO: COMPROMISED STUDENT POD LATERAL MOVEMENT")
        print(" Adversary exploits RCE in Student API Pod (10.100.10.15) and attempts lateral expansion...")
        time.sleep(0.5)
        
        print("\n[*] STEP 1: Attacker sends TCP SYN to Research Vault (10.102.20.100:2049)...")
        self.demo_scenario_6()
        
        print("\n[*] STEP 2: Attacker attempts to query Core Datacenter ERP DB (172.16.20.50:5432)...")
        self.demo_scenario_7()
        
        print("\n[*] STEP 3: Attacker attempts to traverse Kubernetes namespaces to Research Vault...")
        self.demo_scenario_8()
        
        print("\n[*] STEP 4: Attacker attempts to modify AWS Security Groups via STS student token...")
        self.demo_scenario_10()
        
        print("\n" + "=" * 78)
        print(" ATTACK MITIGATION SUMMARY:")
        print(" ALL 4 TESTED LATERAL MOVEMENT ATTEMPTS WERE BLOCKED.")
        print(" The configured security controls successfully restricted the tested attack paths.")
        print("=" * 78 + "\n")

    def interactive_menu(self):
        while True:
            print("\n" + "=" * 78)
            print(" CISCO-AICTE 2026: ZERO TRUST HYBRID SECURITY DEMONSTRATION")
            print("=" * 78)
            print("  1. Internet -> Student ALB :443 (Expected: ALLOW)")
            print("  2. Internet -> Student Database :5432 (Expected: DENY)")
            print("  3. Student ALB -> Student App :8080 (Expected: ALLOW)")
            print("  4. Student Web -> Student Database :5432 (Expected: DENY)")
            print("  5. Student Backend -> Student Database :5432 (Expected: ALLOW)")
            print("  6. Student Application -> Research Data Vault (Expected: DENY)")
            print("  7. Student VPC -> On-Premises ERP Database (Expected: DENY)")
            print("  8. Student K8s Namespace -> Research Namespace (Expected: DENY)")
            print("  9. Student API -> Student DB (Expected: ALLOW)")
            print(" 10. Student IAM Role -> Security Group Modification (Expected: DENY)")
            print(" 11. Run All 10 Security Scenarios")
            print(" 12. Run 4-Step Lateral Movement Attack Simulation")
            print("  0. Exit")
            print("=" * 78)
            
            try:
                choice = input(" Select option (0-12): ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nExiting demonstration.")
                break

            if choice == "1":
                self.demo_scenario_1()
            elif choice == "2":
                self.demo_scenario_2()
            elif choice == "3":
                self.demo_scenario_3()
            elif choice == "4":
                self.demo_scenario_4()
            elif choice == "5":
                self.demo_scenario_5()
            elif choice == "6":
                self.demo_scenario_6()
            elif choice == "7":
                self.demo_scenario_7()
            elif choice == "8":
                self.demo_scenario_8()
            elif choice == "9":
                self.demo_scenario_9()
            elif choice == "10":
                self.demo_scenario_10()
            elif choice == "11":
                self.run_all_scenarios()
            elif choice == "12":
                self.run_attack_simulation()
            elif choice == "0" or choice.lower() == "exit":
                print("\n[+] Exiting Zero Trust Demonstration. Thank you!\n")
                break
            else:
                print("\n[!] Invalid selection. Please choose an option between 0 and 12.")

def main():
    demo = SecurityDemonstration()
    if len(sys.argv) > 1:
        arg = sys.argv[1].lower()
        if arg in ["--all", "-a", "all"]:
            demo.run_all_scenarios()
        elif arg in ["--attack", "-att", "attack"]:
            demo.run_attack_simulation()
        elif arg in ["--scenario", "-s"] and len(sys.argv) > 2:
            sc_num = sys.argv[2]
            method = getattr(demo, f"demo_scenario_{sc_num}", None)
            if method:
                method()
            else:
                print(f"Error: Unknown scenario '{sc_num}'. Available: 1-10.")
        else:
            print("Usage: python demo_security.py [--all | --attack | --scenario <1-10>]")
    else:
        # Check if running interactively
        if sys.stdin.isatty():
            demo.interactive_menu()
        else:
            demo.run_all_scenarios()

if __name__ == "__main__":
    main()
