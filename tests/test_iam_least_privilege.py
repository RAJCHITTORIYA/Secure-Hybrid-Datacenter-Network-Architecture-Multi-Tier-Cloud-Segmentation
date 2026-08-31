"""
IAM Least-Privilege & Policy Simulation Engine
Evaluates IAM statements (Allow/Deny, Actions, Resources, Conditions) against authorization requests.
"""
import json
import os
import fnmatch

class IAMPolicyEvaluator:
    def __init__(self, base_dir=None):
        if base_dir is None:
            base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        self.base_dir = base_dir
        self.policies = {}
        self._load_policies()

    def _load_policies(self):
        iam_dir = os.path.join(self.base_dir, "cloud", "iam_policies")
        if os.path.exists(iam_dir):
            for f in os.listdir(iam_dir):
                if f.endswith(".json"):
                    with open(os.path.join(iam_dir, f), "r") as fp:
                        self.policies[f] = json.load(fp)

    def evaluate_action(self, policy_name, action, resource, context=None):
        """
        Evaluates an action against an IAM policy.
        AWS IAM evaluation logic:
        1. Explicit Deny overrides any Allow.
        2. Explicit Allow is required.
        3. Default is Deny.
        """
        if context is None:
            context = {}

        if policy_name not in self.policies:
            return False, f"Policy '{policy_name}' not found"

        policy = self.policies[policy_name]
        is_allowed = False
        allow_reason = ""

        # First pass: check explicit Deny
        for stmt in policy.get("Statement", []):
            if stmt.get("Effect") == "Deny":
                actions = stmt.get("Action")
                if isinstance(actions, str):
                    actions = [actions]
                resources = stmt.get("Resource")
                if isinstance(resources, str):
                    resources = [resources]

                action_match = any(fnmatch.fnmatch(action.lower(), a.lower()) for a in actions)
                resource_match = any(fnmatch.fnmatch(resource.lower(), r.lower()) for r in resources)

                # Check Condition if present
                condition_triggered = True
                if "Condition" in stmt:
                    # e.g., MFA check
                    if "BoolIfExists" in stmt["Condition"] and "aws:MultiFactorAuthPresent" in stmt["Condition"]["BoolIfExists"]:
                        mfa_present = context.get("mfa_present", False)
                        expected = stmt["Condition"]["BoolIfExists"]["aws:MultiFactorAuthPresent"]
                        condition_triggered = (str(mfa_present).lower() == expected.lower())

                if action_match and resource_match and condition_triggered:
                    return False, f"EXPLICIT DENY: Denied by statement '{stmt.get('Sid', 'Unnamed')}'"

        # Second pass: check explicit Allow
        for stmt in policy.get("Statement", []):
            if stmt.get("Effect") == "Allow":
                actions = stmt.get("Action")
                if isinstance(actions, str):
                    actions = [actions]
                resources = stmt.get("Resource")
                if isinstance(resources, str):
                    resources = [resources]

                action_match = any(fnmatch.fnmatch(action.lower(), a.lower()) for a in actions)
                resource_match = any(fnmatch.fnmatch(resource.lower(), r.lower()) for r in resources)

                if action_match and resource_match:
                    is_allowed = True
                    allow_reason = f"EXPLICIT ALLOW: Permitted by statement '{stmt.get('Sid', 'Unnamed')}'"

        if is_allowed:
            return True, allow_reason
        return False, "IMPLICIT DENY: No matching Allow statement found in least-privilege policy"
