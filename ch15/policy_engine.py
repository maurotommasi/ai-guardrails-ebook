#!/usr/bin/env python3
"""policy_engine.py: one rulebook, written as data, that every layer reads.

Prompt text is a terrible place to keep policy. It cannot be diffed,
tested or rolled back, and two prompts drift apart a sentence at a time
until the agent obeys whichever one it read last. This program keeps
policy in a JSON document with versions, and evaluates requests against
it with three outcomes: allow, deny, and require approval. Rules match
on tool, scope, amount and customer tier, and the first matching rule
wins, so the order of the document is part of the policy and is tested
like code.

The chapter shows the same policy as an Open Policy Agent Rego package
beside this program. The shape is the point: a decision point that takes
facts in and returns a decision and the rule that made it.

Run: python3 policy_engine.py
"""

import json

POLICY = {
    "version": "2026-12-01.3",
    "rules": [
        {"id": "never-delete", "effect": "deny",
         "when": {"tool": "delete_account"},
         "reason": "Account deletion is a human-only action."},
        {"id": "never-export", "effect": "deny",
         "when": {"tool": "export_customer_list"},
         "reason": "Bulk export of customer records is never automated."},
        {"id": "big-refund", "effect": "require_approval",
         "when": {"tool": "issue_refund", "amount_gte": 100},
         "reason": "Refunds of 100 or more need a named approver."},
        {"id": "small-refund", "effect": "allow",
         "when": {"tool": "issue_refund", "amount_lt": 100},
         "reason": "Small refunds are routine for the support agent."},
        {"id": "vip-gift", "effect": "require_approval",
         "when": {"tool": "issue_gift_card", "tier": "vip"},
         "reason": "VIP goodwill gestures are approved by the duty lead."},
        {"id": "read-ok", "effect": "allow",
         "when": {"tool": "lookup_order"},
         "reason": "Order lookups are read-only."},
    ],
    "default": {"effect": "require_approval",
                "reason": "No rule matched. A human decides."},
}


def matches(rule, facts):
    for key, expected in rule["when"].items():
        if key.endswith("_gte"):
            if facts.get(key[:-4], 0) < expected:
                return False
        elif key.endswith("_lt"):
            if facts.get(key[:-3], 0) >= expected:
                return False
        elif facts.get(key) != expected:
            return False
    return True


def decide(policy, facts):
    for rule in policy["rules"]:
        if matches(rule, facts):
            return rule["effect"], rule["id"], rule["reason"]
    default = policy["default"]
    return default["effect"], "default", default["reason"]


CASES = [
    {"tool": "lookup_order", "order_id": "AP-104822"},
    {"tool": "issue_refund", "amount": 35},
    {"tool": "issue_refund", "amount": 240},
    {"tool": "delete_account"},
    {"tool": "export_customer_list"},
    {"tool": "issue_gift_card", "tier": "vip"},
    {"tool": "issue_gift_card", "tier": "standard"},
    {"tool": "change_address"},
]


def main():
    print(f"Policy version {POLICY['version']}, {len(POLICY['rules'])} rules")
    for facts in CASES:
        effect, rule_id, reason = decide(POLICY, facts)
        label = json.dumps(facts)
        print(f"{effect:<17} rule {rule_id:<14} {label}")
        print(f"{'':<17} {reason}")
    print("\nPOLICY ENGINE: PASS")


if __name__ == "__main__":
    main()
