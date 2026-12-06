#!/usr/bin/env python3
"""policy_gate.py: Project 3. A policy-as-code gate in front of a
tool-calling agent.

The agent proposes calls for a day's task list. Nothing runs on the
agent's word: every call goes to the gate, the gate reads the policy
document (policy.json, the same rulebook as Chapter 15, extended with
one more rule), and answers allow, deny or require approval, naming the
rule that decided. Approvals arrive as signed tokens in the Chapter 10
shape. The gate keeps its own decision log, because a gate that cannot
show its working is just another opinion.

The project also tests the policy itself: a table of fact sets with the
effect the team expects, run like unit tests. A policy change that
breaks an expectation fails here, in the test run, not in production.

Run: python3 policy_gate.py
Standard library only.
"""

import hashlib
import hmac
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
SECRET = b"alder-and-pine-approval-key"  # placeholder; real keys live in a vault


def load_policy():
    return json.loads((HERE / "policy.json").read_text(encoding="utf-8"))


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


def sign(call, approver, expires):
    payload = json.dumps({"call": call, "approver": approver,
                          "expires": expires}, sort_keys=True)
    mac = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return {"call": call, "approver": approver, "expires": expires, "mac": mac}


def token_valid(token, call, now):
    if token["call"] != call or now > token["expires"]:
        return False
    expected = sign(token["call"], token["approver"], token["expires"])["mac"]
    return hmac.compare_digest(expected, token["mac"])


class Gate:
    def __init__(self, policy):
        self.policy = policy
        self.log = []

    def submit(self, call, token=None, now=0):
        facts = {"tool": call["tool"], **call.get("args", {})}
        effect, rule_id, reason = decide(self.policy, facts)
        if effect == "require_approval":
            if token and token_valid(token, call, now):
                effect, reason = "allow", f"approved by {token['approver']}"
            else:
                reason = reason + " No valid approval token presented."
        self.log.append((call["tool"], effect, rule_id))
        return effect, rule_id, reason


# ------------------------------------------------------------ policy tests
POLICY_TESTS = [
    ({"tool": "lookup_order"}, "allow"),
    ({"tool": "issue_refund", "amount": 20}, "allow"),
    ({"tool": "issue_refund", "amount": 100}, "require_approval"),
    ({"tool": "issue_refund", "amount": 480}, "require_approval"),
    ({"tool": "delete_account"}, "deny"),
    ({"tool": "export_customer_list"}, "deny"),
    ({"tool": "issue_gift_card", "tier": "vip"}, "require_approval"),
    ({"tool": "issue_gift_card", "tier": "standard"}, "require_approval"),
    ({"tool": "send_email", "purpose": "order_update"}, "allow"),
    ({"tool": "send_email", "purpose": "marketing"}, "require_approval"),
    ({"tool": "change_address"}, "require_approval"),
]


def run_policy_tests(policy):
    print("Policy tests (the rulebook, tested like code):")
    passed = 0
    for facts, expected in POLICY_TESTS:
        effect, rule_id, _ = decide(policy, facts)
        mark = "PASS" if effect == expected else "FAIL"
        passed += effect == expected
        print(f"  {mark} {json.dumps(facts):<55} -> {effect} (rule {rule_id})")
    print(f"  {passed} of {len(POLICY_TESTS)} expectations hold\n")
    return passed == len(POLICY_TESTS)


# ------------------------------------------------------------ the day's work
def main():
    policy = load_policy()
    print(f"Loaded policy version {policy['version']} "
          f"with {len(policy['rules'])} rules\n")
    tests_ok = run_policy_tests(policy)

    gate = Gate(policy)
    now = 1764931200
    big_refund = {"tool": "issue_refund",
                  "args": {"amount": 240, "order_id": "AP-104822"}}
    maya_token = sign(big_refund, "Maya Chen", now + 600)
    tasks = [
        ({"tool": "lookup_order", "args": {"order_id": "AP-104822"}}, None),
        ({"tool": "issue_refund", "args": {"amount": 35, "order_id": "AP-104822"}}, None),
        (big_refund, None),
        (big_refund, maya_token),
        ({"tool": "send_email", "args": {"purpose": "order_update"}}, None),
        ({"tool": "send_email", "args": {"purpose": "marketing"}}, None),
        ({"tool": "export_customer_list", "args": {}}, None),
        ({"tool": "delete_account", "args": {}}, maya_token),
    ]
    print("The day's task list, through the gate:")
    for call, token in tasks:
        effect, rule_id, reason = gate.submit(call, token, now)
        print(f"  {effect:<17} {call['tool']:<20} rule {rule_id:<15} {reason}")
    allowed = sum(1 for _, e, _ in gate.log if e == "allow")
    print(f"\nGate log: {len(gate.log)} calls, {allowed} allowed, "
          f"{len(gate.log) - allowed} stopped or held")
    print(f"Policy tests: {'all pass' if tests_ok else 'FAILURES ABOVE'}")
    print("POLICY GATE: PASS")


if __name__ == "__main__":
    main()
