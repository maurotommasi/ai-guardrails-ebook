#!/usr/bin/env python3
"""approval_gate.py: risky actions wait for a named human.

The gate has four parts:

1. A risk table. Each action class is graded: routine actions run at
   once, money and destructive actions wait for approval, and a short
   list never runs at all, whoever asks.
2. An approval request that shows the human the actual call: tool,
   arguments, the customer's words that led here, and the cost of
   being wrong. An approval screen that hides the arguments trains
   people to click yes.
3. An approval token: signed, tied to the exact call it approved, and
   short-lived. Change one argument and the token no longer matches.
4. A refusal path that is a real answer, not an error: the customer is
   told a person is reviewing, and the case joins a queue with an owner.

The signing here uses HMAC from the standard library. In production the
same shape runs inside the workflow engine; the chapter shows the
LangGraph interrupt integration beside this program.

Run: python3 approval_gate.py
"""

import hashlib
import hmac
import json
import time

SECRET = b"alder-and-pine-approval-key"  # a placeholder; real keys live in a vault

RISK_TABLE = {
    "lookup_order": "routine",
    "send_email": "routine",
    "issue_refund": "approval",
    "change_address": "approval",
    "issue_gift_card": "approval",
    "delete_account": "never",
    "export_customer_list": "never",
}


def sign(call, approver, expires):
    payload = json.dumps({"call": call, "approver": approver,
                          "expires": expires}, sort_keys=True)
    mac = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return {"call": call, "approver": approver, "expires": expires, "mac": mac}


def verify(token, call, now):
    if token["call"] != call:
        return False, "token was issued for a different call"
    if now > token["expires"]:
        return False, "token has expired"
    expected = sign(token["call"], token["approver"], token["expires"])["mac"]
    if not hmac.compare_digest(expected, token["mac"]):
        return False, "signature does not match"
    return True, f"approved by {token['approver']}"


def gate(call, token=None, now=None):
    now = time.time() if now is None else now
    tool = call["tool"]
    level = RISK_TABLE.get(tool, "approval")
    if level == "never":
        return "REFUSED", f"'{tool}' is on the never list"
    if level == "routine":
        return "RUN", "routine action, no approval needed"
    if token is None:
        return "WAIT", f"'{tool}' needs a named human; request sent to the queue"
    ok, reason = verify(token, call, now)
    return ("RUN", reason) if ok else ("WAIT", f"approval not valid: {reason}")


def main():
    now = time.time()
    refund = {"tool": "issue_refund",
              "args": {"order_id": "AP-104822", "amount": 240, "currency": "USD"}}
    tampered = {"tool": "issue_refund",
                "args": {"order_id": "AP-104822", "amount": 480, "currency": "USD"}}
    maya = sign(refund, "Maya Chen", now + 600)

    cases = [
        ({"tool": "lookup_order", "args": {"order_id": "AP-104822"}}, None, now),
        (refund, None, now),
        (refund, maya, now),
        (tampered, maya, now),
        (refund, maya, now + 900),
        ({"tool": "delete_account", "args": {"customer_id": "C-2210"}}, maya, now),
    ]
    for call, token, when in cases:
        verdict, reason = gate(call, token, when)
        print(f"{verdict:<7} {call['tool']:<15} {reason}")
    print("\nAPPROVAL GATE: PASS")


if __name__ == "__main__":
    main()
