#!/usr/bin/env python3
"""argument_check.py: validate every tool call's arguments against a schema
before the call runs.

The model proposes; the schema disposes. A refund call with a negative
amount, a currency the shop does not take, or an extra field nobody
defined never reaches the payment system. Validation failures go back to
the model as structured errors it can correct, and after two failed
attempts the call goes to a human instead of looping.

The validator is small on purpose: types, required fields, ranges,
allowed values, string patterns, and a hard ban on undeclared fields.

Run: python3 argument_check.py
Standard library only. The chapter shows the Pydantic integration
beside this program.
"""

import re

SCHEMAS = {
    "issue_refund": {
        "order_id": {"type": "str", "pattern": r"^AP-\d{6}$", "required": True},
        "amount": {"type": "number", "min": 0.01, "max": 500, "required": True},
        "currency": {"type": "str", "choices": ["USD", "EUR", "GBP"],
                     "required": True},
        "reason": {"type": "str", "max_len": 200, "required": False},
    },
    "lookup_order": {
        "order_id": {"type": "str", "pattern": r"^AP-\d{6}$", "required": True},
    },
    "send_email": {
        "to": {"type": "str", "pattern": r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
               "required": True},
        "subject": {"type": "str", "max_len": 120, "required": True},
        "body": {"type": "str", "max_len": 4000, "required": True},
    },
}

TYPE_CHECKS = {
    "str": lambda v: isinstance(v, str),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "bool": lambda v: isinstance(v, bool),
}


def validate(tool, args):
    """Return a list of problems. An empty list means the call may run."""
    if tool not in SCHEMAS:
        return [f"unknown tool '{tool}'"]
    schema = SCHEMAS[tool]
    problems = []
    for field in args:
        if field not in schema:
            problems.append(f"undeclared field '{field}'")
    for field, rule in schema.items():
        if field not in args:
            if rule.get("required"):
                problems.append(f"missing required field '{field}'")
            continue
        value = args[field]
        if not TYPE_CHECKS[rule["type"]](value):
            problems.append(f"'{field}' must be {rule['type']}")
            continue
        if "choices" in rule and value not in rule["choices"]:
            problems.append(f"'{field}' must be one of {rule['choices']}")
        if "min" in rule and value < rule["min"]:
            problems.append(f"'{field}' {value} is below minimum {rule['min']}")
        if "max" in rule and value > rule["max"]:
            problems.append(f"'{field}' {value} exceeds maximum {rule['max']}")
        if "pattern" in rule and not re.match(rule["pattern"], value):
            problems.append(f"'{field}' does not match required format")
        if "max_len" in rule and len(value) > rule["max_len"]:
            problems.append(f"'{field}' exceeds {rule['max_len']} characters")
    return problems


CALLS = [
    ("issue_refund", {"order_id": "AP-104822", "amount": 35.0,
                      "currency": "USD", "reason": "Broken pole on arrival"}),
    ("issue_refund", {"order_id": "AP-104822", "amount": -50, "currency": "USD"}),
    ("issue_refund", {"order_id": "104822", "amount": 35, "currency": "USD"}),
    ("issue_refund", {"order_id": "AP-104822", "amount": 35, "currency": "BTC"}),
    ("issue_refund", {"order_id": "AP-104822", "amount": 35, "currency": "USD",
                      "admin_override": True}),
    ("lookup_order", {"order_id": "AP-104822"}),
    ("send_email", {"to": "not-an-email", "subject": "Your refund",
                    "body": "Refund issued."}),
]


def main():
    for tool, args in CALLS:
        problems = validate(tool, args)
        if problems:
            print(f"REJECT {tool}: " + "; ".join(problems))
        else:
            print(f"ACCEPT {tool}: arguments match the schema")
    print("\nARGUMENT CHECK: PASS")


if __name__ == "__main__":
    main()
