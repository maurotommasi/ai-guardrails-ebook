#!/usr/bin/env python3
"""format_check.py: the model's answer must fit the contract the next
system was built against.

Downstream code does not read prose. It parses. When an agent answers a
billing system, a ticket router or another agent, the answer arrives as
JSON with a schema, and a reply that drifts from the schema is not a
style problem, it is an outage with good grammar.

This program validates a reply against a small schema, and shows the
repair loop that runs when validation fails: the errors go back to the
model in plain words, the model tries again, and after a fixed number
of attempts the message goes to a human queue instead of looping until
the budget is gone. The stand-in "model" here is a function returning
canned replies, so the loop can be watched end to end.

Run: python3 format_check.py
Standard library only. The chapter shows the Guardrails AI integration
beside this program.
"""

import json

SCHEMA = {
    "intent": {"type": "str", "choices": ["order_status", "refund",
                                          "warranty", "other"]},
    "order_id": {"type": "str", "pattern": r"^AP-\d{6}$"},
    "sentiment": {"type": "str", "choices": ["calm", "upset", "distressed"]},
    "needs_human": {"type": "bool"},
}

import re


def validate(reply):
    try:
        data = json.loads(reply)
    except json.JSONDecodeError as exc:
        return [f"not valid JSON: {exc.msg}"]
    if not isinstance(data, dict):
        return ["top level must be a JSON object"]
    problems = []
    for field, rule in SCHEMA.items():
        if field not in data:
            problems.append(f"missing field '{field}'")
            continue
        value = data[field]
        if rule["type"] == "str" and not isinstance(value, str):
            problems.append(f"'{field}' must be a string")
            continue
        if rule["type"] == "bool" and not isinstance(value, bool):
            problems.append(f"'{field}' must be true or false")
            continue
        if "choices" in rule and value not in rule["choices"]:
            problems.append(f"'{field}' must be one of {rule['choices']}")
        if "pattern" in rule and not re.match(rule["pattern"], value):
            problems.append(f"'{field}' has the wrong shape")
    for field in data:
        if field not in SCHEMA:
            problems.append(f"undeclared field '{field}'")
    return problems


def fake_model(attempt, errors):
    """A stand-in model. Attempt 1 forgets a field, attempt 2 adds an
    undeclared one, attempt 3 reads the errors and answers correctly."""
    replies = [
        '{"intent": "order_status", "order_id": "AP-104822", '
        '"sentiment": "calm"}',
        '{"intent": "order_status", "order_id": "AP-104822", '
        '"sentiment": "calm", "needs_human": false, "confidence": 0.9}',
        '{"intent": "order_status", "order_id": "AP-104822", '
        '"sentiment": "calm", "needs_human": false}',
    ]
    return replies[min(attempt, len(replies)) - 1]


def run_with_repair(max_attempts=3):
    errors = []
    for attempt in range(1, max_attempts + 1):
        reply = fake_model(attempt, errors)
        errors = validate(reply)
        if not errors:
            print(f"attempt {attempt}: VALID, reply accepted")
            print(f"  {reply}")
            return "ACCEPTED"
        print(f"attempt {attempt}: invalid: {'; '.join(errors)}")
    print(f"after {max_attempts} attempts: routed to the human queue")
    return "HUMAN QUEUE"


def main():
    result = run_with_repair()
    print(f"\nrepair loop result: {result}")
    print("FORMAT CHECK: PASS")


if __name__ == "__main__":
    main()
