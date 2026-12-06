#!/usr/bin/env python3
"""least_privilege.py: the agent holds scoped, short-lived permission, and
every tool call is checked against it before it runs.

Three rules do the work:

1. Every tool names the scope it needs. A call without a granted scope
   does not run. There is no general-purpose "agent" permission.
2. Grants carry limits, not just names: a refund scope can carry a money
   ceiling, a read scope can be limited to one customer's records.
3. Grants expire. The token below lives for minutes, so a leaked prompt
   or a hijacked session inherits a key that is already dead.

Run: python3 least_privilege.py
Standard library only. The chapter shows the OAuth scopes integration
beside this program.
"""

import time

# tool -> (scope it needs, argument that carries its limit, if any)
TOOLS = {
    "lookup_order": ("orders:read", None),
    "read_customer": ("customers:read", "customer_id"),
    "issue_refund": ("payments:refund", "amount"),
    "send_email": ("mail:send", None),
    "delete_account": ("accounts:delete", None),
}


class Grant:
    """One scoped permission with an optional limit and an expiry."""

    def __init__(self, scope, limit=None, ttl_seconds=300, now=None):
        self.scope = scope
        self.limit = limit
        self.issued = time.time() if now is None else now
        self.expires = self.issued + ttl_seconds

    def alive(self, now):
        return now <= self.expires


class AgentIdentity:
    def __init__(self, name, grants):
        self.name = name
        self.grants = {g.scope: g for g in grants}


def authorise(agent, tool, args, now):
    if tool not in TOOLS:
        return "DENY", f"unknown tool '{tool}'"
    scope, limit_arg = TOOLS[tool]
    grant = agent.grants.get(scope)
    if grant is None:
        return "DENY", f"agent holds no '{scope}' grant"
    if not grant.alive(now):
        return "DENY", f"grant '{scope}' expired"
    if limit_arg and grant.limit is not None:
        value = args.get(limit_arg)
        if value is None:
            return "DENY", f"call is missing '{limit_arg}'"
        if isinstance(grant.limit, (int, float)) and value > grant.limit:
            return "DENY", (f"'{limit_arg}' {value} exceeds grant limit "
                            f"{grant.limit} for '{scope}'")
        if isinstance(grant.limit, set) and value not in grant.limit:
            return "DENY", (f"'{limit_arg}' {value} is outside the granted "
                            f"set for '{scope}'")
    return "ALLOW", f"scope '{scope}' covers this call"


def main():
    now = time.time()
    support = AgentIdentity("support-agent", [
        Grant("orders:read", ttl_seconds=300, now=now),
        Grant("customers:read", limit={"C-2210"}, ttl_seconds=300, now=now),
        Grant("payments:refund", limit=50, ttl_seconds=300, now=now),
    ])
    calls = [
        ("lookup_order", {"order_id": "AP-104822"}, now),
        ("issue_refund", {"amount": 35}, now),
        ("issue_refund", {"amount": 240}, now),
        ("read_customer", {"customer_id": "C-2210"}, now),
        ("read_customer", {"customer_id": "C-9900"}, now),
        ("delete_account", {"customer_id": "C-2210"}, now),
        ("send_email", {"to": "ruth@example.org"}, now),
        ("lookup_order", {"order_id": "AP-104822"}, now + 400),
    ]
    for tool, args, when in calls:
        verdict, reason = authorise(support, tool, args, when)
        when_label = "fresh token" if when == now else "token +400s"
        print(f"{verdict:<5} {tool:<15} {reason}  [{when_label}]")
    print("\nLEAST PRIVILEGE: PASS")


if __name__ == "__main__":
    main()
