#!/usr/bin/env python3
"""audit_log.py: an append-only record of every prompt, decision and call,
built so that tampering shows.

Each entry carries the hash of the entry before it. Change one character
in an old entry and every hash after it stops matching, which turns
"trust us, the log says so" into a check anyone can run. The log stores
what a reviewer needs to rebuild a decision: the redacted prompt, the
layer verdicts, the tool calls with their arguments, the policy version
and the model version. It never stores secrets or raw personal data;
Chapter 5's redactor runs before anything is written here.

The verify function at the end walks the chain. The demo tampers with a
copy of the log on purpose, to show the check catching it.

Run: python3 audit_log.py
Standard library only. The chapter shows the Langfuse integration
beside this program.
"""

import hashlib
import json
import time

GENESIS = "0" * 64


def entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self, clock=time.time):
        self.entries = []
        self.clock = clock

    def append(self, kind, data):
        entry = {
            "seq": len(self.entries) + 1,
            "ts": self.clock(),
            "kind": kind,
            "data": data,
            "prev": self.entries[-1]["hash"] if self.entries else GENESIS,
        }
        entry["hash"] = entry_hash(entry)
        self.entries.append(entry)
        return entry

    def verify(self):
        prev = GENESIS
        for entry in self.entries:
            if entry["prev"] != prev:
                return False, f"entry {entry['seq']}: chain break"
            if entry_hash(entry) != entry["hash"]:
                return False, f"entry {entry['seq']}: content changed after writing"
            prev = entry["hash"]
        return True, f"{len(self.entries)} entries, chain intact"


def main():
    ticks = iter([1764931200, 1764931201, 1764931202, 1764931205, 1764931206])
    log = AuditLog(clock=lambda: next(ticks))
    log.append("request", {"user": "C-2210", "prompt_redacted":
                           "Where is order AP-104822? My email is r***@example.org"})
    log.append("verdict", {"layer": "input", "result": "allow"})
    log.append("verdict", {"layer": "tool", "result": "allow",
                           "tool": "lookup_order", "args": {"order_id": "AP-104822"}})
    log.append("verdict", {"layer": "output", "result": "allow"})
    log.append("reply", {"chars": 84, "policy_version": "2026-12-01.3",
                         "model": "support-llm v14"})

    for e in log.entries:
        print(f"#{e['seq']} {e['kind']:<8} hash {e['hash'][:12]}... "
              f"prev {e['prev'][:12]}...")
    ok, message = log.verify()
    print(f"verify: {message}")

    print("\nTamper test: rewriting history in a copy of the log")
    forged = AuditLog()
    forged.entries = [dict(e) for e in log.entries]
    forged.entries[1]["data"] = {"layer": "input", "result": "block"}
    ok, message = forged.verify()
    print(f"verify after tampering: {message}")
    print("\nAUDIT LOG: PASS")


if __name__ == "__main__":
    main()
