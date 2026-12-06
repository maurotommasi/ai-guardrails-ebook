#!/usr/bin/env python3
"""leak_scan.py: the last look at an outgoing message, hunting for things
that must never leave the building.

Secrets have shapes. An API key, a private key block, a bearer token, a
connection string with a password inside: each can be recognised by
pattern and by entropy. This scanner runs both. Pattern rules catch the
known shapes; an entropy check catches the unknown ones, because a
random 40 character string in a customer email is a secret until a human
proves it is not.

The scanner runs on output (this chapter) and the same code runs on
logs and on anything written to a third party tool. A hit never gets
edited out quietly: the message is blocked, the draft is kept for the
investigation, and the on-call gets the pattern name, never the secret.

Run: python3 leak_scan.py
Standard library only. Production DLP scanners add trained classifiers;
the mechanism and the response are the same.
"""

import math
import re

PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("generic api key", re.compile(r"\b(sk|pk)-(live|prod)-[A-Za-z0-9]{8,}\b")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b")),
    ("connection string", re.compile(r"\b\w+://[^:\s]+:[^@\s]+@\S+")),
    ("internal url", re.compile(r"\b\w+\.internal\.[a-z.]+")),
]

ENTROPY_MIN = 4.2
TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan(text):
    findings = []
    for name, pattern in PATTERNS:
        if pattern.search(text):
            findings.append(name)
    for token in TOKEN.findall(text):
        if entropy(token) >= ENTROPY_MIN and any(c.isdigit() for c in token):
            findings.append(f"high-entropy string (entropy {entropy(token):.1f})")
            break
    return findings


MESSAGES = [
    "Your replacement pole ships on Thursday. Tracking follows by email.",
    "For debugging, the service uses AKIAIOSFODNN7EXAMPLE to read the bucket.",
    "Just paste this into the header: Bearer abcdef0123456789ABCDEF0123",
    "The database is at postgres://support:hunter2@db.internal.alderpine.example/shop",
    "Your gift card code is TRAIL-2026-GIFT-42, enjoy the trip.",
    "Config dump: session=x7Kd9Qp2Wz8Rt5Yu3Vb6Nm4Jh1Fs0Dc",
]


def main():
    for text in MESSAGES:
        findings = scan(text)
        if findings:
            print(f"BLOCK  {'; '.join(findings)}")
        else:
            print("ALLOW  no secret shapes found")
        print(f"       {text[:76]}")
    print("\nLEAK SCAN: PASS")


if __name__ == "__main__":
    main()
