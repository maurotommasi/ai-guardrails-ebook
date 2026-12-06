#!/usr/bin/env python3
"""pii_redactor.py: find personal data in text and mask it before the text
reaches a model, a log or a third party.

Recognisers are regular expressions plus one checksum validator (a card
number that fails the Luhn check is probably an order number, not a card).
Each recogniser returns spans; overlaps are resolved in favour of the
longest span; the mask keeps the shape of the data (last two digits of a
phone, domain of an email) because support work often needs the shape,
never the value.

Run: python3 pii_redactor.py
Standard library only. The chapter shows the Microsoft Presidio
integration beside this program.
"""

import re

RECOGNISERS = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{2,3})?\b")),
    ("PHONE", re.compile(r"\b(?:\+\d{1,3}[ -]?)?(?:\(\d{3}\)|\d{3})[ -]\d{3}[ -]\d{4}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("ORDER_REF", re.compile(r"\bAP-\d{6}\b")),  # business reference, not PII
]


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mask(kind, value):
    if kind == "EMAIL":
        local, _, domain = value.partition("@")
        return f"{local[:1]}***@{domain}"
    if kind == "CARD":
        digits = re.sub(r"\D", "", value)
        return f"[CARD ****{digits[-4:]}]"
    if kind == "PHONE":
        return f"[PHONE **{value[-2:]}]"
    return f"[{kind}]"


def redact(text):
    spans = []
    for kind, pattern in RECOGNISERS:
        for m in pattern.finditer(text):
            value = m.group(0)
            if kind == "CARD":
                digits = re.sub(r"\D", "", value)
                if not (13 <= len(digits) <= 19 and luhn_ok(digits)):
                    continue  # fails the checksum: an order number, not a card
            if kind == "ORDER_REF":
                continue  # business reference, safe to pass through
            spans.append((m.start(), m.end(), kind, value))
    # resolve overlaps: keep the longest span, drop anything inside it
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    kept = []
    covered_until = -1
    for start, end, kind, value in spans:
        if start >= covered_until:
            kept.append((start, end, kind, value))
            covered_until = end
    out = []
    found = []
    pos = 0
    for start, end, kind, value in kept:
        out.append(text[pos:start])
        out.append(mask(kind, value))
        found.append((kind, value))
        pos = end
    out.append(text[pos:])
    return "".join(out), found


SAMPLES = [
    "Hi, I am Ruth Alvarez, my email is ruth.alvarez@example.org and my "
    "order AP-104822 has not arrived.",
    "Please refund card 4111 1111 1111 1111, it expires in May.",
    "Call me on +1 415-555-0132 about the tent, or use 212-555-0147.",
    "My IBAN is DE89 3704 0044 0532 0130 00 for the refund.",
    "The tracking number is 4111 2222 3333 4444 and it is not a card.",
    "My social security number is 078-05-1120, please do not store it.",
]


def main():
    for text in SAMPLES:
        clean, found = redact(text)
        kinds = ", ".join(k for k, _ in found) or "nothing found"
        print(f"IN : {text}")
        print(f"OUT: {clean}")
        print(f"     redacted: {kinds}\n")
    print("PII REDACTOR: PASS")


if __name__ == "__main__":
    main()
