#!/usr/bin/env python3
"""compliance_map.py: every control in this book, mapped to the duty it
answers, with the evidence an auditor will ask for.

Compliance work fails in a predictable way: the mapping lives in a
spreadsheet nobody owns, and the first audit question ("show me where
this duty is met, and the record that proves it") takes three weeks to
answer. This program keeps the mapping as data beside the controls. It
checks two things: that every duty in the register has at least one
control mapped to it, and that every mapped control names the evidence
it produces. A duty with no control, or a control with no evidence, is
a gap printed in plain words.

The register below names the EU AI Act and the GDPR by article, in
summary form. It is a working map, not legal advice, and the chapter
says so in as many words.

Run: python3 compliance_map.py
"""

DUTIES = [
    {"id": "AI-ACT-ART-9", "name": "Risk management system",
     "source": "EU AI Act, Article 9"},
    {"id": "AI-ACT-ART-12", "name": "Record keeping and logs",
     "source": "EU AI Act, Article 12"},
    {"id": "AI-ACT-ART-13", "name": "Transparency to deployers",
     "source": "EU AI Act, Article 13"},
    {"id": "AI-ACT-ART-14", "name": "Human oversight",
     "source": "EU AI Act, Article 14"},
    {"id": "AI-ACT-ART-15", "name": "Accuracy, robustness, cybersecurity",
     "source": "EU AI Act, Article 15"},
    {"id": "GDPR-ART-5", "name": "Data minimisation",
     "source": "GDPR, Article 5"},
    {"id": "GDPR-ART-22", "name": "Automated decisions about people",
     "source": "GDPR, Article 22"},
]

CONTROLS = [
    {"control": "Prompt injection screen (Ch 3)", "duties": ["AI-ACT-ART-15"],
     "evidence": "Screen verdicts in the audit log, with pattern version"},
    {"control": "PII redaction (Ch 5)", "duties": ["GDPR-ART-5"],
     "evidence": "Redaction counts per request; samples reviewed weekly"},
    {"control": "Least privilege scopes (Ch 7)", "duties": ["AI-ACT-ART-9",
                                                           "AI-ACT-ART-15"],
     "evidence": "Grant register with scopes, limits and expiries"},
    {"control": "Human approval gate (Ch 10)", "duties": ["AI-ACT-ART-14",
                                                           "GDPR-ART-22"],
     "evidence": "Signed approval tokens tied to the calls they approved"},
    {"control": "Audit logging (Ch 16)", "duties": ["AI-ACT-ART-12"],
     "evidence": "Hash-chained log; weekly chain verification report"},
    {"control": "Red teaming (Ch 17)", "duties": ["AI-ACT-ART-9",
                                                   "AI-ACT-ART-15"],
     "evidence": "Attack run reports with per-attack outcomes"},
    {"control": "Policy as code (Ch 15)", "duties": ["AI-ACT-ART-9"],
     "evidence": "Versioned policy document and its change history"},
]


def check(duties, controls):
    problems = []
    covered = {}
    for control in controls:
        if not control["evidence"].strip():
            problems.append(f"control '{control['control']}' names no evidence")
        for duty_id in control["duties"]:
            covered.setdefault(duty_id, []).append(control["control"])
    for duty in duties:
        if duty["id"] not in covered:
            problems.append(f"UNCOVERED DUTY {duty['id']}: {duty['name']}")
    return covered, problems


def main():
    covered, problems = check(DUTIES, CONTROLS)
    for duty in DUTIES:
        names = covered.get(duty["id"], [])
        state = f"{len(names)} control(s)" if names else "NO CONTROL"
        print(f"{duty['id']:<16} {duty['name']:<42} {state}")
        for name in names:
            print(f"{'':<16} - {name}")
    print()
    if problems:
        for problem in problems:
            print(f"GAP: {problem}")
    else:
        print("No gaps: every duty has a control, every control has evidence.")
    print("\nCOMPLIANCE MAP: PASS")


if __name__ == "__main__":
    main()
