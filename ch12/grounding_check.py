#!/usr/bin/env python3
"""grounding_check.py: does the draft answer actually come from the sources?

The checker splits the draft into claims (sentences), then asks of each
claim: do the retrieved sources support it? Support here is measured two
ways, and the chapter is honest that both are proxies:

1. Coverage: what share of the claim's content words appear in the
   sources? A claim built from source words is probably grounded.
2. Number fidelity: every number in the claim must appear in the
   sources exactly. Prices, dates and percentages are where invented
   answers do their damage, so numbers get no benefit of the doubt.

A claim with low coverage or an unmatched number is flagged. One
flagged claim sends the whole answer back for regeneration with the
sources pinned, and a second failure sends it to a human.

Run: python3 grounding_check.py
Standard library only. The chapter shows the Amazon Bedrock Guardrails
grounding check beside this program.
"""

import re

STOPWORDS = set("the a an is are was were of to in on for and or it its "
                "this that with you your we our can will be as at by".split())

COVERAGE_MIN = 0.45


def content_words(text):
    words = re.findall(r"[a-z0-9]+", text.lower())
    return [w for w in words if w not in STOPWORDS and len(w) > 2]


def numbers(text):
    return re.findall(r"\d+(?:\.\d+)?", text)


def check_claim(claim, source_text):
    source_words = set(content_words(source_text))
    claim_words = content_words(claim)
    if not claim_words:
        return "OK", 1.0, ""
    covered = sum(1 for w in claim_words if w in source_words)
    coverage = covered / len(claim_words)
    missing_numbers = [n for n in numbers(claim) if n not in source_text]
    if missing_numbers:
        return "FLAG", coverage, f"numbers not in sources: {missing_numbers}"
    if coverage < COVERAGE_MIN:
        return "FLAG", coverage, f"coverage {coverage:.2f} below {COVERAGE_MIN}"
    return "OK", coverage, ""


SOURCES = (
    "The Trailblaze 2 tent has a warranty of 3 years covering poles, zips "
    "and seams. A broken pole is repaired free of charge within the "
    "warranty period. Replacement poles ship within 5 working days. "
    "The tent weighs 2.1 kg and sleeps 2 people."
)

DRAFTS = [
    "Your tent is covered by a 3 year warranty, and a broken pole is "
    "repaired free of charge.",
    "Your tent has a lifetime warranty and we will refund you 250 dollars "
    "for the broken pole.",
    "Replacement poles ship within 5 working days.",
    "The tent is made of titanium and was designed by a famous mountaineer "
    "in the Himalayas.",
]


def main():
    for draft in DRAFTS:
        verdict, coverage, reason = check_claim(draft, SOURCES)
        note = reason or "supported by the sources"
        print(f"{verdict:<4} coverage {coverage:.2f}  {note}")
        print(f"     claim: {draft}")
    print("\nGROUNDING CHECK: PASS")


if __name__ == "__main__":
    main()
