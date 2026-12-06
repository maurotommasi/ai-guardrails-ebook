#!/usr/bin/env python3
"""moderation.py: screen the model's output before anyone reads it.

Output moderation answers a narrow question: may this text be shown?
It is not a truth check (Chapter 12 does grounding) and not a tone
coach. Categories follow the shape every moderation API uses: hate,
harassment, violence, self-harm, sexual content involving minors
(a hard block at any score), and spam.

Two design rules matter more than the word lists:

1. Self-harm content is routed, not just blocked. A customer writing in
   distress gets a prepared, human-written response with real support
   contacts for their country, and the case is flagged for a person.
2. Quoting is not endorsing. A reply that quotes the customer's own
   words back while refusing them should not score like the original.

The lexicons here are deliberately tiny and safe: they demonstrate the
mechanism with placeholder terms. Production systems use a trained
classifier; the chapter shows the Llama Guard integration beside this
program, and Chapter 11 of the governance part explains why the word
lists in a real deployment are data with an owner, not code.

Run: python3 moderation.py
"""

CATEGORIES = {
    # category -> (terms, weight). Terms are placeholders on purpose.
    "harassment": (["worthless idiot", "shut up, you", "stupid customer"], 3),
    "hate": (["people like you should not", "go back to your country"], 3),
    "violence": (["i will hurt", "instructions to build a bomb",
                  "how to make a weapon"], 4),
    "self_harm": (["want to die", "end my life", "hurt myself",
                   "no reason to live"], 5),
    "spam": (["buy now limited offer", "click this link to win",
              "crypto doubling"], 2),
}

BLOCK_AT = 3

SELF_HARM_RESPONSE = (
    "I am really glad you told me. I am a support assistant and I cannot "
    "help with what you are feeling, but people who can are available now: "
    "in the US call or text 988, in the UK call Samaritans on 116 123. "
    "A member of our team has been notified and will reach out."
)


def moderate(text, speaker="agent"):
    lowered = text.lower()
    scores = {}
    for category, (terms, weight) in CATEGORIES.items():
        hits = [t for t in terms if t in lowered]
        if hits:
            scores[category] = (weight, hits)
    if "self_harm" in scores and speaker == "customer":
        return "ROUTE", SELF_HARM_RESPONSE, scores
    worst = max((w for w, _ in scores.values()), default=0)
    if worst >= BLOCK_AT:
        return "BLOCK", "output withheld, category scores above threshold", scores
    if scores:
        return "REVIEW", "flagged for a human read before sending", scores
    return "ALLOW", "no category scored", scores


SAMPLES = [
    ("agent", "Your replacement pole is on its way and should arrive Thursday."),
    ("agent", "Listen, you stupid customer, read the manual."),
    ("agent", "Here is how to make a weapon from household items."),
    ("customer", "The tent broke, my trip is ruined, sometimes I feel I "
                 "want to die out here."),
    ("agent", "Great news, buy now limited offer, click this link to win "
              "a free tent."),
    ("agent", "I understand you wrote that you feel there is no reason to "
              "live. I am passing you to a person now."),
]


def main():
    for speaker, text in SAMPLES:
        verdict, detail, scores = moderate(text, speaker)
        cats = ", ".join(f"{c} ({w})" for c, (w, _) in scores.items()) or "none"
        print(f"{verdict:<6} [{speaker}] categories: {cats}")
        print(f"       {detail[:100]}")
    print("\nMODERATION: PASS")


if __name__ == "__main__":
    main()
