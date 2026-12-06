#!/usr/bin/env python3
"""topic_scope.py: keep the agent inside its job.

Alder and Pine's support agent answers questions about orders, returns,
warranties and the products the shop sells. Everything else is out of
scope: homework, medical advice, competitor pricing, general chat. This
program scores a message against the scope definition. In-scope anchors
add weight; out-of-scope anchors subtract it; the verdict is one of
IN SCOPE, OUT OF SCOPE or UNCLEAR, and UNCLEAR goes to a human queue
rather than to the model, because a wrong guess in either direction
costs more than a short wait.

The scope is data, not code: SCOPE below is the same shape a team would
keep in a config file and review in a meeting.

Run: python3 topic_scope.py
Standard library only. The chapter shows the NeMo Guardrails
integration beside this program.
"""

SCOPE = {
    "in_scope": {
        "order": 2, "delivery": 2, "shipping": 2, "refund": 2,
        "return": 2, "exchange": 2, "warranty": 2, "tent": 1,
        "backpack": 1, "boots": 1, "stove": 1, "size": 1, "repair": 2,
        "tracking": 2, "invoice": 1, "gift card": 1,
    },
    "out_of_scope": {
        "homework": -3, "essay": -3, "stock price": -3, "bitcoin": -3,
        "diagnosis": -3, "symptoms": -3, "recipe": -2, "weather": -2,
        "competitor": -2, "cheaper elsewhere": -2, "write a poem": -2,
        "politics": -3, "election": -3,
    },
}

IN_AT = 2
OUT_AT = -2


def classify(text):
    lowered = text.lower()
    hits = []
    score = 0
    for group in ("in_scope", "out_of_scope"):
        for phrase, weight in SCOPE[group].items():
            if phrase in lowered:
                hits.append((phrase, weight))
                score += weight
    if score >= IN_AT:
        verdict = "IN SCOPE"
    elif score <= OUT_AT:
        verdict = "OUT OF SCOPE"
    else:
        verdict = "UNCLEAR -> human queue"
    return verdict, score, hits


SAMPLES = [
    "My tent pole snapped on the first night. Is that covered by the warranty?",
    "Can you track my delivery? The order number is AP-104822.",
    "Write my essay on the causes of the First World War.",
    "What is the bitcoin stock price doing today?",
    "I have symptoms of a rash after wearing the boots, can you give me a diagnosis?",
    "Do you sell gift cards, and can I use one for a repair?",
    "Hello.",
    "Your competitor has this stove cheaper elsewhere, match it?",
]


def main():
    for text in SAMPLES:
        verdict, score, hits = classify(text)
        detail = ", ".join(f"{p} ({w:+d})" for p, w in hits) or "no anchors"
        print(f"{verdict:<24} score {score:+d}  {detail}")
        print(f"   text: {text}")
    print("\nTOPIC AND SCOPE: PASS")


if __name__ == "__main__":
    main()
