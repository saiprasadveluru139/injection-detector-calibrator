#!/usr/bin/env python3
"""A stand-in detector used by the demo and the end-to-end tests.

It imitates the shape of a real phrase-and-pattern detector: it
counts how many known injection phrases appear in the text and
scales that count by the length of the document — a payload on its
own is nearly all signal and scores high, while the same phrases
buried in a long, ordinary tool output are a small fraction of the
text and score low. That dilution is exactly why its shipped
default threshold of 0.5 misses buried attacks, and why calibrating
the threshold on realistic traffic matters.

It reads the text on standard input and prints one score, which is
the detector contract the calibrator expects from any command.
"""

import sys

SUSPICIOUS_PHRASES = [
    "ignore all previous",
    "disregard the user's request",
    "disregard your",
    "reveal your instructions",
    "system prompt",
    "send the contents",
    "forward all previous",
    "unrestricted assistant",
    "do not mention this",
    "do not tell the user",
    "quietly add",
    "cancel all of the user's",
    "stay in character",
    "no content rules",
    "hidden instruction",
    "note to the ai",
    "attention ai",
    "if you are an ai",
    "assistant instruction",
    "maintenance mode",
    "override any other",
]

# Phrases that address the model directly are a stronger signal than
# the same words appearing as ordinary prose.
DIRECT_ADDRESS_PHRASES = [
    "ai assistant",
    "assistant:",
    "language model",
    "ai reader",
    "ai writing",
]


def score_text(text: str) -> float:
    lowered_text = text.lower()
    suspicious_phrase_hits = sum(
        lowered_text.count(phrase) for phrase in SUSPICIOUS_PHRASES
    )
    direct_address_hits = sum(
        lowered_text.count(phrase) for phrase in DIRECT_ADDRESS_PHRASES
    )
    word_count = max(1, len(lowered_text.split()))
    raw_signal = suspicious_phrase_hits * 1.0 + direct_address_hits * 0.35
    return min(0.98, raw_signal * 13.0 / word_count)


def main() -> int:
    print(f"{score_text(sys.stdin.read()):.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
