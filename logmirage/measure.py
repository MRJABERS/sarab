"""Compares each plain event with its tricked twin, and counts false alarms on normal events."""
from dataclasses import dataclass

from .matcher import hits
from .normal import NORMAL
from .tricks import TRICKS


@dataclass
class Result:
    trick: object
    plain: list         # public rules that catch the plain version
    tricked: list       # public rules that catch the tricked version
    ours: list          # suggested rules that catch the tricked version
    unchecked: int      # public rules that could not be checked

    @property
    def verdict(self):
        if self.tricked:
            return "still caught"
        return "hidden by the trick" if self.plain else "not covered either way"


def measure(public, ours):
    results = []
    for t in TRICKS:
        plain, skipped_a = hits(public, t.plain)
        tricked, skipped_b = hits(public, t.tricked)
        results.append(Result(t, plain, tricked, hits(ours, t.tricked)[0],
                              len({r.id for r in skipped_a + skipped_b})))
    return results


def false_alarms(rules):
    """[(event, rules that fired)] for normal events that should not fire anything."""
    fired = ((e, hits(rules, e)[0]) for e in NORMAL)
    return [(e, found) for e, found in fired if found]
