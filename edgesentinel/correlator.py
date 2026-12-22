"""Correlates Tier A scores per entity into one risk, counting *independent* evidence groups.

risk = 100 * (1 - prod_g (1 - 0.6 * max_score_g))   over evidence groups g in the window.
One group alone can never exceed 60, so escalation (>= 70) needs two independent signals,
and learned detectors must agree across two windows (persistence filter),
matching the demo: DFW + 5G user-plane model -> ~78 (camera); 5G + robot model -> ~82 (AMR).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .events import Score

PERSIST_SOURCES = {"upf_flow", "robot"}


@dataclass
class Assessment:
    entity: str
    risk: int
    groups: dict[str, float]               # group -> max score in window
    evidence: list[Score] = field(default_factory=list)

    @property
    def strong_groups(self) -> list[str]:
        return [g for g, s in self.groups.items() if s >= 0.5]


class Correlator:
    def __init__(self, cfg: dict):
        sc = cfg["sentinel"]
        self.window = float(sc["correlator"]["window_s"])
        self.group_of: dict[str, str] = {}
        for g, sources in sc["gate"]["independent_sources"].items():
            for s in sources:
                self.group_of[s] = g
        self.scores: dict[str, list[Score]] = defaultdict(list)

    def add(self, s: Score) -> Assessment:
        lst = self.scores[s.entity]
        lst.append(s)
        cutoff = s.ts - self.window
        self.scores[s.entity] = lst = [x for x in lst if x.ts >= cutoff]
        return self.assess(s.entity)

    def assess(self, entity: str) -> Assessment:
        groups: dict[str, float] = {}
        best: dict[str, Score] = {}
        per_src: dict[str, list[Score]] = defaultdict(list)
        for x in self.scores.get(entity, []):
            per_src[x.source].append(x)
        for src, lst in per_src.items():
            lst = sorted(lst, key=lambda z: -z.score)
            # Persistence filter: a learned detector counts at the level two windows agree on,
            # so one noisy window cannot pair with a forged feed. Rule detectors are one-shot.
            pick = (lst[1] if len(lst) > 1 else None) if src in PERSIST_SOURCES else lst[0]
            if pick is None:
                continue
            g = self.group_of.get(src, src)
            if pick.score > groups.get(g, -1):
                groups[g] = pick.score
                best[g] = pick
        p = 1.0
        for v in groups.values():
            p *= 1.0 - 0.6 * max(0.0, min(v, 1.0))
        risk = int(round(100 * (1 - p)))
        return Assessment(entity, risk, groups, sorted(best.values(), key=lambda s: -s.score))

    def clear(self, entity: str) -> None:
        self.scores.pop(entity, None)
