"""Stage 7, environment side: the probe -> update O -> re-derive loop.

`IntervalOracle` holds one network after calibration.  Given the list of facts probed so far, it
answers each probe from the ground truth T (simulated oracle), rebuilds the two bound fact sets,
and re-derives both graphs with a stage-5 engine.  Results are cached by the set of probed facts.

An interval result is {scenario: (hosts compromised under G_up, hosts compromised under G_low)}.
(Extracted from S3bench/step4_budget.py and S2b/step5_budget_curve.py; behaviour unchanged.)
"""
from __future__ import annotations

from typing import Iterable

import numpy as np


class IntervalOracle:
    """Re-derive [G_low, G_up] after a set of probes.

    engine      stage-5 DerivationEngine (e.g. a2b.derivation.engine.Closure)
    network     network dict (hosts, scenarios, ...)
    observed    O; up_hidden / low_hidden from a2b.calibration.bounds.hidden_bound_sets
    truth       true fact set T, used only to answer probes
    """

    def __init__(self, engine, network: dict, observed: set[str], up_hidden: set[str], low_hidden: set[str],
                 truth: set[str]):
        self.engine, self.network = engine, network
        self.observed, self.up_hidden, self.low_hidden, self.truth = observed, up_hidden, low_hidden, truth
        self._cache: dict = {}
        self._hyp_cache: dict = {}

    def _derive(self, confirmed: set[str], refuted: set[str]) -> dict:
        base = self.observed | confirmed
        up, low = (base | self.up_hidden) - refuted, (base | self.low_hidden) - refuted
        run = self.engine.run
        return {sc: (set(run(self.network, up, sc)['compromised']), set(run(self.network, low, sc)['compromised']))
                for sc in self.network['scenarios']}

    def bounds(self, checked: Iterable[str]) -> dict:
        """Interval after probing `checked` (each answered from the truth)."""
        checked = set(checked)
        key = frozenset(checked)
        if key not in self._cache:
            confirmed = {t for t in checked if t in self.truth}
            self._cache[key] = self._derive(confirmed, checked - confirmed)
        return self._cache[key]

    def hypothetical(self, checked: Iterable[str], fact: str, as_true: bool) -> dict:
        """Interval if `fact` were answered `as_true` (regardless of the truth); `checked` use the truth."""
        checked = list(checked)
        key = (frozenset(checked), fact, as_true)
        if key not in self._hyp_cache:
            confirmed = {x for x in checked if x in self.truth}
            refuted = set(checked) - confirmed
            (confirmed if as_true else refuted).add(fact)
            self._hyp_cache[key] = self._derive(confirmed, refuted)
        return self._hyp_cache[key]


def gap_hosts(res: dict) -> set:
    """Hosts compromised under G_up but not under G_low, in any scenario (the "interval hosts")."""
    return set().union(*[u - lo for u, lo in res.values()])


def width(res: dict, n_hosts: int) -> float:
    """Interval width: mean over scenarios of (|up| − |low|) / number of hosts."""
    return float(np.mean([(len(u) - len(lo)) / n_hosts for u, lo in res.values()]))


def is_valid(res: dict, truth_hosts: dict) -> bool:
    """Whether low ⊆ truth ⊆ up holds in every scenario."""
    return all(lo <= truth_hosts[sc] <= u for sc, (u, lo) in res.items())
