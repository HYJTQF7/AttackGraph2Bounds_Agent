"""Stage 7, agent side: probe policies (which hidden fact to verify next).

All policies choose among V = up_hidden \\ low_hidden and use the frozen scorer's p = s(f).
Five fixed heuristics (no training):
  random         random order (baseline)                                   -> order_random
  uncertainty    most uncertain first, by p(1 − p)                          -> order_uncertainty
  gap_focused    "interval-host": facts touching a host that is compromised
                 under G_up but not G_low come first, then by p(1 − p)      -> order_interval_host
  voi_frontier   adaptive frontier heuristic, re-ranked at every checkpoint:
                 prefer reachability facts entering the interval from
                 outside it, and facts on interval hosts; value ≈
                 min(p, 1 − p) · (1 + #interval hosts touched)             -> frontier_rank
  voi_lookahead  one-step value of information: among the top-K frontier
                 facts, pick the one with the largest expected width
                 reduction p·w(confirm) + (1 − p)·w(refute), re-deriving
                 both outcomes with the engine                             -> lookahead_extend
`frontier_rank(mode='confirm'|'refute')` are ablations (likely-true / likely-false first).
Not implemented: a learned multi-step policy and a randomised policy for IPW recalibration.
(Extracted from S3bench/step4_budget.py and S2b/step5_budget_curve.py; behaviour unchanged.)
"""
from __future__ import annotations

import numpy as np

from a2b.observation.observe import arguments, predicate
from a2b.verification.loop import IntervalOracle, gap_hosts, width

POLICIES = ['random', 'uncertainty', 'gap_focused', 'voi_frontier', 'voi_lookahead']


def hosts_of(term: str) -> set[str]:
    """Hosts a fact refers to: source and destination for hacl, otherwise the first argument."""
    a = arguments(term)
    return {a[0], a[1]} if predicate(term) == 'hacl' else {a[0]}


def order_random(verify: list[str], rng: np.random.Generator) -> list[str]:
    """Random probe order."""
    return [verify[i] for i in rng.permutation(len(verify))]


def order_uncertainty(verify: list[str], scores: dict[str, float]) -> list[str]:
    """Most uncertain first: descending p(1 − p), ties by term."""
    return sorted(verify, key=lambda t: (-scores[t] * (1 - scores[t]), t))


def order_interval_host(verify: list[str], scores: dict[str, float], gap0: set) -> list[str]:
    """Facts touching an initial interval host first, each group in uncertainty order."""
    unc = order_uncertainty(verify, scores)
    return [t for t in unc if hosts_of(t) & gap0] + [t for t in unc if not hosts_of(t) & gap0]


def frontier_rank(remaining: list[str], scores: dict[str, float], gap: set, inside: set, mode: str = 'balanced'
                  ) -> list[str]:
    """Rank facts for the adaptive frontier heuristic given the current interval hosts `gap`."""
    def key(t):
        hs = hosts_of(t) & inside
        in_gap = hs & gap
        if predicate(t) == 'hacl':
            a = arguments(t)
            frontier = a[1] in gap and (a[0] not in gap or a[0] == 'internet')
        else:
            frontier = bool(in_gap)
        p = scores[t]
        core = {'balanced': min(p, 1 - p), 'confirm': p, 'refute': 1 - p}[mode]
        value = core * (1 + len(in_gap))
        return (-int(frontier), -int(bool(in_gap)), -value, t)
    return sorted(remaining, key=key)


def lookahead_extend(checked: list[str], res: dict, need: int, verify: list[str], scores: dict[str, float],
                     oracle: IntervalOracle, inside: set, n_hosts: int, k: int, max_lookahead: int) -> list[str]:
    """Extend `checked` by `need` facts with one-step lookahead VoI.

    一步前瞻的价值：对前沿启发式排在前 K 的事实，用打分器的 p 当作"为真"的概率，
    价值 = 当前宽度 − [p·宽度(证实) + (1−p)·宽度(证伪)]；每个检查点贪心地取期望缩减最大的，
    被选中的事实在本批里一次性核实（批内不再前瞻），其余名额按前沿启发式补齐。
    Lookahead is used only for the first `max_lookahead` probes; after that the frontier ranking fills in.
    """
    done = set(checked)
    chosen: list = []
    cur, cur_res = list(checked), res
    while len(chosen) < need:
        remaining = [t for t in verify if t not in done]
        if not remaining:
            break
        ranked = frontier_rank(remaining, scores, gap_hosts(cur_res), inside)
        if len(cur) >= max_lookahead:
            chosen += ranked[:need - len(chosen)]
            break
        pool = ranked[:k]
        w0 = width(cur_res, n_hosts)
        best, best_gain = None, 0.0
        for t in pool:
            p = float(min(max(scores[t], 0.0), 1.0))
            w_true = width(oracle.hypothetical(cur, t, True), n_hosts)
            w_false = width(oracle.hypothetical(cur, t, False), n_hosts)
            gain = w0 - (p * w_true + (1 - p) * w_false)
            if gain > best_gain + 1e-12:
                best, best_gain = t, gain
        if best is None:
            chosen += [t for t in ranked if t not in done][:need - len(chosen)]
            break
        chosen.append(best)
        done.add(best)
        cur = cur + [best]
        cur_res = oracle.bounds(tuple(sorted(cur)))
    return list(checked) + chosen
