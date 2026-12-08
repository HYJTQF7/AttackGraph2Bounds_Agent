"""Stage 4 -> 5 hand-off: calibrated thresholds  ->  the hidden facts admitted into each bound.

    F_up  = O ∪ up_hidden,   up_hidden  = D ∪ {f ∈ C : s(f) ≥ τ_up}
    F_low = O ∪ low_hidden,  low_hidden = {f ∈ D : s(f) ≥ τ_low^D} ∪ {f ∈ C : s(f) ≥ τ_low^C}

Thresholds may be one number (S2b, global threshold) or a dict {fact class: τ} (S3bench, per-class
thresholds).  A class missing from a dict admits everything for the upper bound (τ = −∞) and
nothing for the lower bound (τ = +∞), i.e. the safe direction for each bound.
The facts in up_hidden \\ low_hidden are exactly the facts whose verification can narrow the
interval; they are the action space of the verification agent (stage 7).
"""
from __future__ import annotations

import math

from a2b.observation.observe import predicate


def _tau(taus, term: str, default: float) -> float:
    """Threshold that applies to `term`: a scalar, or the entry of its fact class in a dict."""
    return taus.get(predicate(term), default) if isinstance(taus, dict) else taus


def hidden_bound_sets(facts: dict[str, set[str]], scores: dict[str, float], tau_up, tau_low_d, tau_low_c
                      ) -> tuple[set[str], set[str]]:
    """Return (up_hidden, low_hidden) for observation {'O','D','C'}, scores {term: s} and thresholds."""
    up = set(facts['D']) | {t for t in facts['C'] if scores[t] >= _tau(tau_up, t, -math.inf)}
    low = ({t for t in facts['D'] if scores[t] >= _tau(tau_low_d, t, math.inf)}
           | {t for t in facts['C'] if scores[t] >= _tau(tau_low_c, t, math.inf)})
    return up, low
