"""Stage 7: verification agent (research plan M5 / S3).

The calibrated interval [G_low, G_up] can be narrowed by *probing* hidden facts (asking an
oracle, e.g. an engineer or an active scan, whether a fact is true).  One probe step:
    pick a fact f in up_hidden \\ low_hidden  ->  oracle answers  ->  true: f joins O (both bounds
    contain it); false: f is removed from D and C (neither bound contains it)  ->  re-derive both
    graphs with the stage-5 engine.
  loop.py      the probe -> update O -> re-derive loop (`IntervalOracle`) and interval metrics
  policies.py  which fact to probe next (5 fixed heuristics)
Not implemented yet: a learned multi-step policy, recalibration (IPW) after adaptive probing,
and probe costs.  Thresholds are kept fixed during the loop.
"""
