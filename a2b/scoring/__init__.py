"""Stage 3, scoring (research plan M1/M2): learn s(f) ≈ P(f ∈ T) for every hidden fact f ∈ D ∪ C.

Scorers are trained offline on simulated networks and then frozen; all guarantees come from
stage 4 (calibration), not from the scorer being calibrated.
  features.py  per-fact feature table (defender-visible information only)
  scorers.py   GBDTScorer (main), TemplateScorer (baseline)
  witness.py   witness features + FeatureGBDT (S3bench)
  metrics.py   AUROC / AUPRC
"""
