"""a2b (AttackGraph2Bounds): calibrated lower/upper bounds on attack graphs under partial observability.

The package is organised by the stages of the agent pipeline (see README.md):

  1 generation    simulated network + true facts T                         a2b.generation
  2 observation   hide part of T: observed O, documented D, candidates C   a2b.observation
  3 scoring       s(f) = P(hidden fact f is true), offline-trained GBDT    a2b.scoring
  4 calibration   CRC thresholds -> fact sets F_low ⊆ T ⊆ F_up              a2b.calibration
  5 derivation    deterministic, monotone rules R: fact set -> graph       a2b.derivation
  6 decision      remediation on [G_low, G_up] (min cut; not implemented)  a2b.decision
  7 verification  probe -> update O -> recalibrate -> re-derive            a2b.verification

Shared helpers: a2b.common (config, RNG, I/O), a2b.visualization (graph drawing),
a2b.compat (loading pre-v0.2 pickles).  Experiment drivers live in experiments/.
"""
