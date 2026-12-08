"""Stage 5, derivation engine: fact set -> attack graph, with the fixed MulVAL rules R.

Deterministic and monotone (more facts never remove a conclusion), so bounds on fact sets carry
over to graphs: F_low ⊆ T ⊆ F_up  =>  G_low ⊆ G_true ⊆ G_up.  Pluggable back ends:
  engine.py         `DerivationEngine` interface and `Closure` (default, fast Python)
  fixpoint.py       semi-naive least-model solver used by `Closure`
  mulval_inputs.py  schema + MulVAL input program assembly (shared by both back ends)
  mulval_xsb.py     unmodified upstream MulVAL/XSB runtime (ground truth in S1)
Drawing graphs is separate: a2b/visualization.py.
"""
