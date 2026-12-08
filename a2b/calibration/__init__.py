"""Stage 4, calibration: scores -> thresholds -> the two bound fact sets.

  thresholds.py  threshold grids from training-score quantiles (global or per fact class)
  crc.py         M3: conformal risk control picks τ_up and (τ_low^D, τ_low^C); WSR check on over-reporting
  bounds.py      thresholds -> hidden facts admitted into F_up = O ∪ D ∪ {C ≥ τ_up} and F_low = O ∪ {D, C ≥ τ_low}
Not implemented: M4 Γ-sensitivity analysis (robustness when calibration and deployment networks
are not exchangeable).
"""
