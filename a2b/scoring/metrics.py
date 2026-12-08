"""Stage 3 (scoring), ranking metrics for hidden-fact scorers.  (Old location: S2b/step4_crc_figures.py.)"""
from __future__ import annotations

import math

import numpy as np


def auc_scores(y: np.ndarray, s: np.ndarray) -> tuple[float, float]:
    """目标：AUROC 和 AUPRC；输入标签、分数；输出 (AUROC, AUPRC)，只有一类时为 NaN。"""
    from sklearn.metrics import average_precision_score, roc_auc_score
    if y.min() == y.max():
        return math.nan, math.nan
    return float(roc_auc_score(y, s)), float(average_precision_score(y, s))
