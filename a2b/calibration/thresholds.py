"""Stage 4 (calibration), threshold grids and the fact sets that define the two bounds.

Plain-language summary for ML readers
-------------------------------------
A threshold τ on the scorer output turns hidden facts into an admitted set.  The two bound fact
sets (research plan v4, M3) are

  upper:  F_up(τ_up)   = O ∪ D ∪ {f ∈ C : s(f) ≥ τ_up}
          (keep every documented fact, add the likely candidates; missing a true fact is the
           costly error here)
  lower:  F_low(λ)     = O ∪ {f ∈ D : s(f) ≥ τ_low^D(λ)} ∪ {f ∈ C : s(f) ≥ τ_low^C(λ)}
          (start from confirmed facts; λ ∈ [0,1] admits D by score, λ ∈ (1,2] then admits C)

Both are monotone in the threshold, which is what conformal risk control (a2b/calibration/crc.py)
needs.  The grid of candidate thresholds is fixed from *training* scores (quantiles), so the
calibration split is used only to pick a grid index.  Per-class grids (one τ per fact class at the
same quantile f) are used by S3bench because base rates differ a lot between classes.
(Old locations: S2b/lib_s2b.py and S3bench/lib_bench.py.)  Importing this module reads no data.
"""
from __future__ import annotations

import math

import numpy as np
import pandas as pd


def upper_tail_threshold(scores: np.ndarray, fraction: float) -> float:
    """目标：放行比例对应的分数阈值；输入训练集分数、放行比例 f；输出 τ（分数 ≥ τ 的放行；f=0 为 +∞，f=1 为 −∞）。"""
    if fraction <= 0:
        return math.inf
    if fraction >= 1:
        return -math.inf
    return float(np.quantile(scores, 1.0 - fraction))


def build_grids(config: dict, train_scores: dict) -> dict:
    """目标：按训练集分数定阈值网格；输入配置、{打分器: {'C': 分数, 'D': 分数}}；输出 {打分器: {'upper': [...], 'lower': [...]}}。

    upper：[(放行比例, τ)]；lower：[(λ, τ_D, τ_C)]，λ ∈ [0, 1] 时只放行 D，λ ∈ (1, 2] 时 D 全放行、再放行 C。
    """
    grids = {}
    for name, sc in train_scores.items():
        upper = [(f, upper_tail_threshold(sc['C'], f)) for f in config['upper_fractions']]
        lower = [(f, upper_tail_threshold(sc['D'], f), math.inf) for f in config['lower_d_fractions']]
        lower += [(1.0 + f, -math.inf, upper_tail_threshold(sc['C'], f)) for f in config['lower_c_fractions']]
        grids[name] = {'upper': upper, 'lower': lower}
    return grids


def admitted(df: pd.DataFrame, scores: np.ndarray, source: str, tau: float) -> set[str]:
    """目标：取某来源里分数 ≥ τ 的事实；输入特征表、分数、'D' 或 'C'、阈值；输出事实集合。"""
    mask = (df['source'].to_numpy() == source) & (scores >= tau)
    return set(df['term'].to_numpy()[mask])


def to_jsonable(x):
    """目标：把 ±∞ 写成字符串，便于存 JSON；输入数；输出数或字符串。"""
    if isinstance(x, float) and math.isinf(x):
        return 'inf' if x > 0 else '-inf'
    return x


def from_jsonable(x):
    """目标：to_jsonable 的反过程；输入数或字符串；输出 float。"""
    return float(x) if isinstance(x, str) else x


# ------------------------------------------------------------------ 按事实类别分开的阈值（类别条件分位数）
def class_thresholds(scores: dict, fraction: float) -> dict:
    """目标：同一个放行比例 f 在每个事实类别里各取一个阈值；输入 {类别: 训练分数数组}、f；输出 {类别: τ}。

    S2b 用一个全局 τ，各类别分数的量纲不同（漏洞的基率 ~5%，可达 ~35%），全局阈值要么漏掉真漏洞、要么放进大量假可达。
    这里沿同一个 f 在每类里取 (1−f) 分位数，路径仍是一维、单调的，CRC 的保证不变。
    """
    return {c: upper_tail_threshold(s, fraction) for c, s in scores.items()}


def build_grids_cls(config: dict, train_scores: dict) -> dict:
    """目标：按类别的阈值网格；输入配置、{打分器: {'C': {类别: 分数}, 'D': {类别: 分数}}}；输出 {打分器: {'upper','lower'}}。

    upper：[(f, {类别: τ})]（只作用于 C）；lower：[(λ, {类别: τ_D}, {类别: τ_C})]。
    """
    grids = {}
    for name, sc in train_scores.items():
        upper = [(f, class_thresholds(sc['C'], f)) for f in config['upper_fractions']]
        lower = [(f, class_thresholds(sc['D'], f), {c: math.inf for c in sc['C']}) for f in config['lower_d_fractions']]
        lower += [(1.0 + f, {c: -math.inf for c in sc['D']}, class_thresholds(sc['C'], f)) for f in config['lower_c_fractions']]
        grids[name] = {'upper': upper, 'lower': lower}
    return grids


def admitted_cls(df: pd.DataFrame, scores: np.ndarray, source: str, taus: dict) -> set[str]:
    """目标：取某来源里分数 ≥ 本类别阈值的事实；输入特征表、分数、'D'/'C'、{类别: τ}；输出事实集合（没见过的类别全放行）。"""
    tau = df['cls'].map(lambda c: taus.get(c, -math.inf)).to_numpy(float)
    mask = (df['source'].to_numpy() == source) & (scores >= tau)
    return set(df['term'].to_numpy()[mask])


def taus_json(taus: dict) -> dict:
    """Per-class thresholds -> JSON-safe dict (±inf written as strings)."""
    return {c: to_jsonable(float(v)) for c, v in taus.items()}


def taus_from_json(taus) -> dict:
    """Inverse of taus_json."""
    if isinstance(taus, dict):
        return {c: float(from_jsonable(v)) for c, v in taus.items()}
    return taus
