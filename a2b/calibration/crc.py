"""Stage 4 (calibration), M3: conformal risk control (CRC) picks the thresholds of the two bounds.

Plain-language summary for ML readers
-------------------------------------
Exchangeable unit = one whole network.  For each calibration network and each grid point we know
a 0/1 loss:
  upper bound miss   L_up(k)  = 1 if some truly compromised host is NOT in closure_R(F_up(k))
                     (non-increasing in k: admitting more candidates can only help coverage);
  lower bound error  L_low(j) = 1 if closure_R(F_low(j)) contains a host that is NOT truly
                     compromised (non-decreasing along the λ path).
CRC (Angelopoulos et al.) picks the least permissive upper point with (Σ L_up + 1)/(n + 1) ≤ ε1 and
the furthest lower point with (Σ L_low + 1)/(n + 1) ≤ ε3, which gives
    P(miss) ≤ ε1,  P(lower bound wrong) ≤ ε3   on a new exchangeable network.
A held-out "check" part of the calibration set bounds the upper bound's over-reporting with a
Waudby-Smith & Ramdas betting confidence bound; if that bound exceeds ε2 the stratum is flagged
"non-informative" (the upper bound is valid but too loose to be useful).
A second, "term-level" variant counts any missed / extra derived conclusion instead of hosts.

Not implemented yet: M4 (Γ-sensitivity analysis for non-exchangeable deployments) and
IPW recalibration after adaptive probing (see README "Status").
(Old location: S2b/step4_crc_figures.py.)  Importing this module reads no data.
"""
from __future__ import annotations

import math

import numpy as np

from a2b.calibration.thresholds import from_jsonable


def any_scenario(point: dict, key: str) -> int:
    """目标：两个场景任一个该计数 > 0 即记 1；输入网格点、计数名；输出 0/1。"""
    return int(any(v[key] > 0 for v in point['scenarios'].values()))


def losses(net: dict, scorer: str) -> dict:
    """目标：一个网络、一个打分器在全部网格点上的损失；输入网格结果、打分器名；输出 numpy 数组 dict。

    up_*：上界网格（放行比例从小到大）；low_*：下界路径（λ 从小到大）。
    """
    up, low = net['scorers'][scorer]['upper'], net['scorers'][scorer]['lower']
    n = net['n_hosts']
    return {
        'up_miss': np.array([any_scenario(p, 'missed') for p in up]),
        'up_miss_term': np.array([any_scenario(p, 'terms_missed') for p in up]),
        'up_miss_target': np.array([any_scenario(p, 'target_missed') for p in up]),
        'up_exc': np.array([np.mean([v['excess'] / n for v in p['scenarios'].values()]) for p in up]),
        'low_err': np.array([any_scenario(p, 'excess') for p in low]),
        'low_err_term': np.array([any_scenario(p, 'terms_excess') for p in low]),
    }


def crc_upper(loss_matrix: np.ndarray, epsilon: float) -> int | None:
    """目标：上界的 CRC：选放行最少的网格点；输入损失矩阵（网络 × 网格点，随放行增加而不增）、ε；输出网格下标或 None。"""
    n = loss_matrix.shape[0]
    for k in range(loss_matrix.shape[1]):
        if (loss_matrix[:, k].sum() + 1) / (n + 1) <= epsilon:
            return k
    return None


def crc_lower(loss_matrix: np.ndarray, epsilon: float) -> int | None:
    """目标：下界的 CRC：沿路径选最远的网格点；输入损失矩阵（随 λ 增加而不减）、ε；输出网格下标或 None（下标 0 为 O 本身）。"""
    n = loss_matrix.shape[0]
    best = None
    for k in range(loss_matrix.shape[1]):
        if (loss_matrix[:, k].sum() + 1) / (n + 1) <= epsilon:
            best = k
        else:
            break
    return best


def wsr_upper_bound(x: np.ndarray, delta: float, grid: int = 2001) -> float:
    """目标：有界均值的单侧上置信界（WSR 下注置信界，预测式插入下注）；输入 [0,1] 内的样本、δ；输出上置信界。

    对每个候选均值 m 检验 H0: μ ≥ m，资本 K_t = Π (1 + λ_t (m − x_t))，λ_t 只用前 t−1 个样本；K 超过 1/δ 时拒绝。
    上置信界为不被拒绝的最小 m 以上的界，即第一个被拒绝的 m（从样本均值往上扫）。
    """
    x = np.clip(np.asarray(x, float), 0, 1)
    n = len(x)
    if n == 0:
        return 1.0
    sq = np.concatenate([[0], np.cumsum((x - (0.5 + np.cumsum(x)) / (np.arange(n) + 2)) ** 2)[:-1]])
    sigma2 = (0.25 + sq) / (np.arange(n) + 1)
    lam = np.sqrt(2 * math.log(1 / delta) / (n * sigma2))
    for m in np.linspace(x.mean(), 1, grid):
        if m <= 0:
            continue
        l_t = np.minimum(lam, 0.75 / m)
        capital = np.cumprod(1 + l_t * (m - x))
        if capital.max() >= 1 / delta:
            return float(m)
    return 1.0


def split_calibration(nets: list[dict], fraction: float, seed: int) -> tuple[list[dict], list[dict]]:
    """目标：把校准网络按固定种子分成 CRC 份和多报检查份；输入网络 list、CRC 份比例、种子；输出 (CRC 份, 检查份)。"""
    rng = np.random.default_rng(seed)
    order = rng.permutation(len(nets))
    cut = int(round(fraction * len(nets)))
    return [nets[i] for i in order[:cut]], [nets[i] for i in order[cut:]]


def calibrate(cal: list[dict], check: list[dict], scorer: str, config: dict, eps: dict, level: str = 'host') -> dict:
    """目标：一个档、一个打分器的三个阈值和多报检查；输入 CRC 份、检查份、打分器、配置、{'miss','low','excess'} 风险目标、
    损失口径（host 或 term）；输出 dict（网格下标、阈值、检查份上的多报上置信界、是否无信息）。"""
    up_key, low_key = ('up_miss', 'low_err') if level == 'host' else ('up_miss_term', 'low_err_term')
    L_up = np.array([losses(n, scorer)[up_key] for n in cal])
    L_low = np.array([losses(n, scorer)[low_key] for n in cal])
    k = crc_upper(L_up, eps['miss'])
    j = crc_lower(L_low, eps['low'])
    out = {'n_crc': len(cal), 'n_check': len(check), 'k_up': k, 'j_low': j, 'non_informative': False}
    grid = cal[0]['scorers'][scorer]
    if k is not None:
        out['tau_up'] = from_jsonable(grid['upper'][k]['tau'])
        out['upper_fraction'] = grid['upper'][k]['fraction']
        exc = np.array([losses(n, scorer)['up_exc'][k] for n in check])
        out['excess_mean_check'] = float(exc.mean()) if len(exc) else None
        out['excess_ucb'] = wsr_upper_bound(exc, config['alpha'] / 3) if len(exc) else 1.0
        out['non_informative'] = out['excess_ucb'] > eps['excess']
    else:
        out['non_informative'] = True
    if j is not None:
        out['lambda'] = grid['lower'][j]['lambda']
        out['tau_low_D'] = from_jsonable(grid['lower'][j]['tau_D'])
        out['tau_low_C'] = from_jsonable(grid['lower'][j]['tau_C'])
    return out
