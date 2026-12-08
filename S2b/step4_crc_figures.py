"""S2b 第 4 步：用第 3 步的网格结果做事实级 CRC 校准（三个阈值 τ_up、τ_low^D、τ_low^C），在测试集上评估，并画图 4–6。

校准（研究计划 v4 M3，事实级主对照；整个网络为可交换单位；每个模板 × 规模档单独校准）：
  1. 校准集按固定种子分成两份：CRC 份（默认 70%）和多报检查份（30%）。
  2. 上界：在 CRC 份上选最大的 τ（放行最少的 C），使 (n·R̂_miss(τ) + 1)/(n + 1) ≤ ε1，
     R̂_miss 为"有真实被拿下的主机不在 closure(G_up) 里"的网络比例（两个场景任一漏即记 1）。
  3. 下界：沿单调路径 λ（先按分数放行 D，D 全放行后再放行 C）选最大的 λ，使 (n·R̂_low(λ) + 1)/(n + 1) ≤ ε3，
     R̂_low 为"closure(G_low) 里有真值没有的被拿下主机"的网络比例。λ 对应 τ_low^D 和 τ_low^C 两个阈值。
  4. 多报检查：在检查份上，用 WSR 下注置信界（Waudby-Smith & Ramdas 2024）求 E[L_up-exc(τ̂)] 在 α/3 水平的上置信界，
     L_up-exc = 两个场景平均的（closure(G_up) 多报的主机数 / 内部主机数）；上置信界 > ε2 时把该档标为"无信息"。
  另做一组"推导级"校准：漏报改为"真值推出的任何一条结论不在 closure(G_up) 里"，下界出错改为"多出任何一条结论"。
图：
  图 4  覆盖率对 1−ε：校准集与测试集合并后随机重分 R 次，测试集上的 1−漏报率 / 1−下界出错率（均值和 90% 区间）。
  图 5  ε=默认值时测试集上的区间：各档被拿下主机比例（只看到 / G_low / 真值 / G_up / 全放行），紧致度比，
        以及修复代价的两个代理量：多修的主机（G_up 多报）和需要核实的事实数 |G_up \\ G_low|。
  图 6  GBDT 打分器对只看模板的基线：隐藏事实上的 AUROC / AUPRC，以及同样的风险目标下放行的 C 的比例和推导级紧致度。
输出：generate_network/s2b/results/（crc_results.json、test_rows.jsonl）和 figures/（PNG、PDF、fig_data_s2b.json）
运行（项目根目录下，先跑完第 3 步）：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u S2b/step4_crc_figures.py
"""
from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

from lib_s2b import from_jsonable, load_s2b_config, output_root  # noqa: E402
from lib_common import read_json, write_json  # noqa: E402

plt.rcParams['font.sans-serif'] = ['Noto Sans CJK SC', 'Noto Sans CJK JP', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False
TIER_COLORS = {25: '#4C72B0', 50: '#55A868', 100: '#DD8452', 200: '#C44E52'}
SCORER_STYLE = {'gbdt': '-', 'template': '--'}
SCORER_LABEL = {'zh': {'gbdt': 'GBDT 打分器', 'template': '只看模板的基线'},
                'en': {'gbdt': 'GBDT scorer', 'template': 'Template-only baseline'}}


# ------------------------------------------------------------------ 读网格、算损失
def load_grids(config: dict) -> list[dict]:
    """目标：读第 3 步的全部网格结果；输入配置；输出 list。"""
    return [read_json(p) for p in sorted((output_root(config) / 'grid').glob('*.json'))]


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


# ------------------------------------------------------------------ CRC 与置信界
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


# ------------------------------------------------------------------ 测试集上的量
def test_metrics(net: dict, scorer: str, cal: dict, scored: pd.DataFrame | None) -> dict:
    """目标：一个测试网络在校准阈值下的结果；输入网格结果、打分器、calibrate 的输出、第 3 步保存的分数表；输出 dict。"""
    up = net['scorers'][scorer]['upper'][cal['k_up']] if cal['k_up'] is not None else net['allow_all']
    low = net['scorers'][scorer]['lower'][cal['j_low']] if cal['j_low'] is not None else net['observed']
    n = net['n_hosts']
    row = {'network': net['id'], 'template': net['template'], 'tier': net['tier'], 'scorer': scorer, 'n_hosts': n}
    for sc, truth in net['truth'].items():
        t, u, lo = truth['hosts'], up['scenarios'][sc], low['scenarios'][sc]
        o, a = net['observed']['scenarios'][sc], net['allow_all']['scenarios'][sc]
        row[f'{sc}|truth'] = t / n
        row[f'{sc}|up'] = u['hosts'] / n
        row[f'{sc}|low'] = lo['hosts'] / n
        row[f'{sc}|observed'] = o['hosts'] / n
        row[f'{sc}|allow_all'] = a['hosts'] / n
        row[f'{sc}|documented'] = net['documented']['scenarios'][sc]['hosts'] / n
        row[f'{sc}|tight_host'] = (u['hosts'] - t) / (a['hosts'] - t) if a['hosts'] > t else math.nan
        tt = truth['terms']
        row[f'{sc}|tight_term'] = (u['terms'] - tt) / (a['terms'] - tt) if a['terms'] > tt else math.nan
        row[f'{sc}|width_term'] = ((u['terms'] - lo['terms']) / (a['terms'] - o['terms'])
                                   if a['terms'] > o['terms'] else math.nan)
        row[f'{sc}|excess_hosts'] = u['excess']
        row[f'{sc}|allow_all_excess_hosts'] = a['excess']
    row['up_miss'] = any_scenario(up, 'missed')
    row['up_miss_term'] = any_scenario(up, 'terms_missed')
    row['low_err'] = any_scenario(low, 'excess')
    row['low_err_term'] = any_scenario(low, 'terms_excess')
    row['frac_C_up'] = up['n_C'] / max(1, net['hidden']['C'])
    if scored is not None:
        s = scored[f's_{scorer}'].to_numpy()
        src = scored['source'].to_numpy()
        tau_up = cal.get('tau_up', -math.inf)
        in_up = (src == 'D') | ((src == 'C') & (s >= tau_up))
        if cal['j_low'] is not None:
            in_low = ((src == 'D') & (s >= cal['tau_low_D'])) | ((src == 'C') & (s >= cal['tau_low_C']))
        else:
            in_low = np.zeros(len(s), bool)
        row['verify'] = int((in_up & ~in_low).sum())
        row['hidden_total'] = len(s)
        row['verify_true'] = int((in_up & ~in_low & (scored['label'].to_numpy() == 1)).sum())
    return row


# ------------------------------------------------------------------ 图
def save(fig, root: Path, name: str) -> None:
    """目标：存 PNG 和 PDF；输入 Figure、输出目录、文件名；输出 None。"""
    folder = root / 'figures'
    folder.mkdir(parents=True, exist_ok=True)
    fig.savefig(folder / f'{name}.png', dpi=200, bbox_inches='tight')
    fig.savefig(folder / f'{name}.pdf', bbox_inches='tight')
    plt.close(fig)


def figure4(strata: dict, config: dict, root: Path, lang: str) -> dict:
    """目标：图 4，覆盖率对 1−ε；输入 {(模板, 档): {'cal': [...], 'test': [...]}}、配置、输出目录、语言；输出图里的数字。"""
    zh = lang == 'zh'
    eps_list = config['epsilon_sweep']
    rng = np.random.default_rng(config['seed'])
    templates = sorted({k[0] for k in strata})
    panels = [('up_miss', 'low_err', 'host'), ('up_miss_term', 'low_err_term', 'term')]
    titles = (['上界 G_up：1 − 漏报率（主机级）', '下界 G_low：1 − 出错率（主机级）',
               '上界 G_up：1 − 漏报率（推导级）', '下界 G_low：1 − 出错率（推导级）'] if zh else
              ['G_up: 1 − miss rate (host level)', 'G_low: 1 − error rate (host level)',
               'G_up: 1 − miss rate (derivation level)', 'G_low: 1 − error rate (derivation level)'])
    fig, axes = plt.subplots(len(templates), 4, figsize=(17, 3.9 * len(templates)), squeeze=False)
    data = {}
    for i, template in enumerate(templates):
        for (key_up, key_low, level), cols in zip(panels, [(0, 1), (2, 3)]):
            for scorer in config['scorers']:
                for tier in config['tiers']:
                    if (template, tier) not in strata:
                        continue
                    pool = strata[(template, tier)]['cal'] + strata[(template, tier)]['test']
                    L = {key_up: np.array([losses(n, scorer)[key_up] for n in pool]),
                         key_low: np.array([losses(n, scorer)[key_low] for n in pool])}
                    half = len(pool) // 2
                    res = {key_up: defaultdict(list), key_low: defaultdict(list)}
                    for _ in range(config['resplits']):
                        perm = rng.permutation(len(pool))
                        c, t = perm[:half], perm[half:]
                        for eps in eps_list:
                            k = crc_upper(L[key_up][c], eps)
                            res[key_up][eps].append(1 - L[key_up][t, k].mean() if k is not None else math.nan)
                            j = crc_lower(L[key_low][c], eps)
                            res[key_low][eps].append(1 - L[key_low][t, j].mean() if j is not None else math.nan)
                    for key, col in zip((key_up, key_low), cols):
                        ax = axes[i][col]
                        xs, ys, lo, hi = [], [], [], []
                        for eps in eps_list:
                            v = np.array(res[key][eps])
                            v = v[~np.isnan(v)]
                            if len(v) == 0:
                                continue
                            xs.append(1 - eps)
                            ys.append(v.mean())
                            lo.append(np.quantile(v, 0.05))
                            hi.append(np.quantile(v, 0.95))
                        ax.plot(xs, ys, SCORER_STYLE[scorer], marker='o', ms=3, color=TIER_COLORS[tier])
                        if scorer == 'gbdt':
                            ax.fill_between(xs, lo, hi, color=TIER_COLORS[tier], alpha=0.10, linewidth=0)
                        data[f'{template}|{tier}|{scorer}|{key}'] = {f'{x:.2f}': [y, a, b] for x, y, a, b in zip(xs, ys, lo, hi)}
        for col in range(4):
            ax = axes[i][col]
            ax.plot([0.5, 1], [0.5, 1], color='black', linewidth=0.8, linestyle=':')
            ax.set_xlim(0.48, 1.0)
            ax.set_ylim(0.48, 1.01)
            ax.grid(alpha=0.3)
            if i == 0:
                ax.set_title(titles[col], fontsize=9)
            if i == len(templates) - 1:
                ax.set_xlabel('目标覆盖率 1 − ε' if zh else 'Target 1 − ε')
        axes[i][0].set_ylabel(('测试集实际覆盖率\n' if zh else 'Empirical test coverage\n') + template)
    handles = [Line2D([], [], color=TIER_COLORS[t], marker='o', label=(f'{t} 台' if zh else f'{t} hosts')) for t in config['tiers']
               if any(k[1] == t for k in strata)]
    handles += [Line2D([], [], color='black', linestyle=SCORER_STYLE[s], label=SCORER_LABEL[lang][s]) for s in config['scorers']]
    handles += [Line2D([], [], color='black', linestyle=':', label='y = x')]
    fig.legend(handles=handles, loc='lower center', ncol=len(handles), frameon=False, bbox_to_anchor=(0.5, -0.03))
    fig.suptitle(('图 4  覆盖率对目标 1 − ε（校准集与测试集合并后随机重分 {r} 次；阴影为 GBDT 的 5%–95% 区间）' if zh else
                  'Fig. 4  Coverage vs target 1 − ε ({r} random calibration/test re-splits; band: GBDT 5–95%)').format(r=config['resplits']))
    fig.tight_layout(rect=(0, 0.05, 1, 0.95))
    save(fig, root, f'fig4_coverage_{lang}')
    return data


def mean_of(rows: list[dict], key: str) -> float:
    """目标：取均值，忽略 NaN；输入行、列名；输出均值。"""
    v = np.array([r[key] for r in rows if key in r], float)
    v = v[~np.isnan(v)]
    return float(v.mean()) if len(v) else math.nan


def figure5(test_rows: list[dict], config: dict, root: Path, lang: str) -> dict:
    """目标：图 5，测试集上的区间紧致度和修复代价代理量（GBDT 打分器、默认 ε）；输入测试行、配置、输出目录、语言；输出图里的数字。"""
    zh = lang == 'zh'
    rows = [r for r in test_rows if r['scorer'] == 'gbdt']
    templates = sorted({r['template'] for r in rows})
    tiers = [t for t in config['tiers'] if any(r['tier'] == t for r in rows)]
    names = ['observed', 'low', 'truth', 'up', 'allow_all']
    labels = (['只看到的图', 'G_low', '真值', 'G_up', '全放行'] if zh else ['Observed-only', 'G_low', 'Truth', 'G_up', 'Allow-all'])
    colors = ['#4C72B0', '#64B5CD', '#C44E52', '#F2A541', '#DD8452']
    fig, axes = plt.subplots(len(templates), 3, figsize=(16, 3.8 * len(templates)), squeeze=False,
                             gridspec_kw={'width_ratios': [2.2, 1, 1.3]})
    data = {}
    width = 0.16
    for i, template in enumerate(templates):
        ax = axes[i][0]
        for gi, tier in enumerate(tiers):
            part = [r for r in rows if r['template'] == template and r['tier'] == tier]
            if not part:
                continue
            for k, name in enumerate(names):
                v = np.mean([mean_of(part, f'{sc}|{name}') for sc in ('external', 'internal_foothold')])
                ax.bar(gi + (k - 2) * width, v, width, color=colors[k], edgecolor='black', linewidth=0.4,
                       label=labels[k] if gi == 0 else None)
                data[f'{template}|{tier}|hosts|{name}'] = v
        ax.set_xticks(range(len(tiers)))
        ax.set_xticklabels([f'{t} 台' if zh else f'{t} hosts' for t in tiers])
        ax.set_ylim(0, 1.12)
        ax.set_ylabel(('被拿下的内部主机比例\n' if zh else 'Share of hosts compromised\n') + template)
        ax.grid(axis='y', alpha=0.3)
        if i == 0:
            ax.legend(ncol=5, fontsize=8, loc='upper left', frameon=False)
            ax.set_title('(a) 测试集均值，两个场景平均' if zh else '(a) Test mean over both scenarios', fontsize=9)
        ax = axes[i][1]
        for gi, tier in enumerate(tiers):
            part = [r for r in rows if r['template'] == template and r['tier'] == tier]
            th = np.nanmean([mean_of(part, f'{sc}|tight_host') for sc in ('external', 'internal_foothold')])
            tt = np.nanmean([mean_of(part, f'{sc}|tight_term') for sc in ('external', 'internal_foothold')])
            ax.bar(gi - 0.18, th, 0.34, color='#F2A541', edgecolor='black', linewidth=0.4,
                   label=('主机级' if zh else 'host level') if gi == 0 else None)
            ax.bar(gi + 0.18, tt, 0.34, color='#8172B2', edgecolor='black', linewidth=0.4,
                   label=('推导级' if zh else 'derivation level') if gi == 0 else None)
            data[f'{template}|{tier}|tight_host'], data[f'{template}|{tier}|tight_term'] = th, tt
        ax.set_xticks(range(len(tiers)))
        ax.set_xticklabels([str(t) for t in tiers])
        ax.set_ylim(0, 1.05)
        ax.grid(axis='y', alpha=0.3)
        if i == 0:
            ax.set_title('(b) 紧致度比（0 = 与真值一样紧，1 = 全放行）' if zh else '(b) Tightness ratio (0 = truth, 1 = allow-all)', fontsize=9)
            ax.legend(fontsize=8, frameon=False)
        ax = axes[i][2]
        for gi, tier in enumerate(tiers):
            part = [r for r in rows if r['template'] == template and r['tier'] == tier]
            ex_up = np.mean([mean_of(part, f'{sc}|excess_hosts') for sc in ('external', 'internal_foothold')])
            ex_aa = np.mean([mean_of(part, f'{sc}|allow_all_excess_hosts') for sc in ('external', 'internal_foothold')])
            verify = mean_of(part, 'verify') / max(1e-9, mean_of(part, 'hidden_total'))
            ax.bar(gi - 0.27, ex_aa, 0.27, color='#DD8452', edgecolor='black', linewidth=0.4,
                   label=('多修主机：全放行' if zh else 'Extra hosts fixed: allow-all') if gi == 0 else None)
            ax.bar(gi, ex_up, 0.27, color='#F2A541', edgecolor='black', linewidth=0.4,
                   label=('多修主机：G_up' if zh else 'Extra hosts fixed: G_up') if gi == 0 else None)
            ax2 = ax.twinx() if gi == 0 else ax2  # noqa: F821
            ax2.bar(gi + 0.27, verify, 0.27, color='#937860', edgecolor='black', linewidth=0.4,
                    label=('需核实事实 |G_up \\ G_low| / |D ∪ C|' if zh else 'Facts to verify / |D ∪ C|') if gi == 0 else None)
            data[f'{template}|{tier}|excess_up'], data[f'{template}|{tier}|excess_allow_all'] = ex_up, ex_aa
            data[f'{template}|{tier}|verify_fraction'] = verify
            data[f'{template}|{tier}|verify_count'] = mean_of(part, 'verify')
        ax.set_xticks(range(len(tiers)))
        ax.set_xticklabels([str(t) for t in tiers])
        ax.set_ylabel('台数（两个场景平均）' if zh else 'Hosts (mean of scenarios)')
        ax2.set_ylim(0, 1.05)
        ax2.set_ylabel('比例' if zh else 'Fraction')
        ax.grid(axis='y', alpha=0.3)
        if i == 0:
            ax.set_title('(c) 修复代价代理量' if zh else '(c) Remediation-cost proxies', fontsize=9)
            h1, l1 = ax.get_legend_handles_labels()
            h2, l2 = ax2.get_legend_handles_labels()
            ax.legend(h1 + h2, l1 + l2, fontsize=7, frameon=False, loc='upper left')
    eps = config['epsilon_miss']
    fig.suptitle((f'图 5  校准后的区间（GBDT 打分器，ε1 = ε3 = {eps}，主机级损失，测试集）' if zh else
                  f'Fig. 5  Calibrated interval on the test split (GBDT scorer, ε1 = ε3 = {eps}, host-level losses)'))
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    save(fig, root, f'fig5_interval_{lang}')
    return data


def auc_scores(y: np.ndarray, s: np.ndarray) -> tuple[float, float]:
    """目标：AUROC 和 AUPRC；输入标签、分数；输出 (AUROC, AUPRC)，只有一类时为 NaN。"""
    from sklearn.metrics import average_precision_score, roc_auc_score
    if y.min() == y.max():
        return math.nan, math.nan
    return float(roc_auc_score(y, s)), float(average_precision_score(y, s))


def figure6(strata: dict, scored: pd.DataFrame, config: dict, root: Path, lang: str) -> dict:
    """目标：图 6，GBDT 对只看模板的基线；输入分层网格结果、测试集分数表、配置、输出目录、语言；输出图里的数字。"""
    zh = lang == 'zh'
    groups = [('hacl', 'C'), ('vulExists', 'C'), ('hacl', 'D')]
    glabel = {('hacl', 'C'): '可达 ∈ C（找真的）', ('vulExists', 'C'): '漏洞 ∈ C（找真的）', ('hacl', 'D'): '可达 ∈ D（找假的）'} if zh else \
        {('hacl', 'C'): 'reach ∈ C (find true)', ('vulExists', 'C'): 'vuln ∈ C (find true)', ('hacl', 'D'): 'reach ∈ D (find false)'}
    fig, axes = plt.subplots(1, 4, figsize=(18, 3.9))
    data = {'auc': {}, 'matched': {}}
    for gi, (cls, src) in enumerate(groups):
        part = scored[(scored['cls'] == cls) & (scored['source'] == src)]
        for si, scorer in enumerate(config['scorers']):
            # C 里找真事实（正例 = 真）；D 里找假事实（正例 = 假，分数取 1 − s），这样 AUPRC 都针对少数类
            y = part['label'].to_numpy() if src == 'C' else 1 - part['label'].to_numpy()
            sc = part[f's_{scorer}'].to_numpy() if src == 'C' else 1 - part[f's_{scorer}'].to_numpy()
            roc, pr = auc_scores(y, sc)
            base = float(y.mean()) if len(y) else math.nan
            data['auc'][f'{cls}|{src}|{scorer}'] = {'auroc': roc, 'auprc': pr, 'base_rate': base, 'n': int(len(y)),
                                                    'positives': int(y.sum())}
            axes[0].bar(gi + (si - 0.5) * 0.38, roc, 0.36, color=['#4C72B0', '#BBBBBB'][si], edgecolor='black',
                        linewidth=0.4, label=SCORER_LABEL[lang][scorer] if gi == 0 else None)
            axes[1].bar(gi + (si - 0.5) * 0.38, pr / base if base > 0 else math.nan, 0.36, color=['#4C72B0', '#BBBBBB'][si],
                        edgecolor='black', linewidth=0.4)
    for ax, title in zip(axes[:2], (['(a) AUROC（测试集隐藏事实）', '(b) AUPRC / 正例比例（1 = 随机）'] if zh else
                                    ['(a) AUROC (test hidden facts)', '(b) AUPRC / base rate (1 = random)'])):
        ax.set_xticks(range(len(groups)))
        ax.set_xticklabels([glabel[g] for g in groups])
        ax.set_title(title, fontsize=9)
        ax.grid(axis='y', alpha=0.3)
    axes[0].axhline(0.5, color='black', linestyle=':', linewidth=0.8)
    axes[1].axhline(1.0, color='black', linestyle=':', linewidth=0.8)
    axes[0].set_ylim(0.3, 1.0)
    axes[0].legend(fontsize=8, frameon=False)
    # (c)(d) 同样风险目标下：推导级 CRC 选出的 C 放行比例和推导级紧致度（测试集，按档）
    eps = config['epsilon_miss']
    tiers = [t for t in config['tiers'] if any(k[1] == t for k in strata)]
    for si, scorer in enumerate(config['scorers']):
        frac, tight = defaultdict(list), defaultdict(list)
        for (template, tier), s in strata.items():
            cal = calibrate(s['cal_crc'], s['cal_check'], scorer, config,
                            {'miss': eps, 'low': config['epsilon_low'], 'excess': config['epsilon_excess']}, level='term')
            for n in s['test']:
                r = test_metrics(n, scorer, cal, None)
                frac[tier].append(r['frac_C_up'])
                tight[tier].append(np.nanmean([r['external|tight_term'], r['internal_foothold|tight_term']]))
        for k, (store, ax) in enumerate(((frac, axes[2]), (tight, axes[3]))):
            vals = [np.nanmean(store[t]) for t in tiers]
            ax.bar(np.arange(len(tiers)) + (si - 0.5) * 0.38, vals, 0.36, color=['#4C72B0', '#BBBBBB'][si],
                   edgecolor='black', linewidth=0.4, label=SCORER_LABEL[lang][scorer])
            data['matched'][f'{scorer}|{"frac_C" if k == 0 else "tight_term"}'] = dict(zip(map(str, tiers), vals))
    for ax, title in zip(axes[2:], ([f'(c) 推导级 ε1={eps} 时 G_up 放行的 C 比例', f'(d) 推导级 ε1={eps} 时的紧致度比'] if zh else
                                    [f'(c) Share of C admitted to G_up (derivation ε1={eps})', f'(d) Tightness ratio (derivation ε1={eps})'])):
        ax.set_xticks(range(len(tiers)))
        ax.set_xticklabels([f'{t} 台' if zh else f'{t} hosts' for t in tiers])
        ax.set_ylim(0, 1.05)
        ax.set_title(title, fontsize=9)
        ax.grid(axis='y', alpha=0.3)
    axes[2].legend(fontsize=8, frameon=False)
    fig.suptitle('图 6  GBDT 事实打分器对只看模板的基线（两个模板合并）' if zh else
                 'Fig. 6  GBDT fact scorer vs template-only baseline (both templates pooled)')
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    save(fig, root, f'fig6_scorers_{lang}')
    return data


# ------------------------------------------------------------------ 主流程
def main() -> None:
    """目标：校准、评估、画图；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--lang', default='zh', choices=['zh', 'en'])
    parser.add_argument('--crc-fraction', type=float, default=0.7, help='校准集里做 CRC 的比例，其余做多报检查')
    args = parser.parse_args()
    config = load_s2b_config(args.config)
    root = output_root(config)
    nets = load_grids(config)
    strata: dict = {}
    for n in nets:
        s = strata.setdefault((n['template'], n['tier']), {'cal': [], 'test': []})
        s['cal' if n['split'] == 'calibration' else 'test'].append(n)
    strata = {k: v for k, v in strata.items() if v['cal'] and v['test']}
    for key, s in strata.items():
        s['cal'].sort(key=lambda n: n['id'])
        s['cal_crc'], s['cal_check'] = split_calibration(s['cal'], args.crc_fraction, config['seed'])
    eps = {'miss': config['epsilon_miss'], 'low': config['epsilon_low'], 'excess': config['epsilon_excess']}
    results, test_rows = {}, []
    scored_parts = []
    for (template, tier), s in sorted(strata.items()):
        for scorer in config['scorers']:
            for level in ('host', 'term'):
                cal = calibrate(s['cal_crc'], s['cal_check'], scorer, config, eps, level=level)
                rows = []
                for n in s['test']:
                    path = root / 'scored' / f"{n['id']}.pkl.gz"
                    scored = pd.read_pickle(path, compression='gzip') if level == 'host' else None
                    if scored is not None and scorer == config['scorers'][0]:
                        scored_parts.append(scored.assign(network=n['id'], template=template, tier=tier))
                    rows.append(test_metrics(n, scorer, cal, scored))
                summary = {k: float(np.nanmean([r[k] for r in rows])) for k in
                           ('up_miss', 'up_miss_term', 'low_err', 'low_err_term', 'frac_C_up')}
                for k in ('tight_host', 'tight_term', 'width_term'):
                    summary[k] = float(np.nanmean([np.nanmean([r[f'external|{k}'], r[f'internal_foothold|{k}']]) for r in rows]))
                if level == 'host':
                    summary['verify'] = float(np.mean([r['verify'] for r in rows]))
                    summary['hidden_total'] = float(np.mean([r['hidden_total'] for r in rows]))
                    test_rows.extend(rows)
                results[f'{template}|{tier}|{scorer}|{level}'] = {'calibration': cal, 'test': summary, 'n_test': len(rows)}
                print(f"{template:9s} n{tier:<4d} {scorer:8s} {level:4s} k_up={cal['k_up']} j_low={cal['j_low']} "
                      f"非信息={cal['non_informative']} 上界漏报={summary['up_miss']:.3f}/{summary['up_miss_term']:.3f} "
                      f"下界出错={summary['low_err']:.3f}/{summary['low_err_term']:.3f} 紧致度={summary['tight_host']:.3f}/{summary['tight_term']:.3f} "
                      f"C 放行={summary['frac_C_up']:.3f}")
    out = root / 'results'
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / 'crc_results.json', {'epsilon': eps, 'alpha': config['alpha'], 'crc_fraction': args.crc_fraction,
                                          'strata': {f'{k[0]}|{k[1]}': {'cal': len(v['cal']), 'test': len(v['test'])}
                                                     for k, v in strata.items()}, 'results': results})
    with (out / 'test_rows.jsonl').open('w', encoding='utf-8') as stream:
        for r in test_rows:
            stream.write(json.dumps(r, ensure_ascii=False) + '\n')
    scored_all = pd.concat(scored_parts, ignore_index=True)
    data = {'fig4': figure4(strata, config, root, args.lang),
            'fig5': figure5(test_rows, config, root, args.lang),
            'fig6': figure6(strata, scored_all, config, root, args.lang)}
    write_json(root / 'figures' / f'fig_data_s2b_{args.lang}.json', data)
    print(f"结果在 {out}，图在 {root / 'figures'}")


if __name__ == '__main__':
    main()
