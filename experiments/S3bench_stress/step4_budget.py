"""S3bench 第 4 步：核实预算曲线（问题 3：核实优先级的优势）。

阈值固定为第 3 步主机级 CRC 选出的值（见证 GBDT 打分器）。待核实集合 V = (G_up \\ G_low) 里的隐藏事实。
核实一条就查一次真值：真 → 进 O（上下界都含）；假 → 从 D、C 删掉（上下界都不含）。核实策略：
  random        随机顺序（基线）
  uncertainty   按 p(1−p) 从大到小（主动学习常用的基线）
  gap_focused   S2b 图 7 的做法：先查涉及初始区间主机（closure(G_up) 有、closure(G_low) 没有）的事实，组内按 p(1−p)
  voi_frontier  本文的价值近似（不训练）：在每个预算检查点重算区间，只在"区间前沿"上挑：
                目的主机在区间里、源不在区间里（或是外网）的可达事实，和区间主机上的漏洞/服务事实；
                价值 = 该事实被证伪时上界能缩、被证实时下界能涨的期望，近似为 min(p,1−p)·(1 + 涉及的区间主机数)，
                前沿事实优先；这是研究计划里"按决策价值核实"的启发式替身，不是 C2 的学习策略本身。
记录每个预算点两个场景平均的区间宽度（上下界被拿下主机数之差 / 主机数）和 下界 ⊆ 真值 ⊆ 上界 是否成立。
输出：generate_network/s3bench/results/budget_rows.jsonl、figures/figB4_budget.png|pdf、results/tables/tableE_budget.csv
运行（项目根目录下，先跑完第 3 步）：
  OMP_NUM_THREADS=1 PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S3bench_stress/step4_budget.py --workers 5
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import json
import math
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed

import numpy as np
import pandas as pd

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402

from a2b.common import PROJECT  # noqa: E402
from lib_bench import load_bench_config, md, output_root  # noqa: E402
from a2b.observation.stress import make_prepared  # noqa: E402
from a2b.calibration.thresholds import taus_from_json  # noqa: E402
from a2b.derivation.engine import Closure  # noqa: E402
from a2b.observation.observe import load_observe_config, shared_resources  # noqa: E402
from a2b.calibration.bounds import hidden_bound_sets  # noqa: E402
from a2b.verification.loop import IntervalOracle, gap_hosts, is_valid, width  # noqa: E402
from a2b.verification.policies import (POLICIES, frontier_rank, lookahead_extend, order_interval_host,  # noqa: E402
                                       order_random, order_uncertainty)
from a2b.common import read_json, stable_int, write_json  # noqa: E402

plt.rcParams['font.family'] = 'DejaVu Sans'
BUDGETS = [0, 5, 10, 20, 50, 100, 200, 500]
LOOKAHEAD_MAX_HOSTS = 50   # 一步前瞻每步要求很多次最小模型，100 台网络上太慢，只在 ≤50 台上跑
LABELS = {'random': 'Random order (baseline)', 'uncertainty': 'Most uncertain first',
          'gap_focused': 'Gap-host facts first (S2b Fig. 7)', 'voi_frontier': 'Adaptive gap-frontier heuristic',
          'voi_lookahead': 'One-step lookahead VoI',
          'frontier_confirm': 'Frontier, likely-true first', 'frontier_refute': 'Frontier, likely-false first'}
COLORS = {'random': '#8C8C8C', 'uncertainty': '#4C72B0', 'gap_focused': '#DD8452', 'voi_frontier': '#937860', 'voi_lookahead': '#C44E52', 'frontier_confirm': '#55A868', 'frontier_refute': '#8172B2'}
LOOKAHEAD_K = 8
LOOKAHEAD_MAX = 20
_STATE: dict = {}


def init_worker(config: dict) -> None:
    global LOOKAHEAD_K
    LOOKAHEAD_K = config.get('lookahead_k', LOOKAHEAD_K)
    observe = load_observe_config(PROJECT / config['observe_config'])
    _STATE.update(config=config, observe=observe, shared=shared_resources(observe['family']), closure=Closure())


def run_network(path: str, cal: dict, scorer: str) -> list[dict]:
    """目标：一个测试网络在各核实策略、各预算下的区间；输入网络目录、该档的校准结果、打分器名；输出行 list。"""
    config, observe, closure = _STATE['config'], _STATE['observe'], _STATE['closure']
    prepared = make_prepared(path, observe, _STATE['shared'], config)                       # stage 1 (stress variant)
    network = prepared.network
    facts = prepared.observe(observe, config['mask'], config['level'])                      # stage 2: O / D / C
    scored = pd.read_pickle(output_root(config) / 'scored' / f"{network['id']}.pkl.gz", compression='gzip')
    s = dict(zip(scored['term'], scored[f's_{scorer}']))                                    # stage 3: frozen scores
    tau_up = taus_from_json(cal.get('tau_up', {}))                                          # stage 4: CRC thresholds
    tau_d, tau_c = taus_from_json(cal.get('tau_low_D', {})), taus_from_json(cal.get('tau_low_C', {}))
    if cal.get('k_up') is None:
        tau_up = {}
    if cal.get('j_low') is None:
        tau_d, tau_c = {}, {}
    up_hidden, low_hidden = hidden_bound_sets(facts, s, tau_up, tau_d, tau_c)
    verify = sorted(up_hidden - low_hidden)                                                 # stage 7 action space
    truth = {sc: set(closure.run(network, prepared.truth, sc)['compromised']) for sc in network['scenarios']}
    n = len(network['hosts'])
    inside = set(prepared.hosts)
    oracle = IntervalOracle(closure, network, facts['O'], up_hidden, low_hidden, prepared.truth)  # stage 5 inside

    first = oracle.bounds(())
    gap0 = gap_hosts(first)
    rng = np.random.default_rng(stable_int('s3bench-budget', network['id']))
    static = {'random': order_random(verify, rng), 'uncertainty': order_uncertainty(verify, s)}
    static['gap_focused'] = order_interval_host(verify, s, gap0)

    rows = []
    for policy in POLICIES:
        if policy == 'voi_lookahead' and n > LOOKAHEAD_MAX_HOSTS:
            continue
        checked: list = []
        res = first
        for bi, b in enumerate(BUDGETS):
            if b > 0:
                if bi > 1 and BUDGETS[bi - 1] >= len(verify):
                    break
                need = min(b, len(verify)) - len(checked)
                if policy in static:
                    checked = static[policy][:min(b, len(verify))]
                elif policy == 'voi_lookahead':
                    checked = lookahead_extend(checked, res, need, verify, s, oracle, inside, n,
                                               LOOKAHEAD_K, LOOKAHEAD_MAX)
                else:
                    mode = {'voi_frontier': 'balanced', 'frontier_confirm': 'confirm', 'frontier_refute': 'refute'}[policy]
                    done = set(checked)
                    remaining = [t for t in verify if t not in done]
                    checked = checked + frontier_rank(remaining, s, gap_hosts(res), inside, mode)[:need]
                res = oracle.bounds(tuple(sorted(checked)))
            rows.append({'network': network['id'], 'template': network['template'], 'tier': network['tier'],
                         'scorer': scorer, 'policy': policy, 'budget': min(b, len(verify)), 'budget_nominal': b,
                         'n_verify': len(verify), 'width': width(res, n), 'valid': bool(is_valid(res, truth)),
                         'gap_hosts': len(gap0),
                         'up_frac': float(np.mean([len(u) / n for u, _ in res.values()])),
                         'low_frac': float(np.mean([len(lo) / n for _, lo in res.values()]))})
    return rows


def safe(path: str, cal: dict, scorer: str):
    try:
        return run_network(path, cal, scorer)
    except Exception as error:
        return {'error': f'{type(error).__name__}: {error}', 'path': path, 'traceback': traceback.format_exc()[-1500:]}


def filled(df: pd.DataFrame) -> pd.DataFrame:
    """目标：每个网络预算用完后宽度不变，把缺的预算点用最后一个值补齐；输入预算行；输出补齐后的长表。"""
    out = []
    for (net, pol), g in df.groupby(['network', 'policy']):
        w = dict(zip(g['budget_nominal'], g['width']))
        last = g.sort_values('budget_nominal').iloc[-1]
        for b in BUDGETS:
            out.append({'network': net, 'policy': pol, 'template': last['template'], 'tier': last['tier'],
                        'budget': b, 'width': w.get(b, last['width']), 'gap0': g[g['budget_nominal'] == 0]['width'].iloc[0]})
    return pd.DataFrame(out)


def figure(df: pd.DataFrame, root) -> dict:
    full = filled(df)
    strata = sorted(full.groupby(['template', 'tier']).groups)
    tiers = sorted({t for _, t in strata})
    templates = sorted({t for t, _ in strata})
    fig, axes = plt.subplots(len(templates), len(tiers) + 1, figsize=(4.2 * (len(tiers) + 1), 3.5 * len(templates)),
                             squeeze=False)
    data = {}
    for tpl, tier in strata:
        ax = axes[templates.index(tpl)][tiers.index(tier)]
        part = full[(full['template'] == tpl) & (full['tier'] == tier)]
        for pol in POLICIES:
            m = part[part['policy'] == pol].groupby('budget')['width'].mean().reindex(BUDGETS)
            ax.plot([b if b else 1 for b in BUDGETS], m.values, marker='o', ms=3, color=COLORS[pol], label=LABELS[pol])
            data[f'{tpl}|{tier}|{pol}'] = dict(zip(map(str, BUDGETS), m.round(4).tolist()))
        valid = df[(df['template'] == tpl) & (df['tier'] == tier)]['valid'].mean()
        ax.set_xscale('log')
        ax.set_title(f'{tpl} · {tier} hosts  (n={part["network"].nunique()}, low⊆truth⊆up: {valid:.0%})', fontsize=9)
        ax.set_xlabel('Facts verified (0 plotted at 1)')
        ax.grid(alpha=0.3)
    for row in axes:
        row[0].set_ylabel('Interval width\n(host gap / hosts)')
    # 最右一列：所有档合并后，相对初始宽度的剩余比例
    for ti, tpl in enumerate(templates):
        ax = axes[ti][-1]
        part = full[(full['template'] == tpl) & (full['gap0'] > 0) & (full['tier'] <= LOOKAHEAD_MAX_HOSTS)]  # 前瞻只在 ≤50 台上跑，合并面板只用这些档，策略之间可比
        for pol in POLICIES:
            p = part[part['policy'] == pol]
            m = (p['width'] / p['gap0']).groupby(p['budget']).mean().reindex(BUDGETS)
            ax.plot([b if b else 1 for b in BUDGETS], m.values, marker='o', ms=3, color=COLORS[pol])
            data[f'{tpl}|pooled_relative|{pol}'] = dict(zip(map(str, BUDGETS), m.round(4).tolist()))
        ax.set_xscale('log')
        ax.set_title(f'{tpl} · 25+50 hosts, width / initial width\n(networks with initial width > 0: {part["network"].nunique()})',
                     fontsize=9)
        ax.set_xlabel('Facts verified')
        ax.grid(alpha=0.3)
    axes[0][0].legend(fontsize=7, frameon=False)
    fig.suptitle('Fig. B4  Verification-budget curves on the S3 stress benchmark '
                 '(thresholds: host-level CRC with witness GBDT; test split)', fontsize=10)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    folder = root / 'figures'
    fig.savefig(folder / 'figB4_budget.png', dpi=200, bbox_inches='tight')
    fig.savefig(folder / 'figB4_budget.pdf', bbox_inches='tight')
    plt.close(fig)
    return data


def budget_table(df: pd.DataFrame) -> pd.DataFrame:
    """目标：表 E，各策略在 5/10/20/50 条预算下的平均宽度、剩余比例、宽度归零的网络比例，以及相对随机的配对差。"""
    full = filled(df)
    rows = []
    for (tpl, tier), part in full.groupby(['template', 'tier']):
        for b in (0, 5, 10, 20, 50, 100, 200, 500):
            p = part[part['budget'] == b]
            rnd = p[p['policy'] == 'random'].set_index('network')['width']
            for pol in POLICIES:
                q = p[p['policy'] == pol].set_index('network')
                diff = (q['width'] - rnd.reindex(q.index)).to_numpy()
                g = q['gap0'] > 0
                rows.append({'template': tpl, 'tier': tier, 'budget': b, 'policy': pol, 'n': len(q),
                             'width_mean': q['width'].mean(),
                             'rel_remaining': (q['width'][g] / q['gap0'][g]).mean() if g.any() else math.nan,
                             'closed_frac': float((q['width'][g] == 0).mean()) if g.any() else math.nan,
                             'diff_vs_random': float(np.mean(diff)),
                             'wins_vs_random': float(np.mean(diff < 0)), 'losses_vs_random': float(np.mean(diff > 0))})
    return pd.DataFrame(rows).round(4)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--workers', type=int, default=5)
    parser.add_argument('--scorer', default='gbdt_witness')
    parser.add_argument('--per-stratum', type=int, nargs=3, default=[25, 20, 12], help='25/50/100 台各取几个测试网络')
    parser.add_argument('--lookahead-k', type=int, default=8, help='一步前瞻每步评估的候选数（只在前 20 条核实上做前瞻）')
    parser.add_argument('--tiers', type=int, nargs='*', default=[25, 50, 100])
    parser.add_argument('--plot-only', action='store_true', help='不重算，只用已有的 budget_rows_*.jsonl 画图出表')
    args = parser.parse_args()
    global LOOKAHEAD_K
    LOOKAHEAD_K = args.lookahead_k
    config = load_bench_config(args.config)
    config['lookahead_k'] = args.lookahead_k
    root = output_root(config)
    crc = read_json(root / 'results' / 'crc_results.json')['results']
    per = dict(zip([25, 50, 100], args.per_stratum))
    jobs, counts = [], {}
    for p in sorted((root / 'grid').glob('*.json')):
        g = read_json(p)
        key = f"{g['template']}|{g['tier']}|{args.scorer}|host"
        st = (g['template'], g['tier'])
        if g['split'] != 'test' or g['tier'] not in args.tiers or key not in crc or counts.get(st, 0) >= per.get(g['tier'], 0):
            continue
        counts[st] = counts.get(st, 0) + 1
        jobs.append((g['path'], crc[key], g['n_hosts']))
    jobs.sort(key=lambda j: -j[2])
    if args.plot_only:
        jobs = []
    print(f'网络 {len(jobs)} 个：{counts}', flush=True)
    rows, errors = [], []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(config,)) as pool:
        futures = [pool.submit(safe, p, c, args.scorer) for p, c, _ in jobs]
        for i, f in enumerate(as_completed(futures), 1):
            r = f.result()
            if isinstance(r, dict):
                errors.append(r)
                print('[出错]', r['path'], r['error'], r['traceback'], flush=True)
            else:
                rows.extend(r)
            if i % 10 == 0:
                print(f'{i}/{len(jobs)}', flush=True)
    out = root / 'results'
    tag = '_'.join(map(str, args.tiers))
    if not args.plot_only:
      with (out / f'budget_rows_{tag}.jsonl').open('w', encoding='utf-8') as stream:
          for r in rows:
            stream.write(json.dumps(r, ensure_ascii=False) + '\n')
    # 图和表用全部 budget_rows_*.jsonl（不同档可分开跑）
    df = pd.concat([pd.read_json(p, lines=True) for p in sorted(out.glob('budget_rows_*.jsonl'))], ignore_index=True)
    data = figure(df, root)
    write_json(root / 'figures' / 'fig_data_B4.json', data)
    table = budget_table(df)
    table.to_csv(out / 'tables' / 'tableE_budget.csv', index=False)
    with (out / 'tables' / 'all_tables.md').open('a', encoding='utf-8') as f:
        f.write('\n## Table E. Verification budget (width = host gap / hosts; witness-GBDT CRC thresholds)\n\n')
        f.write(md(table, index=False) + '\n')
    print(table[table['budget'].isin([10, 20])].to_string())
    print(f'出错 {len(errors)} 个；有效率 {df["valid"].mean():.3f}')


if __name__ == '__main__':
    main()
