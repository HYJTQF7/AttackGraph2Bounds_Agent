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
  OMP_NUM_THREADS=1 PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u S3bench/step4_budget.py --workers 5
"""
from __future__ import annotations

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

from lib_bench import PROJECT, load_bench_config, make_prepared, md, output_root, taus_from_json  # noqa: E402
from lib_observe import Closure, arguments, load_observe_config, predicate, shared_resources  # noqa: E402
from lib_common import read_json, stable_int, write_json  # noqa: E402

plt.rcParams['font.family'] = 'DejaVu Sans'
BUDGETS = [0, 5, 10, 20, 50, 100, 200, 500]
POLICIES = ['random', 'uncertainty', 'gap_focused', 'voi_frontier', 'voi_lookahead']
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


def hosts_of(term: str) -> set[str]:
    a = arguments(term)
    return {a[0], a[1]} if predicate(term) == 'hacl' else {a[0]}


def run_network(path: str, cal: dict, scorer: str) -> list[dict]:
    config, observe, closure = _STATE['config'], _STATE['observe'], _STATE['closure']
    prepared = make_prepared(path, observe, _STATE['shared'], config)
    network = prepared.network
    facts = prepared.observe(observe, config['mask'], config['level'])
    scored = pd.read_pickle(output_root(config) / 'scored' / f"{network['id']}.pkl.gz", compression='gzip')
    s = dict(zip(scored['term'], scored[f's_{scorer}']))
    tau_up = taus_from_json(cal.get('tau_up', {}))
    tau_d, tau_c = taus_from_json(cal.get('tau_low_D', {})), taus_from_json(cal.get('tau_low_C', {}))
    if cal.get('k_up') is None:
        tau_up = {}
    if cal.get('j_low') is None:
        tau_d, tau_c = {}, {}

    def ok(t: str, taus: dict, default: float) -> bool:
        return s[t] >= taus.get(predicate(t), default)

    up_hidden = set(facts['D']) | {t for t in facts['C'] if ok(t, tau_up, -math.inf)}
    low_hidden = {t for t in facts['D'] if ok(t, tau_d, math.inf)} | {t for t in facts['C'] if ok(t, tau_c, math.inf)}
    verify = sorted(up_hidden - low_hidden)
    truth = {sc: set(closure.run(network, prepared.truth, sc)['compromised']) for sc in network['scenarios']}
    n = len(network['hosts'])
    inside = set(prepared.hosts)
    cache: dict = {}

    def bounds(checked: tuple) -> dict:
        key = frozenset(checked)
        if key not in cache:
            confirmed = {t for t in checked if t in prepared.truth}
            refuted = set(checked) - confirmed
            base = facts['O'] | confirmed
            up, low = (base | up_hidden) - refuted, (base | low_hidden) - refuted
            cache[key] = {sc: (set(closure.run(network, up, sc)['compromised']),
                               set(closure.run(network, low, sc)['compromised'])) for sc in network['scenarios']}
        return cache[key]

    def gap_of(res: dict) -> set:
        return set().union(*[u - lo for u, lo in res.values()])

    unc = lambda t: s[t] * (1 - s[t])  # noqa: E731
    first = bounds(())
    gap0 = gap_of(first)
    rng = np.random.default_rng(stable_int('s3bench-budget', network['id']))
    static = {'random': [verify[i] for i in rng.permutation(len(verify))],
              'uncertainty': sorted(verify, key=lambda t: (-unc(t), t))}
    static['gap_focused'] = ([t for t in static['uncertainty'] if hosts_of(t) & gap0] +
                             [t for t in static['uncertainty'] if not hosts_of(t) & gap0])

    def voi_rank(remaining: list, gap: set, mode: str = 'balanced') -> list:
        def key(t):
            hs = hosts_of(t) & inside
            in_gap = hs & gap
            if predicate(t) == 'hacl':
                a = arguments(t)
                frontier = a[1] in gap and (a[0] not in gap or a[0] == 'internet')
            else:
                frontier = bool(in_gap)
            p = s[t]
            core = {'balanced': min(p, 1 - p), 'confirm': p, 'refute': 1 - p}[mode]
            value = core * (1 + len(in_gap))
            return (-int(frontier), -int(bool(in_gap)), -value, t)
        return sorted(remaining, key=key)

    def width_of(res: dict) -> float:
        return float(np.mean([(len(u) - len(lo)) / n for u, lo in res.values()]))

    def lookahead(checked: list, res: dict, need: int) -> list:
        # 一步前瞻的价值：对前沿启发式排在前 K 的事实，用打分器的 p 当作"为真"的概率，
        # 价值 = 当前宽度 − [p·宽度(证实) + (1−p)·宽度(证伪)]；每个检查点贪心地取期望缩减最大的，
        # 被选中的事实在本批里一次性核实（批内不再前瞻），其余名额按前沿启发式补齐。
        done = set(checked)
        chosen: list = []
        cur, cur_res = list(checked), res
        while len(chosen) < need:
            remaining = [t for t in verify if t not in done]
            if not remaining:
                break
            ranked = voi_rank(remaining, gap_of(cur_res))
            if len(cur) >= LOOKAHEAD_MAX:   # 前瞻只用在前 LOOKAHEAD_MAX 条，之后按前沿启发式
                chosen += ranked[:need - len(chosen)]
                break
            pool = ranked[:LOOKAHEAD_K]
            w0 = width_of(cur_res)
            best, best_gain = None, 0.0
            for t in pool:
                p = float(min(max(s[t], 0.0), 1.0))
                w_true = width_of(hypo(cur, t, True))
                w_false = width_of(hypo(cur, t, False))
                gain = w0 - (p * w_true + (1 - p) * w_false)
                if gain > best_gain + 1e-12:
                    best, best_gain = t, gain
            if best is None:
                fill = [t for t in ranked if t not in done][:need - len(chosen)]
                chosen += fill
                break
            chosen.append(best)
            done.add(best)
            cur = cur + [best]
            cur_res = bounds(tuple(sorted(cur)))
        return list(checked) + chosen

    def hypo(cur: list, t: str, as_true: bool) -> dict:
        # 假设 t 的核实结果为 as_true（不管真值）时的区间；cur 里的事实按真值处理
        key = (frozenset(cur), t, as_true)
        if key not in hyp_cache:
            confirmed = {x for x in cur if x in prepared.truth}
            refuted = set(cur) - confirmed
            if as_true:
                confirmed.add(t)
            else:
                refuted.add(t)
            base = facts['O'] | confirmed
            up, low = (base | up_hidden) - refuted, (base | low_hidden) - refuted
            hyp_cache[key] = {sc: (set(closure.run(network, up, sc)['compromised']),
                                   set(closure.run(network, low, sc)['compromised'])) for sc in network['scenarios']}
        return hyp_cache[key]

    hyp_cache: dict = {}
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
                    checked = lookahead(checked, res, need)
                else:
                    mode = {'voi_frontier': 'balanced', 'frontier_confirm': 'confirm', 'frontier_refute': 'refute'}[policy]
                    done = set(checked)
                    remaining = [t for t in verify if t not in done]
                    checked = checked + voi_rank(remaining, gap_of(res), mode)[:need]
                res = bounds(tuple(sorted(checked)))
            width = float(np.mean([(len(u) - len(lo)) / n for u, lo in res.values()]))
            valid = all(lo <= truth[sc] <= u for sc, (u, lo) in res.items())
            rows.append({'network': network['id'], 'template': network['template'], 'tier': network['tier'],
                         'scorer': scorer, 'policy': policy, 'budget': min(b, len(verify)), 'budget_nominal': b,
                         'n_verify': len(verify), 'width': width, 'valid': bool(valid), 'gap_hosts': len(gap0),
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
