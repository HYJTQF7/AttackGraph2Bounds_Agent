"""S2b 第 5 步（图 7，简化版）：核实预算曲线，即逐条核实"待核实"事实时，区间 [closure(G_low), closure(G_up)] 怎样缩小。

这是 S3 核实 agent 的一个不训练的替身，只用来演示机制。阈值固定为第 4 步在主机级损失下校准出的值（GBDT 打分器）：
  待核实集合 V = (G_up \\ G_low) 里的隐藏事实。每核实一条，就查一次真值：
    真 → 放进 O（上下界都包含它）；假 → 从 D、C 里删掉（上下界都不含它）。
  三种顺序（核实策略）：
    random       随机顺序
    uncertainty  按 GBDT 的 p(1−p) 从大到小（最不确定的先查）
    gap_focused  先查涉及"区间里的主机"（closure(G_up) 里被拿下、closure(G_low) 里没有）的事实，组内按 p(1−p)；
                 这是研究计划里"按决策价值核实"的最粗略近似，不是 C2 的方法本身
  每个预算点记录两个场景平均的区间宽度（上界与下界被拿下主机数之差 / 内部主机数），以及下界 ⊆ 真值 ⊆ 上界是否仍成立。
输出：generate_network/s2b/results/budget_rows.jsonl、figures/fig7_budget_<语言>.png|pdf
运行（项目根目录下，先跑完第 4 步）：
  OMP_NUM_THREADS=1 PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u S2b/step5_budget_curve.py --workers 8
"""
from __future__ import annotations

import argparse
import json
import math
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import numpy as np
import pandas as pd

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402

from lib_s2b import PROJECT, load_s2b_config, output_root  # noqa: E402
from lib_observe import Closure, Prepared, arguments, load_observe_config, predicate, shared_resources  # noqa: E402
from lib_common import read_json, write_json  # noqa: E402

plt.rcParams['font.sans-serif'] = ['Noto Sans CJK SC', 'Noto Sans CJK JP', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False
BUDGETS = [0, 5, 10, 20, 50, 100, 200, 500, 1000]
POLICIES = ['random', 'uncertainty', 'gap_focused']
_STATE: dict = {}


def init_worker(config: dict) -> None:
    """目标：工作进程载入只读资料；输入 S2b 配置；输出 None。"""
    observe = load_observe_config(PROJECT / config['observe_config'])
    vdb, catalog, drop = shared_resources(observe['family'])
    _STATE.update(config=config, observe=observe, vdb=vdb, catalog=catalog, drop=drop, closure=Closure())


def hosts_of(term: str) -> set[str]:
    """目标：一条事实涉及的内部主机；输入事实；输出主机编号集合。"""
    args = arguments(term)
    p = predicate(term)
    if p == 'hacl':
        return {args[0], args[1]}
    return {args[0]}


def run_network(path: str, cal: dict) -> list[dict]:
    """目标：一个测试网络的预算曲线；输入网络目录、该档的校准结果；输出每个 (策略, 预算) 一行。"""
    config, observe, closure = _STATE['config'], _STATE['observe'], _STATE['closure']
    prepared = Prepared(Path(path), observe['family'], _STATE['vdb'], _STATE['catalog'], _STATE['drop'])
    network = prepared.network
    facts = prepared.observe(observe, config['mask'], config['level'])
    scored = pd.read_pickle(output_root(config) / 'scored' / f"{network['id']}.pkl.gz", compression='gzip')
    s = dict(zip(scored['term'], scored['s_gbdt']))
    tau_up = cal.get('tau_up', -math.inf)
    tau_d, tau_c = cal.get('tau_low_D', math.inf), cal.get('tau_low_C', math.inf)
    up_hidden = set(facts['D']) | {t for t in facts['C'] if s[t] >= tau_up}
    low_hidden = {t for t in facts['D'] if s[t] >= tau_d} | {t for t in facts['C'] if s[t] >= tau_c}
    verify = sorted(up_hidden - low_hidden)
    truth = {sc: set(closure.run(network, prepared.truth, sc)['compromised']) for sc in network['scenarios']}
    n = len(network['hosts'])

    def bounds(confirmed: set, refuted: set) -> dict:
        base = facts['O'] | confirmed
        up = (base | up_hidden) - refuted
        low = (base | low_hidden) - refuted
        out = {}
        for sc in network['scenarios']:
            u = set(closure.run(network, up, sc)['compromised'])
            lo = set(closure.run(network, low, sc)['compromised'])
            out[sc] = (u, lo)
        return out

    first = bounds(set(), set())
    gap = set().union(*[u - lo for u, lo in first.values()])
    rng = np.random.default_rng(abs(hash(network['id'])) % (2 ** 32))
    unc = sorted(verify, key=lambda t: (-s[t] * (1 - s[t]), t))
    orders = {'random': [verify[i] for i in rng.permutation(len(verify))],
              'uncertainty': unc,
              'gap_focused': [t for t in unc if hosts_of(t) & gap] + [t for t in unc if not hosts_of(t) & gap]}
    rows = []
    for policy, order in orders.items():
        for b in BUDGETS:
            if b > len(order) and b != BUDGETS[0] and BUDGETS[BUDGETS.index(b) - 1] >= len(order):
                break
            checked = order[:b]
            confirmed = {t for t in checked if t in prepared.truth}
            refuted = set(checked) - confirmed
            res = first if b == 0 else bounds(confirmed, refuted)
            width = np.mean([(len(u) - len(lo)) / n for u, lo in res.values()])
            valid = all(lo <= truth[sc] <= u for sc, (u, lo) in res.items())
            rows.append({'network': network['id'], 'template': network['template'], 'tier': network['tier'],
                         'policy': policy, 'budget': min(b, len(order)), 'n_verify': len(verify), 'width': float(width),
                         'valid': bool(valid), 'gap_hosts': len(gap)})
    return rows


def safe(path: str, cal: dict) -> list[dict] | dict:
    """目标：包一层异常处理；输入同 run_network；输出行 list 或错误 dict。"""
    import traceback
    try:
        return run_network(path, cal)
    except Exception as error:
        return {'error': f'{type(error).__name__}: {error}', 'path': path, 'traceback': traceback.format_exc()[-1500:]}


def figure7(rows: list[dict], root: Path, lang: str) -> dict:
    """目标：图 7；输入预算曲线行、输出目录、语言；输出图里的数字。"""
    zh = lang == 'zh'
    labels = ({'random': '随机顺序', 'uncertainty': '最不确定的先查', 'gap_focused': '先查区间里主机的事实'} if zh else
              {'random': 'Random', 'uncertainty': 'Most uncertain first', 'gap_focused': 'Gap-host facts first'})
    colors = {'random': '#8C8C8C', 'uncertainty': '#4C72B0', 'gap_focused': '#C44E52'}
    df = pd.DataFrame(rows)
    groups = sorted(df.groupby(['template', 'tier']).groups)
    templates = sorted({g[0] for g in groups})
    tiers = sorted({g[1] for g in groups})
    fig, axes = plt.subplots(len(templates), len(tiers), figsize=(4.6 * len(tiers), 3.6 * len(templates)), squeeze=False)
    data = {}
    for (template, tier) in groups:
        ax = axes[templates.index(template)][tiers.index(tier)]
        part = df[(df['template'] == template) & (df['tier'] == tier)]
        for policy in POLICIES:
            p = part[part['policy'] == policy]
            # 每个网络在预算用完后宽度不再变，用该网络最后一个点补齐
            curves = []
            for _, g in p.groupby('network'):
                w = dict(zip(g['budget'], g['width']))
                last = g.sort_values('budget')['width'].iloc[-1]
                curves.append([w.get(b, last if b > g['budget'].max() else np.nan) for b in BUDGETS])
            arr = np.array(curves, float)
            mean = np.nanmean(arr, axis=0)
            xs = [b if b > 0 else 0.7 for b in BUDGETS]
            ax.plot(xs, mean, marker='o', ms=3, color=colors[policy], label=labels[policy])
            data[f'{template}|{tier}|{policy}'] = dict(zip(map(str, BUDGETS), mean.tolist()))
        valid = part['valid'].mean()
        ax.set_xscale('log')
        ax.set_title(f'{template} · {tier} 台（下界 ⊆ 真值 ⊆ 上界：{valid:.0%}）' if zh else
                     f'{template} · {tier} hosts (low ⊆ truth ⊆ up: {valid:.0%})', fontsize=9)
        ax.set_xlabel('核实的事实条数（0 画在最左）' if zh else 'Facts verified (0 at far left)')
        ax.grid(alpha=0.3)
    for row in axes:
        row[0].set_ylabel('区间宽度\n（上下界被拿下主机数之差 / 主机数）' if zh else 'Interval width\n(host gap / hosts)')
    axes[0][0].legend(fontsize=8, frameon=False)
    fig.suptitle('图 7  核实预算曲线（简化版，阈值固定为 GBDT 主机级校准值，测试集）' if zh else
                 'Fig. 7  Verification-budget curve (simplified; thresholds fixed at GBDT host-level calibration; test split)')
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    folder = root / 'figures'
    fig.savefig(folder / f'fig7_budget_{lang}.png', dpi=200, bbox_inches='tight')
    fig.savefig(folder / f'fig7_budget_{lang}.pdf', bbox_inches='tight')
    plt.close(fig)
    return data


def main() -> None:
    """目标：并行算预算曲线并画图 7；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--workers', type=int, default=8)
    parser.add_argument('--per-stratum', type=int, default=15, help='每个模板 × 档取几个测试网络')
    parser.add_argument('--tiers', type=int, nargs='*', default=[25, 50, 100])
    parser.add_argument('--lang', default='zh', choices=['zh', 'en'])
    args = parser.parse_args()
    config = load_s2b_config(args.config)
    root = output_root(config)
    crc = read_json(root / 'results' / 'crc_results.json')['results']
    jobs = []
    for p in sorted((root / 'grid').glob('*.json')):
        g = read_json(p)
        if g['split'] != 'test' or g['tier'] not in args.tiers:
            continue
        key = f"{g['template']}|{g['tier']}|gbdt|host"
        if key in crc and sum(1 for j in jobs if j[2] == (g['template'], g['tier'])) < args.per_stratum:
            jobs.append((g['path'], crc[key]['calibration'], (g['template'], g['tier'])))
    rows, errors = [], []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(config,)) as pool:
        futures = [pool.submit(safe, p, c) for p, c, _ in jobs]
        for f in as_completed(futures):
            r = f.result()
            if isinstance(r, dict):
                errors.append(r)
                print('[出错]', r['path'], r['error'], r['traceback'])
            else:
                rows.extend(r)
    with (root / 'results' / 'budget_rows.jsonl').open('w', encoding='utf-8') as stream:
        for r in rows:
            stream.write(json.dumps(r, ensure_ascii=False) + '\n')
    data = figure7(rows, root, args.lang)
    write_json(root / 'figures' / f'fig_data_fig7_{args.lang}.json', data)
    print(f'网络 {len(jobs)} 个，出错 {len(errors)} 个')


if __name__ == '__main__':
    main()
