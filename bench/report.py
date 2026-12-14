"""训练基准第 4 步：汇总初步生成的统计并画图。

输入：<output_dir>/rows.jsonl 和各网络的 network.json.gz。
输出：<output_dir>/report/summary.json、shape_table.csv 和 fig_*.png（供方法说明的"初步结果"一节使用）。
运行：python3 -B bench/report.py
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import yaml  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'S1'), str(ROOT / 'bench')]
from lib_common import read_json  # noqa: E402
from shapes import SHAPES  # noqa: E402

SERIES = ['#257de0', '#f47230', '#00b894']    # 参考调色板的前三个类别色（全配对校验通过）
GRAY, TEXT, TEXT2 = '#b8b8b8', '#191919', '#666666'
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 9, 'axes.edgecolor': '#cccccc', 'axes.labelcolor': TEXT,
                     'xtick.color': TEXT2, 'ytick.color': TEXT2, 'axes.spines.top': False, 'axes.spines.right': False})
RULE_SHORT = ['0 principal compromised -> account hosts', '1 local exploit', '2 remote exploit (server)',
              '3 remote exploit (client)', '4 trojan via writable file', '5 multi-hop access', '6 direct network access',
              '7 on-host access', '8 access via code execution', '9 access via login service', '10 code exec -> file access',
              '11 password sniffing (root)', '12 password sniffing (user)', '13 sshd login service', '14 VPN login service',
              '15 NFS (client -> server)', '16 NFS (server -> client)', '17 NFS shell', '18 file protection',
              '19 vulExists from vulProperty', '20 hypothetical bug', '21 library bug', '22 malicious site (careless)',
              '23 malicious site (careful)', '24 compromised website']


def main() -> None:
    """目标：读统计行，写表格和图；输入无；输出 None。"""
    config = yaml.safe_load((ROOT / 'bench' / 'config.yaml').read_text())
    base = ROOT / config['output_dir']
    out = base / 'report'
    out.mkdir(parents=True, exist_ok=True)
    rows = [json.loads(line) for line in (base / 'rows.jsonl').read_text().splitlines()]
    shapes = [s for s in SHAPES if any(r['shape'] == s for r in rows)]
    by_shape = defaultdict(list)
    for r in rows:
        by_shape[r['shape']].append(r)

    # ---------------------------------------------------------------- 表格
    table = []
    for s in shapes:
        rs = by_shape[s]

        def mean(f):
            return float(np.mean([f(r) for r in rs]))
        table.append({
            'shape': s, 'networks': len(rs), 'resampled': sum(r['attempt'] > 0 for r in rs),
            'r_target': mean(lambda r: r['r_target']), 'r_achieved': mean(lambda r: r['r_achieved']),
            'r_remote': mean(lambda r: r['r_remote_achieved']), 'q_target': mean(lambda r: r['q_target']),
            'q_achieved': mean(lambda r: r['q_achieved']),
            'ext_reach_full': mean(lambda r: r['analysis']['external']['target']),
            'ext_reach_real': mean(lambda r: r['analysis']['external_real']['target']),
            'int_reach_full': mean(lambda r: r['analysis']['internal']['target']),
            'int_reach_real': mean(lambda r: r['analysis']['internal_real']['target']),
            'owned_ext_full': mean(lambda r: r['analysis']['external']['owned']),
            'owned_ext_real': mean(lambda r: r['analysis']['external_real']['owned']),
            'rule_types_full': mean(lambda r: len(r['analysis']['external']['rules'])),
            'rule_types_real': mean(lambda r: len(r['analysis']['external_real']['rules'])),
            'real_distinct_cves': mean(lambda r: r['real_distinct_cves']),
            'server_remote_cves': mean(lambda r: r['real_server_remote_cves']),
            'ai_hosts': mean(lambda r: r['ai_hosts']),
        })
    with (out / 'shape_table.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(table[0]))
        writer.writeheader()
        for row in table:
            writer.writerow({k: (round(v, 3) if isinstance(v, float) else v) for k, v in row.items()})

    # 全局统计
    combos = Counter(tuple(c[:2]) if c[0] != 'library' else ('library', 'library') for r in rows for c in r['generated_combos'])
    steps = Counter(c[0] for r in rows for c in r['generated_combos'])
    programs = Counter(p for r in rows for p in r['real_server_remote_programs'])
    covered = Counter(tuple(c) for r in rows for c in r['real_covered_combos'])
    fired = {mode: Counter(int(k) for r in rows for k in r['analysis'][mode]['rules']) for mode in ('external', 'external_real', 'internal', 'internal_real')}
    windows = Counter(r['window'] for r in rows)
    os_counts = Counter(v for r in rows for v in r['os_of_role'].values())
    summary = {
        'networks': len(rows), 'windows': windows, 'os_role_draws': os_counts, 'r1_band': None,
        'r_target_mean': float(np.mean([r['r_target'] for r in rows])), 'r_achieved_mean': float(np.mean([r['r_achieved'] for r in rows])),
        'r_gap_by_window': {w: float(np.mean([r['r_target'] - r['r_achieved'] for r in rows if r['window'] == w])) for w in windows},
        'q_achieved_mean': float(np.mean([r['q_achieved'] for r in rows])),
        'generated_steps': steps, 'generated_combos_top': combos.most_common(20),
        'generated_unfixed_share': sum(r['generated_unfixed'] for r in rows) / max(1, sum(len(r['generated_combos']) + sum(c[0] == 'two_step' for c in r['generated_combos']) for r in rows)),
        'real_server_remote_programs': programs, 'real_covered_combos': covered.most_common(20),
        'rule_fired_share': {m: {i: c / len(rows) for i, c in sorted(v.items())} for m, v in fired.items()},
        'unreachable_external_full': sum(not r['analysis']['external']['target'] for r in rows) / len(rows),
        'unreachable_external_real': sum(not r['analysis']['external_real']['target'] for r in rows) / len(rows),
        'resampled_networks': sum(r['attempt'] > 0 for r in rows),
        'ai_networks': sum(r['ai_hosts'] > 0 for r in rows),
    }
    first = next(base.glob('*/*/network.json.gz'))
    summary['r1_band'] = read_json(first)['r1_heldout_band']
    (out / 'summary.json').write_text(json.dumps(summary, indent=1, default=lambda o: dict(o)))

    # ---------------------------------------------------------------- 图 1：规则覆盖热图（外部攻击者，真实 vs 全部）
    fig, axes = plt.subplots(1, 2, figsize=(11, 7.2), sharey=True)
    for ax, mode, title in ((axes[0], 'external_real', 'Real facts only (F*_real)'), (axes[1], 'external', 'Real + simulated (F*)')):
        grid = np.array([[np.mean([str(i) in r['analysis'][mode]['rules'] or i in r['analysis'][mode]['rules'] for r in by_shape[s]])
                          for s in shapes] for i in range(25)])
        image = ax.imshow(grid, cmap='Blues', vmin=0, vmax=1, aspect='auto')
        ax.set_xticks(range(len(shapes)), shapes, rotation=45, ha='right')
        ax.set_title(title, color=TEXT, fontsize=10)
        for spine in ax.spines.values():
            spine.set_visible(False)
    axes[0].set_yticks(range(25), RULE_SHORT)
    cbar = fig.colorbar(image, ax=axes, shrink=0.6, pad=0.02)
    cbar.set_label('share of networks where the rule fired', color=TEXT2)
    fig.suptitle('MulVAL rule coverage per shape (outside attacker, 50 networks per shape)', color=TEXT, fontsize=11)
    fig.savefig(out / 'fig_rule_coverage.png', dpi=200, bbox_inches='tight')
    plt.close(fig)

    # ---------------------------------------------------------------- 图 2：目标可达比例（外部攻击者）
    fig, ax = plt.subplots(figsize=(9, 3.6))
    x = np.arange(len(shapes))
    width = 0.38
    real = [t['ext_reach_real'] for t in table]
    full = [t['ext_reach_full'] for t in table]
    ax.bar(x - width / 2 - 0.01, real, width, color=SERIES[0], label='Real facts only (F*_real)')
    ax.bar(x + width / 2 + 0.01, full, width, color=SERIES[1], label='Real + simulated (F*)')
    ax.set_xticks(x, shapes, rotation=30, ha='right')
    ax.set_ylim(0, 1.05)
    ax.set_ylabel('share of networks: database reached as root')
    ax.yaxis.grid(True, color='#eeeeee')
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc='upper left', bbox_to_anchor=(0, 1.15), ncol=2)
    fig.savefig(out / 'fig_reachability.png', dpi=200, bbox_inches='tight')
    plt.close(fig)

    # ---------------------------------------------------------------- 图 3：r 目标 vs 实际
    fig, ax = plt.subplots(figsize=(5.2, 4.4))
    for color, window, label in ((SERIES[0], 'old', 'old window (2022-23)'), (SERIES[1], 'new', 'new window (2025-26)')):
        pts = [(r['r_target'], r['r_achieved']) for r in rows if r['window'] == window]
        ax.scatter(*zip(*pts), s=14, color=color, alpha=0.75, edgecolors='white', linewidths=0.5, label=label)
    ax.plot([0, 1], [0, 1], color=GRAY, linewidth=1)
    band = summary['r1_band']
    ax.axvspan(band[0], band[1], color='#f2f2f2', zorder=0)
    ax.text((band[0] + band[1]) / 2, 0.02, 'held-out\nband r1', ha='center', fontsize=7, color=TEXT2)
    ax.set_xlim(0, 0.9)
    ax.set_ylim(0, 0.9)
    ax.set_xlabel('target r (drawn)')
    ax.set_ylabel('achieved r (hosts with a usable real CVE)')
    ax.legend(frameon=False, loc='upper left')
    fig.savefig(out / 'fig_r_target_vs_achieved.png', dpi=200, bbox_inches='tight')
    plt.close(fig)

    # ---------------------------------------------------------------- 图 4：组合的来源（真实覆盖 vs 模拟补充）
    step_names = ['remote', 'two_step', 'local', 'library']
    real_counts = [sum(v for k, v in covered.items() if k[0] == s) for s in step_names]
    gen_counts = [steps.get(s, 0) for s in step_names]
    fig, ax = plt.subplots(figsize=(7, 3.2))
    y = np.arange(len(step_names))
    ax.barh(y - 0.2, real_counts, 0.38, color=SERIES[0], label='covered by real CVEs (network-combos)')
    ax.barh(y + 0.2, gen_counts, 0.38, color=SERIES[1], label='added by simulated layer (placements)')
    ax.set_yticks(y, ['remote service', 'two-step (service + local)', 'login + local', 'shared library'])
    ax.invert_yaxis()
    ax.xaxis.grid(True, color='#eeeeee')
    ax.set_axisbelow(True)
    ax.set_xlabel(f'count over {len(rows)} networks')
    ax.legend(frameon=False, loc='upper center', bbox_to_anchor=(0.4, 1.2), ncol=2)
    fig.savefig(out / 'fig_combos.png', dpi=200, bbox_inches='tight')
    plt.close(fig)

    # ---------------------------------------------------------------- 图 5：示例网络（区、主机状态、区间放行）
    examples = ['dmz_star', 'chain', 'admin_jump']
    fig, axes = plt.subplots(1, len(examples), figsize=(13, 5.2))
    for ax, s in zip(axes, examples):
        pick = sorted(by_shape[s], key=lambda r: abs(r['r_achieved'] - 0.4))[0]
        net = read_json(base / s / pick['id'] / 'network.json.gz')
        gen_hosts = {g['host'] for g in net['generated']}
        zones = list(SHAPES[s]['zones'])
        cols = 6
        for i, z in enumerate(zones):
            hs = sorted((h for h in net['hosts'] if h['zone'] == z), key=lambda h: h['role'] != 'database')
            x0 = i * (cols + 3)
            for j, h in enumerate(hs):
                real_v = any(e[1] == 'privEscalation' for v in h['real_vulns'] for e in v['effects'])
                color = SERIES[2] if (real_v and h['id'] in gen_hosts) else SERIES[1] if h['id'] in gen_hosts else SERIES[0] if real_v else GRAY
                db = h['role'] == 'database'
                ax.scatter(x0 + (j % cols), -(j // cols), s=60 if db else 24, color=color, marker='s' if db else 'o',
                           edgecolors=TEXT if db else 'white', linewidths=1.0 if db else 0.5)
            ax.text(x0 + (cols - 1) / 2, 1.0, f'{z}\n{len(hs)} hosts', ha='center', fontsize=8, color=TEXT)
        ax.set_ylim(-15, 2.2)
        ax.set_xlim(-1, len(zones) * (cols + 3) - 1)
        reach = 'reached' if pick['analysis']['external']['target'] else 'not reached'
        ax.set_title(f"{s}: r = {pick['r_achieved']:.2f}, q = {pick['q_achieved']:.2f}, target {reach}", fontsize=9, color=TEXT, pad=14)
        ax.axis('off')
    handles = [plt.Line2D([], [], marker='o', linestyle='', color=c, label=l, markersize=6) for c, l in
               ((GRAY, 'no usable vuln'), (SERIES[0], 'real CVE'), (SERIES[1], 'simulated only'), (SERIES[2], 'real + simulated'))]
    handles.append(plt.Line2D([], [], marker='s', linestyle='', color='white', markeredgecolor=TEXT, label='database (target)', markersize=7))
    fig.legend(handles=handles, loc='lower center', ncol=5, frameon=False)
    fig.suptitle('Example generated networks (one dot per host, grouped by zone)', fontsize=10, color=TEXT, y=1.02)
    fig.savefig(out / 'fig_examples.png', dpi=200, bbox_inches='tight')
    plt.close(fig)
    print(json.dumps({k: summary[k] for k in ('networks', 'r_target_mean', 'r_achieved_mean', 'r_gap_by_window', 'q_achieved_mean',
                                               'unreachable_external_full', 'unreachable_external_real', 'resampled_networks')}, indent=1, default=dict))
    for t in table:
        print({k: (round(v, 2) if isinstance(v, float) else v) for k, v in t.items()})


if __name__ == '__main__':
    main()
