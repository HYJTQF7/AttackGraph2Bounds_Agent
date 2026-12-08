"""S2a 第 2 步：用第 1 步的结果画图 1–3（E1，动机实验）。

图 1  4 个展示网络（25/50/100/200 台各 1 个）：只看到的图、按文档的图、真值、全放行四种情况下被拿下的主机比例和攻击目标。
图 2  观测强度敏感性：横轴是观测强度 v，纵轴是只看到的图漏掉的真实被拿下主机比例、全放行多报的主机比例、
      目标级的漏报和误报；每档一种颜色，两种遮挡用实线和虚线区分；两个模板各一行。阴影为均值的 ±1 标准误。
图 3  50 台展示网络的区间示意图：按安全区画出每台主机，颜色表示它在 只看到的图 ⊆ 真值 ⊆ 全放行 中的位置。
输出：generate_network/s2a/figures/fig1_*.png|pdf、fig2_*.png|pdf、fig3_*.png|pdf，以及 fig_data.json（图里的数字）。
运行（项目根目录下，先跑完第 1 步）：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S2a_observation_E1/step2_figures.py
  英文标签：加 --lang en；换遮挡：--mask coverage_holes
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import math
from collections import defaultdict

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Patch  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

from a2b.observation.observe import load_observe_config, output_root  # noqa: E402
from a2b.common import read_json, read_jsonl, write_json  # noqa: E402

plt.rcParams['font.sans-serif'] = ['Noto Sans CJK SC', 'Noto Sans CJK JP', 'Noto Sans CJK HK', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

TEXT = {
    'zh': {
        'observed': '只看到的图', 'documented': '按文档的图', 'truth': '真值', 'allow_all': '全放行',
        'external': '外部攻击者', 'internal_foothold': '攻击者在一台工作站',
        'random': '随机缺口', 'coverage_holes': '探针覆盖缺口',
        'fig1_title': '图 1  只看到的 vs 全放行：被拿下的主机比例（{mask}，v={level}）',
        'fig1_y': '被拿下的内部主机比例', 'hosts': '{n} 台', 'target': '★ = 攻击目标被拿下',
        'fig2_title': '图 2  观测强度敏感性',
        'fig2_a': '只看到的图漏掉的\n真实被拿下主机比例', 'fig2_b': '全放行多报的主机\n（占内部主机比例）',
        'fig2_c': '目标级漏报率\n（只看到的图）', 'fig2_d': '目标级误报率\n（全放行）',
        'fig2_x': '观测强度 v', 'tier': '{t} 台',
        'fig3_title': '图 3  区间示意：只看到的图 ⊆ 真值 ⊆ 全放行（{n} 台网络，{mask}，v={level}）',
        'both': '已看到且属实', 'missed': '真实被拿下，只看到的图漏掉', 'excess': '只在全放行里出现（虚高）',
        'safe': '全放行也拿不下', 'target_mark': '攻击目标（数据库）', 'attacker': '攻击者起点', 'internet': '外网',
        'zone': {'fw': '防火墙', 'dmz': 'DMZ', 'lan': 'LAN', 'admin': 'Admin', 'user': 'User', 'inet': '外网'},
        'summary': '真值 {t} 台 · 只看到 {o} 台（漏 {m}） · 全放行 {a} 台（多 {e}）',
    },
    'en': {
        'observed': 'Observed-only', 'documented': 'Documented', 'truth': 'Ground truth', 'allow_all': 'Allow-all',
        'external': 'External attacker', 'internal_foothold': 'Attacker on a workstation',
        'random': 'random gaps', 'coverage_holes': 'sensor-coverage holes',
        'fig1_title': 'Fig. 1  Observed-only vs allow-all: share of hosts compromised ({mask}, v={level})',
        'fig1_y': 'Share of internal hosts compromised', 'hosts': '{n} hosts', 'target': '★ = attack target reached',
        'fig2_title': 'Fig. 2  Sensitivity to observation strength',
        'fig2_a': 'Truly compromised hosts\nmissed by observed-only', 'fig2_b': 'Hosts over-reported by\nallow-all (share of hosts)',
        'fig2_c': 'Target-level miss rate\n(observed-only)', 'fig2_d': 'Target-level false-alarm rate\n(allow-all)',
        'fig2_x': 'Observation strength v', 'tier': '{t} hosts',
        'fig3_title': 'Fig. 3  Observed-only ⊆ truth ⊆ allow-all ({n}-host network, {mask}, v={level})',
        'both': 'Observed and true', 'missed': 'True, missed by observed-only', 'excess': 'Only in allow-all (spurious)',
        'safe': 'Safe even under allow-all', 'target_mark': 'Attack target (database)', 'attacker': 'Attacker start',
        'internet': 'Internet',
        'zone': {'fw': 'Firewall', 'dmz': 'DMZ', 'lan': 'LAN', 'admin': 'Admin', 'user': 'User', 'inet': 'Internet'},
        'summary': 'truth {t} · observed {o} (missed {m}) · allow-all {a} (excess {e})',
    },
}
GRAPH_COLORS = {'observed': '#4C72B0', 'documented': '#8C8C8C', 'truth': '#C44E52', 'allow_all': '#DD8452'}
TIER_COLORS = {25: '#4C72B0', 50: '#55A868', 100: '#DD8452', 200: '#C44E52'}
STATUS_COLORS = {'both': '#C44E52', 'missed': '#F2A541', 'excess': '#BFD3E6', 'safe': '#FFFFFF'}
GRAPHS = ['observed', 'documented', 'truth', 'allow_all']


def save(fig, root, name: str) -> None:
    """目标：把图存成 PNG 和 PDF；输入 Figure、输出目录、文件名（不带扩展名）；输出 None。"""
    folder = root / 'figures'
    folder.mkdir(parents=True, exist_ok=True)
    fig.savefig(folder / f'{name}.png', dpi=200, bbox_inches='tight')
    fig.savefig(folder / f'{name}.pdf', bbox_inches='tight')
    plt.close(fig)


# ------------------------------------------------------------------ 图 1
def figure1(rows: list[dict], showcase: dict, config: dict, mask: str, t: dict, root) -> dict:
    """目标：画图 1；输入统计行、showcase.json、观测配置、遮挡名、文字表、输出目录；输出图里的数字 dict。"""
    level = config['default_level']
    selection = sorted(showcase['selection'], key=lambda s: s['tier'])
    scenarios = ['external', 'internal_foothold']
    data = {}
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.6), sharey=True)
    width = 0.2
    for ax, scenario in zip(axes, scenarios):
        for gi, sel in enumerate(selection):
            match = [r for r in rows if r['network'] == sel['id'] and r['scenario'] == scenario
                     and r['mask'] == mask and r['level'] == level]
            if not match:
                continue
            r = match[0]
            data[f"{sel['id']}|{scenario}"] = {g: {'hosts': r[f'{g}_hosts'], 'targets': r[f'{g}_targets']} for g in GRAPHS}
            for k, g in enumerate(GRAPHS):
                value = r[f'{g}_hosts'] / r['n_hosts']
                x = gi + (k - 1.5) * width
                ax.bar(x, value, width, color=GRAPH_COLORS[g], edgecolor='black', linewidth=0.4,
                       label=t[g] if gi == 0 else None)
                ax.text(x, value + 0.015, str(r[f'{g}_hosts']), ha='center', va='bottom', fontsize=7)
                if r[f'{g}_targets'] > 0:
                    ax.text(x, value + 0.075, '★', ha='center', va='bottom', fontsize=9, color='black')
        ax.set_xticks(range(len(selection)))
        ax.set_xticklabels([t['hosts'].format(n=s['tier']) for s in selection])
        ax.set_title(t[scenario])
        ax.set_ylim(0, 1.18)
        ax.grid(axis='y', alpha=0.3)
    axes[0].set_ylabel(t['fig1_y'])
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc='lower center', ncol=4, frameon=False, bbox_to_anchor=(0.5, -0.04))
    fig.suptitle(t['fig1_title'].format(mask=t[mask], level=level))
    fig.text(0.99, 0.01, t['target'], ha='right', fontsize=8)
    fig.tight_layout(rect=(0, 0.06, 1, 0.95))
    save(fig, root, f'fig1_showcase_{mask}')
    return data


# ------------------------------------------------------------------ 图 2
def mean_se(values: list[float]) -> tuple[float, float]:
    """目标：均值和标准误；输入数值 list；输出 (均值, 标准误)，空表时为 (nan, nan)。"""
    if not values:
        return math.nan, math.nan
    m = sum(values) / len(values)
    if len(values) < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in values) / (len(values) - 1)
    return m, math.sqrt(var / len(values))


def figure2(rows: list[dict], config: dict, t: dict, root) -> dict:
    """目标：画图 2；输入统计行、观测配置、文字表、输出目录；输出图里的数字 dict。

    四个量（每个网络、每个场景算一个值，再对网络和场景取平均）：
      (a) 只看到的图漏掉的真实被拿下主机 / 真实被拿下主机（真值为 0 台时不计）；
      (b) 全放行多报的主机 / 内部主机数；
      (c) 目标级漏报：真值拿下了至少一个目标、只看到的图一个都没拿下的比例（只在真值拿下目标的场景里算）；
      (d) 目标级误报：全放行拿下了目标、真值没有的比例（只在真值没拿下目标的场景里算）。
    """
    templates = [tp for tp in config['templates'] if any(r['template'] == tp for r in rows)]
    metrics = [
        ('fig2_a', lambda r: r['observed_missed_hosts'] / r['truth_hosts'] if r['truth_hosts'] else None),
        ('fig2_b', lambda r: r['allow_all_excess_hosts'] / r['n_hosts']),
        ('fig2_c', lambda r: float(r['observed_targets'] == 0) if r['truth_targets'] > 0 else None),
        ('fig2_d', lambda r: float(r['allow_all_targets'] > 0) if r['truth_targets'] == 0 else None),
    ]
    fig, axes = plt.subplots(len(templates), 4, figsize=(15, 3.6 * len(templates)), squeeze=False)
    data = {}
    styles = {'random': '-', 'coverage_holes': '--'}
    for i, template in enumerate(templates):
        for j, (key, fn) in enumerate(metrics):
            ax = axes[i][j]
            for tier in config['tiers']:
                for mask in config['masks']:
                    points = defaultdict(list)
                    for r in rows:
                        if r['template'] == template and r['tier'] == tier and r['mask'] == mask:
                            v = fn(r)
                            if v is not None:
                                points[r['level']].append(v)
                    if not points:
                        continue
                    xs = sorted(points)
                    stats = [mean_se(points[x]) for x in xs]
                    ys = [s[0] for s in stats]
                    se = [s[1] for s in stats]
                    ax.plot(xs, ys, styles.get(mask, '-'), marker='o', ms=3, color=TIER_COLORS.get(tier, 'black'))
                    ax.fill_between(xs, [y - e for y, e in zip(ys, se)], [y + e for y, e in zip(ys, se)],
                                    color=TIER_COLORS.get(tier, 'black'), alpha=0.12, linewidth=0)
                    data[f'{template}|{key}|{tier}|{mask}'] = {str(x): {'mean': y, 'se': e, 'n': len(points[x])}
                                                             for x, y, e in zip(xs, ys, se)}
            ax.set_title(t[key], fontsize=9)
            ax.set_ylim(-0.02, 1.02)
            ax.grid(alpha=0.3)
            if i == len(templates) - 1:
                ax.set_xlabel(t['fig2_x'])
            if j == 0:
                ax.set_ylabel(template.upper() if template == 'ait' else template, fontsize=11)
    handles = [Line2D([], [], color=TIER_COLORS[tier], marker='o', label=t['tier'].format(t=tier)) for tier in config['tiers']]
    handles += [Line2D([], [], color='black', linestyle=styles[m], label=t[m]) for m in config['masks'] if m in styles]
    fig.legend(handles=handles, loc='lower center', ncol=len(handles), frameon=False, bbox_to_anchor=(0.5, -0.03))
    fig.suptitle(t['fig2_title'])
    fig.tight_layout(rect=(0, 0.05, 1, 0.96))
    save(fig, root, 'fig2_sensitivity')
    return data


# ------------------------------------------------------------------ 图 3
def status_of(row: dict) -> str:
    """目标：判断一台主机在区间里的位置；输入逐台主机结果行；输出 'both'/'missed'/'excess'/'safe'。"""
    if row['truth']:
        return 'both' if row['observed'] else 'missed'
    return 'excess' if row['allow_all'] else 'safe'


def draw_network(ax, hosts: list[dict], attacker: str, t: dict, per_row: int = 6) -> dict:
    """目标：按安全区画出一个网络的全部主机；输入坐标轴、逐台主机结果、攻击者起点、文字表、每行主机数；输出各状态计数。"""
    order = ['inet', 'fw', 'dmz', 'user', 'admin', 'lan']
    zones = sorted({h['zone'] for h in hosts}, key=lambda z: order.index(z) if z in order else 99)
    columns = ['inet'] + zones
    x0, counts = 0.0, defaultdict(int)
    for zone in columns:
        members = [] if zone == 'inet' else sorted((h for h in hosts if h['zone'] == zone), key=lambda h: h['id'])
        ncol = 1 if zone in ('inet', 'fw') else min(per_row, max(1, len(members)))
        nrow = 1 if zone == 'inet' else max(1, math.ceil(len(members) / ncol))
        width, height = ncol * 1.0 + 0.6, nrow * 1.0 + 0.9
        ax.add_patch(FancyBboxPatch((x0, -height), width, height, boxstyle='round,pad=0.05,rounding_size=0.2',
                                    facecolor='#F7F7F7', edgecolor='#999999', linewidth=0.8))
        ax.text(x0 + width / 2, 0.25, t['zone'].get(zone, zone), ha='center', va='bottom', fontsize=9, fontweight='bold')
        if zone == 'inet':
            marker = '^' if attacker == 'internet' else 'o'
            ax.scatter(x0 + 0.8, -0.95, s=260, marker=marker, facecolor='#333333' if attacker == 'internet' else 'white',
                       edgecolor='black', zorder=3)
            ax.text(x0 + 0.8, -1.55, t['internet'], ha='center', va='top', fontsize=7)
        for k, h in enumerate(members):
            cx, cy = x0 + 0.8 + (k % ncol) * 1.0, -0.95 - (k // ncol) * 1.0
            status = status_of(h)
            counts[status] += 1
            ax.scatter(cx, cy, s=230, marker='s', facecolor=STATUS_COLORS[status],
                       edgecolor='black', linewidth=2.2 if h['is_target'] else 0.6, zorder=3,
                       hatch='////' if status == 'excess' else None)
            if h['id'] == attacker:
                ax.scatter(cx, cy, s=70, marker='^', color='black', zorder=4)
            if h['is_target']:
                ax.text(cx, cy, 'DB', ha='center', va='center', fontsize=6, fontweight='bold', zorder=5)
        x0 += width + 0.4
    ax.set_xlim(-0.3, x0)
    ax.set_aspect('equal')
    ax.axis('off')
    return dict(counts)


def figure3(showcase: dict, config: dict, mask: str, t: dict, root) -> dict:
    """目标：画图 3；输入 showcase.json、观测配置、遮挡名、文字表、输出目录；输出各状态计数 dict。"""
    tier = config['showcase']['figure3_tier']
    sel = next((s for s in showcase['selection'] if s['tier'] == tier), None)
    if sel is None or sel['id'] not in showcase['networks']:
        print(f'没有 {tier} 台的展示网络结果，跳过图 3')
        return {}
    net = showcase['networks'][sel['id']]
    scenarios = ['external', 'internal_foothold']
    fig, axes = plt.subplots(len(scenarios), 1, figsize=(14, 4.2 * len(scenarios)))
    data = {}
    for ax, scenario in zip(axes, scenarios):
        hosts = net['hosts'].get(f'{scenario}|{mask}')
        if not hosts:
            continue
        counts = draw_network(ax, hosts, net['scenarios'][scenario], t)
        n_true = counts.get('both', 0) + counts.get('missed', 0)
        n_allow = n_true + counts.get('excess', 0)
        summary = t['summary'].format(t=n_true, o=counts.get('both', 0), m=counts.get('missed', 0),
                                      a=n_allow, e=counts.get('excess', 0))
        ax.set_title(f"{t[scenario]}：{summary}" if t is TEXT['zh'] else f"{t[scenario]}: {summary}", fontsize=10, loc='left', pad=22)
        data[scenario] = counts
    legend = [Patch(facecolor=STATUS_COLORS[k], edgecolor='black', hatch='////' if k == 'excess' else None, label=t[k])
              for k in ('both', 'missed', 'excess', 'safe')]
    legend += [Patch(facecolor='white', edgecolor='black', linewidth=2.2, label=t['target_mark']),
               Line2D([], [], marker='^', color='black', linestyle='', label=t['attacker'])]
    fig.legend(handles=legend, loc='lower center', ncol=6, frameon=False, bbox_to_anchor=(0.5, -0.01), fontsize=8)
    fig.suptitle(t['fig3_title'].format(n=net['n_hosts'], mask=t[mask], level=config['default_level']))
    fig.tight_layout(rect=(0, 0.04, 1, 0.96))
    save(fig, root, f'fig3_bracket_{mask}')
    return data


def main() -> None:
    """目标：读第 1 步的结果并画图 1–3；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--mask', default='random', choices=['random', 'coverage_holes'], help='图 1、图 3 用哪种遮挡')
    parser.add_argument('--lang', default='zh', choices=['zh', 'en'])
    args = parser.parse_args()
    config = load_observe_config(args.config)
    root = output_root(config)
    rows = read_jsonl(root / 'e1_rows.jsonl')
    if not rows:
        raise SystemExit('没有统计结果：请先运行 experiments/S2a_observation_E1/step1_observe_e1.py')
    showcase = read_json(root / 'showcase.json')
    t = TEXT[args.lang]
    data = {'fig1': figure1(rows, showcase, config, args.mask, t, root),
            'fig2': figure2([r for r in rows if r['template'] in config['templates']], config, t, root),
            'fig3': figure3(showcase, config, args.mask, t, root)}
    write_json(root / 'figures' / f'fig_data_{args.mask}_{args.lang}.json', data)
    print(f"图已写入 {root / 'figures'}")


if __name__ == '__main__':
    main()
