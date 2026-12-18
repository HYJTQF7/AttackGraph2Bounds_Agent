"""方法二（抽象 OS 和软件、只保留网络形状）的示意图：10 种形状的区级结构图、3 张示例网络、组合覆盖。

输入：bench/shapes.py 中的形状定义。输出：--out 目录下的 3 张 PNG（英文标签，用于汇报）。
示例网络用方法二文档中的步骤现场生成（角色比例 Dirichlet、root 比例、r、覆盖权重 1/(1+m_c)），
只用于展示，不是正式数据集。
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from shapes import ALL, SHAPES  # noqa: E402

BLUE, ORANGE, AQUA, YELLOW = '#257de0', '#f47230', '#00b894', '#f2a600'
GRAY, INK, INK2, GRID = '#c4c4c4', '#1f1f1f', '#6b6b6b', '#e6e6e6'
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 9, 'text.color': INK})

CLASS_LABEL = {'public': 'public svcs', 'server': 'servers', 'user': 'workstations', 'admin': 'admin PCs'}
ABBR = {'login': 'login', 'remote_desktop': 'rdp'}

# 区在每个小图里的位置（0-1 坐标）
LAYOUT = {
    'flat': {'lan': (0.5, 0.35)},
    'two_zone': {'dmz': (0.5, 0.6), 'internal': (0.5, 0.17)},
    'dmz_star': {'dmz': (0.5, 0.6), 'lan': (0.5, 0.17)},
    'star_user': {'dmz': (0.5, 0.64), 'admin': (0.19, 0.38), 'user': (0.81, 0.38), 'srv': (0.5, 0.1)},
    'dmz_hub': {'dmz': (0.5, 0.6), 'sub1': (0.2, 0.15), 'sub2': (0.8, 0.15)},
    'chain': {'dmz': (0.5, 0.64), 'user': (0.5, 0.37), 'ops': (0.5, 0.1)},
    'admin_jump': {'dmz': (0.5, 0.64), 'user': (0.19, 0.37), 'admin': (0.81, 0.37), 'srv': (0.5, 0.1)},
    'two_site': {'dmz_a': (0.25, 0.6), 'lan_a': (0.25, 0.13), 'lan_b': (0.78, 0.36)},
    'cage4': {'public': (0.5, 0.67), 'hq_admin': (0.14, 0.47), 'hq_office': (0.5, 0.47), 'contractor': (0.86, 0.47),
              'op_a_restricted': (0.25, 0.27), 'op_a_operational': (0.25, 0.07),
              'op_b_restricted': (0.75, 0.27), 'op_b_operational': (0.75, 0.07)},
    'nasim_tree': {'dmz': (0.5, 0.66), 't1': (0.26, 0.42), 't2': (0.74, 0.42),
                   't11': (0.1, 0.12), 't12': (0.37, 0.12), 't21': (0.63, 0.12), 't22': (0.9, 0.12)},
}
ZONE_LABEL = {'op_a_restricted': 'A restr.', 'op_a_operational': 'A oper.', 'op_b_restricted': 'B restr.',
              'op_b_operational': 'B oper.', 'hq_admin': 'HQ admin', 'hq_office': 'HQ office'}


def cat_text(cats) -> str:
    """目标：放行类别的简写；输入类别集合或 ALL；输出字符串（ALL 返回空串，图上不标）。"""
    if cats == ALL:
        return ''
    return ','.join(ABBR.get(c, c) for c in sorted(cats))


def draw_shapes(out: Path) -> None:
    """目标：画 10 种形状的区级结构；输入输出目录；输出 None（写 PNG）。"""
    fig, axes = plt.subplots(2, 5, figsize=(17, 7.6))
    for ax, (name, spec) in zip(axes.ravel(), SHAPES.items()):
        ax.set_xlim(-0.06, 1.06), ax.set_ylim(-0.05, 1.02), ax.axis('off')
        pos = dict(LAYOUT[name])
        small = len(pos) > 5
        bw = 0.2 if small else 0.38
        inet = (0.5, 0.93)
        boxes, sizes = {}, {}
        for z, (x, y) in pos.items():
            target = z == spec['target']
            classes = spec['zones'][z]
            if small:
                lines = [' / '.join(c[:3] for c in classes)]
            else:
                names = [CLASS_LABEL[c] for c in classes]
                lines = [', '.join(names[i:i + 2]) for i in range(0, len(names), 2)]
            bh = (0.085 if small else 0.09) + 0.045 * len(lines)
            ax.add_patch(FancyBboxPatch((x - bw / 2, y - bh / 2), bw, bh, boxstyle='round,pad=0.008,rounding_size=0.02',
                                        fc='#fde3d6' if target else '#e3effc', ec=ORANGE if target else BLUE,
                                        lw=2.0 if target else 1.2, zorder=3))
            ax.text(x, y + bh / 2 - 0.045, ZONE_LABEL.get(z, z), ha='center', va='center',
                    fontsize=8.5 if small else 9.5, fontweight='bold', zorder=4)
            ax.text(x, y + bh / 2 - 0.085, '\n'.join(lines), ha='center', va='top', fontsize=6.3 if small else 7,
                    color=INK2, zorder=4, linespacing=1.15)
            boxes[z], sizes[z] = (x, y), (bw, bh)

        def border(c, d, size, margin=0.012):
            """从框中心 c 沿方向 d 走到框边缘（再留一点空隙）的点。"""
            w, h = size
            tx = (w / 2 + margin) / abs(d[0]) if d[0] else np.inf
            ty = (h / 2 + margin) / abs(d[1]) if d[1] else np.inf
            t = min(tx, ty)
            return c[0] + d[0] * t, c[1] + d[1] * t

        ax.text(*inet, 'Internet\n(attacker)', ha='center', va='center', fontsize=8, color='white', fontweight='bold',
                bbox=dict(boxstyle='round,pad=0.3', fc=INK, ec=INK), zorder=5)
        for z, classes in spec['zones'].items():
            if 'public' in classes:
                x, y = boxes[z]
                d = np.array([x - inet[0], y - inet[1]])
                d = d / np.linalg.norm(d)
                end = border((x, y), -d, sizes[z])
                ax.add_patch(FancyArrowPatch((inet[0] + d[0] * 0.06, inet[1] + d[1] * 0.06), end, arrowstyle='-|>',
                                             mutation_scale=10, color=INK, lw=1.2, zorder=6))
                ax.text((inet[0] + end[0]) / 2 + 0.02, (inet[1] + end[1]) / 2, 'web,mail,vpn', fontsize=6.3,
                        color=INK, ha='left', va='center', zorder=6)
        pairs = {(a, b) for a, b, _ in spec['allow']}
        for a, b, cats in spec['allow']:
            pa, pb = np.array(boxes[a]), np.array(boxes[b])
            d = (pb - pa) / np.linalg.norm(pb - pa)
            both = (b, a) in pairs
            normal = np.array([-d[1], d[0]]) * (0.018 if both else 0.0)
            start = np.array(border(tuple(pa), d, sizes[a])) + normal
            end = np.array(border(tuple(pb), -d, sizes[b])) + normal
            ax.add_patch(FancyArrowPatch(tuple(start), tuple(end), arrowstyle='-|>', mutation_scale=8, color=INK2,
                                         lw=0.9, zorder=6))
            text = cat_text(cats)
            if text:
                lx, ly = start + (end - start) * 0.45 + normal * 2.2
                ax.text(lx, ly, text, fontsize=6, color=INK2, ha='center', va='center',
                        bbox=dict(boxstyle='round,pad=0.12', fc='white', ec='none', alpha=0.9), zorder=7)
        ax.set_title(name, fontsize=11, fontweight='bold', loc='left')
    handles = [Line2D([], [], marker='s', ls='', ms=11, mfc='#e3effc', mec=BLUE, label='zone (hosts inside talk freely)'),
               Line2D([], [], marker='s', ls='', ms=11, mfc='#fde3d6', mec=ORANGE, mew=2,
                      label='goal zone (holds the database targets)'),
               Line2D([0, 1], [0, 0], color=INK2, lw=1, marker='>', ms=5,
                      label='allowed traffic between zones (label = service categories; none = all)')]
    fig.legend(handles=handles, loc='lower center', ncol=3, frameon=False, fontsize=9)
    fig.suptitle('Method 2: the 10 zone-level network shapes (OS and software abstracted away; only structure kept)',
                 fontsize=13, y=0.995)
    fig.text(0.5, 0.945, 'Per network, the generator also draws role mix, host count, run-as share and (chain, nasim_tree) '
             'depth; hosts carry service categories, not software names.', ha='center', fontsize=9, color=INK2)
    fig.tight_layout(rect=(0, 0.05, 1, 0.94))
    fig.savefig(out / 'fig_m2_shapes.png', dpi=200)
    plt.close(fig)


# ================================================================== 方法二示例生成（只用于画图）
ROLES = {   # 角色 -> (主机类别, 服务类别)
    'web_server': ('public', ['web', 'login']), 'mail_server': ('public', ['mail', 'login']),
    'vpn_gateway': ('public', ['vpn', 'login']), 'dns_server': ('public', ['dns', 'login']),
    'app_server': ('server', ['web', 'ai_app', 'login']), 'file_server': ('server', ['file', 'nfs', 'login']),
    'monitoring': ('server', ['monitor', 'web', 'login']), 'internal_misc': ('server', ['other', 'login']),
    'workstation': ('user', ['login']), 'admin_pc': ('admin', ['login', 'rdp']),
}
STEP_COLOR = {'remote': BLUE, 'two_step': ORANGE, 'local': AQUA, 'library': YELLOW}
STEP_MARK = {'remote': 'o', 'two_step': 'D', 'local': '^', 'library': 'P'}


def combos_of(host: dict) -> list[tuple]:
    """目标：主机能放的组合 C(h)；输入主机；输出组合列表。"""
    out = []
    for cat, runas in host['services']:
        out.append(('remote', cat, runas))
        if runas == 'user':
            out.append(('two_step', cat, 'user'))
    if any(c == 'login' for c, _ in host['services']):
        out.append(('local', 'local', '-'))
    if host['services']:
        out.append(('library', 'library', '-'))
    return out


def generate(shape: str, rng: np.random.Generator, m: Counter, n_hosts: int = 100) -> dict:
    """目标：按方法二步骤生成一张示例网络并更新 m_c；输入形状、随机源、覆盖计数、主机数；输出网络 dict。"""
    spec = SHAPES[shape]
    zone_of_class = {}
    for z, classes in spec['zones'].items():
        for c in classes:
            zone_of_class.setdefault(c, []).append(z)
    roles = [r for r, (cls, _) in ROLES.items() if cls in zone_of_class]
    pi = rng.dirichlet(np.full(len(roles), 0.7))
    counts = np.maximum(1, np.round(pi * (n_hosts - 2))).astype(int)
    rho = rng.uniform(0.3, 0.7)
    hosts = []
    for role, k in zip(roles, counts):
        cls, cats = ROLES[role]
        for _ in range(k):
            z = zone_of_class[cls][int(rng.integers(len(zone_of_class[cls])))]
            hosts.append({'role': role, 'zone': z, 'services': [(c, 'root' if rng.random() < rho else 'user') for c in cats]})
    for _ in range(2):
        hosts.append({'role': 'database', 'zone': spec['target'],
                      'services': [('db', 'root' if rng.random() < rho else 'user'), ('login', 'root')]})
    r = rng.uniform(0.15, 0.45)
    score = np.array([max(1 / (1 + m[c]) for c in combos_of(h)) for h in hosts])
    chosen = rng.choice(len(hosts), size=int(round(r * len(hosts))), replace=False, p=score / score.sum())
    seen = set()
    for i in chosen:
        options = combos_of(hosts[i])
        w = np.array([1 / (1 + m[c]) for c in options])
        combo = options[int(rng.choice(len(options), p=w / w.sum()))]
        hosts[i]['combo'] = combo
        seen.add(combo)
    for c in seen:
        m[c] += 1
    return {'shape': shape, 'hosts': hosts, 'r': r, 'rho': rho, 'combos': seen}


def draw_examples(nets: list[dict], out: Path) -> None:
    """目标：画 3 张示例网络（每台主机一个点，按区分组，颜色和形状 = 漏洞组合的步骤类型）；输出 None。"""
    fig, axes = plt.subplots(1, len(nets), figsize=(17, 6.4), gridspec_kw={'width_ratios': [len(SHAPES[n['shape']]['zones']) for n in nets]})
    for ax, net in zip(axes, nets):
        zones = list(SHAPES[net['shape']]['zones'])
        cols = 6
        for zi, z in enumerate(zones):
            members = sorted([h for h in net['hosts'] if h['zone'] == z], key=lambda h: (h['role'] != 'database', h['role']))
            x0 = zi * (cols + 2)
            ax.text(x0 + (cols - 1) / 2, 1.6, f'{z}\n{len(members)} hosts', ha='center', va='bottom', fontsize=9)
            for k, h in enumerate(members):
                x, y = x0 + k % cols, -(k // cols)
                step = h.get('combo', (None,))[0]
                if h['role'] == 'database':
                    ax.scatter(x, y, s=150, marker='s', fc=STEP_COLOR.get(step, GRAY), ec=INK, lw=1.4, zorder=3)
                else:
                    ax.scatter(x, y, s=34 if step else 18, marker=STEP_MARK.get(step, 'o'), c=STEP_COLOR.get(step, GRAY),
                               ec='white', lw=0.5, zorder=3)
        ax.set_xlim(-1, len(zones) * (cols + 2) - 1)
        rows = max((sum(h['zone'] == z for h in net['hosts']) + cols - 1) // cols for z in zones)
        ax.set_ylim(-rows - 1.6, 3.2)
        ax.axis('off')
        steps = Counter(h['combo'][0] for h in net['hosts'] if 'combo' in h)
        ax.set_title(f"{net['shape']}\nr = {net['r']:.2f},  root share = {net['rho']:.2f},  "
                     f"{len(net['combos'])} distinct combos", fontsize=10.5, loc='left')
        ax.text(0, -rows - 0.9, '  '.join(f'{s}: {steps.get(s, 0)}' for s in STEP_COLOR), fontsize=8.5, color=INK2)
    handles = [Line2D([], [], marker='o', ls='', ms=6, mfc=GRAY, mec='white', label='no vulnerability')]
    handles += [Line2D([], [], marker=STEP_MARK[s], ls='', ms=8, mfc=c, mec='white', label=s.replace('_', '-'))
                for s, c in STEP_COLOR.items()]
    handles.append(Line2D([], [], marker='s', ls='', ms=10, mfc='white', mec=INK, mew=1.4, label='database (target)'))
    fig.legend(handles=handles, loc='lower center', ncol=6, frameon=False, fontsize=10)
    fig.suptitle('Method 2: example generated networks (one mark per host, grouped by zone; colour/shape = step type of its '
                 'vulnerability combo)', fontsize=12.5)
    fig.tight_layout(rect=(0, 0.06, 1, 0.95))
    fig.savefig(out / 'fig_m2_examples.png', dpi=200)
    plt.close(fig)


def draw_coverage(m: Counter, n_nets: int, out: Path) -> None:
    """目标：画覆盖权重下每种组合出现的网络张数 m_c；输入覆盖计数、网络张数、输出目录；输出 None。"""
    items = sorted(m.items(), key=lambda kv: (list(STEP_COLOR).index(kv[0][0]), -kv[1]))
    labels = [f'{s.replace("_", "-")} · {k}' + (f' ({i})' if i != '-' else '') for (s, k, i), _ in items]
    values = [v for _, v in items]
    fig, ax = plt.subplots(figsize=(12, 5.2))
    xs = np.arange(len(items))
    ax.bar(xs, values, width=0.72, color=[STEP_COLOR[s] for (s, _, _), _ in items], ec='white', lw=1)
    ax.set_xticks(xs, labels, rotation=60, ha='right', fontsize=8)
    ax.set_ylabel('networks containing the combo (m_c)')
    ax.yaxis.grid(True, color=GRID, lw=0.8), ax.set_axisbelow(True)
    for s in ('top', 'right'):
        ax.spines[s].set_visible(False)
    ax.set_title(f'Method 2 coverage after {n_nets} networks with weight 1/(1+m_c): '
                 f'{len(items)} combos, min {min(values)}, max {max(values)}', fontsize=11, loc='left', pad=34)
    handles = [Line2D([], [], marker='s', ls='', ms=9, mfc=c, mec='white', label=s.replace('_', '-')) for s, c in STEP_COLOR.items()]
    ax.legend(handles=handles, loc='lower left', bbox_to_anchor=(0, 1.06), frameon=False, ncol=4)
    fig.tight_layout()
    fig.savefig(out / 'fig_m2_coverage.png', dpi=200)
    plt.close(fig)


def main() -> None:
    """目标：生成三张图；输入命令行 --out、--seed、--per-shape；输出 None。"""
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    ap.add_argument('--seed', type=int, default=20261218)
    ap.add_argument('--per-shape', type=int, default=50)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    draw_shapes(out)
    rng = np.random.default_rng(args.seed)
    m: Counter = Counter()
    nets = []
    for i in range(args.per_shape):
        for shape in SHAPES:
            nets.append(generate(shape, rng, m))
    pick = {'dmz_star': None, 'chain': None, 'admin_jump': None}
    for net in reversed(nets):
        if net['shape'] in pick and pick[net['shape']] is None:
            pick[net['shape']] = net
    draw_examples(list(pick.values()), out)
    draw_coverage(m, len(nets), out)


if __name__ == '__main__':
    main()
