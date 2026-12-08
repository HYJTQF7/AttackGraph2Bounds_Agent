"""S3bench 第 3 步：CRC 校准（复用 S2b 第 4 步的函数）、测试集上与基线对比、英文图表。

方法（每个模板 × 档单独校准；整个网络为可交换单位）：
  observed     closure(O)，只看到的图（基线）
  documented   closure(O ∪ D)，按文档的图（传统 MulVAL 做法，基线）
  allow_all    closure(O ∪ D ∪ C)，全放行（基线）
  crc_<打分器>  [closure(G_low), closure(G_up)]，三个阈值由 CRC 选出；打分器为 gbdt_witness / gbdt_fact / template
指标（测试集）：
  up_cover     1 − P(真值有被拿下的主机不在图里)（任一场景），即上界覆盖率；目标 ≥ 1 − ε1
  low_valid    1 − P(图里有真值没有的被拿下主机)，即下界有效率；目标 ≥ 1 − ε3
  hosts_frac / missed / excess   被拿下主机比例、漏报、多报（两个场景平均）
  tight_host   (|G_up| − |T|) / (|全放行| − |T|)，越小越紧
  width_host   (|G_up| − |G_low|) / 主机数
  另做推导级（任意一条结论）的同一组指标。
输出：generate_network/s3bench/results/（crc_results.json、method_rows.jsonl、tables/*.csv|md）和 figures/（PNG、PDF）
运行（项目根目录下，先跑完第 2 步）：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S3bench_stress/step3_crc.py
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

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

from lib_bench import load_bench_config, md, output_root  # noqa: E402
from a2b.scoring.metrics import auc_scores  # noqa: E402
from a2b.calibration.crc import calibrate, crc_lower, crc_upper, losses, split_calibration  # noqa: E402
from a2b.common import read_json, write_json  # noqa: E402

plt.rcParams['font.family'] = 'DejaVu Sans'
SCORERS = ['gbdt_witness', 'gbdt_fact', 'template']
LABEL = {'observed': 'Observed-only', 'documented': 'Doc-based (MulVAL)', 'allow_all': 'Allow-all',
         'crc_gbdt_witness': 'CRC + witness GBDT (ours)', 'crc_gbdt_fact': 'CRC + fact-level GBDT (S2b)',
         'crc_template': 'CRC + template-only', 'gbdt_witness': 'Witness GBDT (ours)',
         'gbdt_fact': 'Fact-level GBDT (S2b)', 'template': 'Template-only'}
COLOR = {'gbdt_witness': '#C44E52', 'gbdt_fact': '#4C72B0', 'template': '#8C8C8C'}


def point_row(net: dict, point: dict, n: int) -> dict:
    """目标：一个图（网格点或基线）相对真值的指标；输入网格结果、网格点、主机数；输出 dict。"""
    sc = point['scenarios']
    return {'miss_host': int(any(v['missed'] > 0 for v in sc.values())),
            'miss_term': int(any(v['terms_missed'] > 0 for v in sc.values())),
            'exc_host_any': int(any(v['excess'] > 0 for v in sc.values())),
            'exc_term_any': int(any(v['terms_excess'] > 0 for v in sc.values())),
            'hosts_frac': float(np.mean([v['hosts'] / n for v in sc.values()])),
            'missed': float(np.mean([v['missed'] for v in sc.values()])),
            'excess': float(np.mean([v['excess'] for v in sc.values()])),
            'target_missed': float(np.mean([v['target_missed'] for v in sc.values()])),
            'terms': float(np.mean([v['terms'] for v in sc.values()]))}


def method_rows(net: dict, cals: dict) -> list[dict]:
    """目标：一个测试网络上所有方法的指标；输入网格结果、{打分器: {'host': cal, 'term': cal}}；输出行 list。"""
    n = net['n_hosts']
    truth_frac = float(np.mean([v['hosts'] / n for v in net['truth'].values()]))
    base = {'network': net['id'], 'template': net['template'], 'tier': net['tier'], 'n_hosts': n,
            'truth_frac': truth_frac}
    aa = net['allow_all']
    out = []
    for m in ('observed', 'documented', 'allow_all'):
        r = point_row(net, net[m], n)
        out.append({**base, 'method': m, 'level': 'host', 'up_cover': 1 - r['miss_host'], 'low_valid': 1 - r['exc_host_any'],
                    'up_cover_term': 1 - r['miss_term'], 'low_valid_term': 1 - r['exc_term_any'],
                    'hosts_frac': r['hosts_frac'], 'missed': r['missed'], 'excess': r['excess'],
                    'target_missed': r['target_missed']})
    for scorer, by_level in cals.items():
        for level, cal in by_level.items():
            grid = net['scorers'][scorer]
            up = grid['upper'][cal['k_up']] if cal['k_up'] is not None else aa
            low = grid['lower'][cal['j_low']] if cal['j_low'] is not None else net['observed']
            ru, rl = point_row(net, up, n), point_row(net, low, n)
            tight = []
            for sc, t in net['truth'].items():
                a, u = aa['scenarios'][sc]['hosts'], up['scenarios'][sc]['hosts']
                tight.append((u - t['hosts']) / (a - t['hosts']) if a > t['hosts'] else math.nan)
            tight_t = []
            for sc, t in net['truth'].items():
                a, u = aa['scenarios'][sc]['terms'], up['scenarios'][sc]['terms']
                tight_t.append((u - t['terms']) / (a - t['terms']) if a > t['terms'] else math.nan)
            out.append({**base, 'method': f'crc_{scorer}', 'level': level,
                        'up_cover': 1 - ru['miss_host'], 'low_valid': 1 - rl['exc_host_any'],
                        'up_cover_term': 1 - ru['miss_term'], 'low_valid_term': 1 - rl['exc_term_any'],
                        'hosts_frac': ru['hosts_frac'], 'low_frac': rl['hosts_frac'],
                        'missed': ru['missed'], 'excess': ru['excess'], 'target_missed': ru['target_missed'],
                        'width_host': ru['hosts_frac'] - rl['hosts_frac'],
                        'tight_host': float(np.nanmean(tight)) if not all(map(math.isnan, tight)) else math.nan,
                        'tight_term': float(np.nanmean(tight_t)) if not all(map(math.isnan, tight_t)) else math.nan,
                        'frac_C_up': up['n_C'] / max(1, net['hidden']['C']),
                        'n_verify': (net['hidden']['D'] + up['n_C']) - (low['n_D'] + low['n_C'])})
    return out


# ------------------------------------------------------------------ 图
def save(fig, root: Path, name: str) -> None:
    folder = root / 'figures'
    folder.mkdir(parents=True, exist_ok=True)
    fig.savefig(folder / f'{name}.png', dpi=200, bbox_inches='tight')
    fig.savefig(folder / f'{name}.pdf', bbox_inches='tight')
    plt.close(fig)


def fig_scorers(scored: pd.DataFrame, root: Path) -> dict:
    """目标：图 B1，三种打分器在测试集隐藏事实上的 AUROC、AUPRC/基率；输出数字。"""
    groups = [('vulExists', 'C', 'vuln ∈ C\n(find true)'), ('hacl', 'C', 'reach ∈ C\n(find true; shadow rules)'),
              ('hacl', 'D', 'reach ∈ D\n(find false; stale docs)')]
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.8))
    data = {}
    for gi, (cls, src, _l) in enumerate(groups):
        part = scored[(scored['cls'] == cls) & (scored['source'] == src)]
        for si, scorer in enumerate(SCORERS):
            y = part['label'].to_numpy() if src == 'C' else 1 - part['label'].to_numpy()
            s = part[f's_{scorer}'].to_numpy() if src == 'C' else 1 - part[f's_{scorer}'].to_numpy()
            roc, pr = auc_scores(y, s) if len(y) else (math.nan, math.nan)
            base = float(y.mean()) if len(y) else math.nan
            data[f'{cls}|{src}|{scorer}'] = {'auroc': roc, 'auprc': pr, 'base_rate': base, 'n': int(len(y))}
            x = gi + (si - 1) * 0.27
            axes[0].bar(x, roc, 0.25, color=COLOR[scorer], edgecolor='black', linewidth=0.4,
                        label=LABEL[scorer] if gi == 0 else None)
            axes[0].text(x, roc + 0.01, f'{roc:.2f}', ha='center', fontsize=7)
            axes[1].bar(x, pr / base if base > 0 else math.nan, 0.25, color=COLOR[scorer], edgecolor='black', linewidth=0.4)
            axes[1].text(x, pr / base + 0.05, f'{pr:.2f}', ha='center', fontsize=7)
    for ax, t in zip(axes, ['(a) AUROC on test hidden facts', '(b) AUPRC lift = AUPRC / base rate (label: AUPRC)']):
        ax.set_xticks(range(len(groups)))
        ax.set_xticklabels([g[2] for g in groups], fontsize=8)
        ax.set_title(t, fontsize=9)
        ax.grid(axis='y', alpha=0.3)
    axes[0].axhline(0.5, color='black', ls=':', lw=0.8)
    axes[1].axhline(1.0, color='black', ls=':', lw=0.8)
    axes[0].set_ylim(0.3, 1.05)
    axes[0].legend(fontsize=8, frameon=False, loc='lower left')
    fig.suptitle('Fig. B1  Scorer discrimination on the S3 stress benchmark (S2b: vuln AUROC ≈ 0.50 for every scorer)', fontsize=10)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    save(fig, root, 'figB1_scorers')
    return data


def fig_coverage(strata: dict, config: dict, root: Path) -> dict:
    """目标：图 B2，覆盖率对 1−ε：校准 + 测试合并后随机重分 R 次；输出数字。"""
    eps_list = config['epsilon_sweep']
    rng = np.random.default_rng(config['seed'])
    keys = sorted(strata)
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4))
    data = {}
    for scorer in SCORERS:
        up_cov, low_cov = defaultdict(list), defaultdict(list)
        for key in keys:
            nets = strata[key]['cal'] + strata[key]['test']
            Lu = np.array([losses(n, scorer)['up_miss'] for n in nets])
            Ll = np.array([losses(n, scorer)['low_err'] for n in nets])
            n_cal = len(strata[key]['cal'])
            for _ in range(config['resplits']):
                perm = rng.permutation(len(nets))
                c, t = perm[:n_cal], perm[n_cal:]
                for e in eps_list:
                    k = crc_upper(Lu[c], e)
                    j = crc_lower(Ll[c], e)
                    up_cov[e].append(1 - (Lu[t, k].mean() if k is not None else 0.0))
                    low_cov[e].append(1 - (Ll[t, j].mean() if j is not None else 0.0))
        for ax, cov, name in ((axes[0], up_cov, 'upper'), (axes[1], low_cov, 'lower')):
            m = [np.mean(cov[e]) for e in eps_list]
            lo = [np.quantile(cov[e], 0.05) for e in eps_list]
            hi = [np.quantile(cov[e], 0.95) for e in eps_list]
            xs = [1 - e for e in eps_list]
            ax.plot(xs, m, marker='o', ms=3, color=COLOR[scorer], label=LABEL[scorer])
            if scorer == 'gbdt_witness':
                ax.fill_between(xs, lo, hi, color=COLOR[scorer], alpha=0.15)
            data[f'{name}|{scorer}'] = dict(zip(map(str, eps_list), m))
    for ax, t in zip(axes, ['(a) Upper bound: P(truth ⊆ G_up)', '(b) Lower bound: P(G_low ⊆ truth)']):
        ax.plot([0.55, 1], [0.55, 1], color='black', ls=':', lw=0.8)
        ax.set_xlabel('Target 1 − ε')
        ax.set_ylabel('Empirical rate (test, pooled strata)')
        ax.set_title(t, fontsize=9)
        ax.grid(alpha=0.3)
    axes[0].legend(fontsize=8, frameon=False)
    fig.suptitle(f'Fig. B2  CRC coverage vs target ({config["resplits"]} random re-splits per stratum; band: witness GBDT 5–95%)',
                 fontsize=10)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    save(fig, root, 'figB2_coverage')
    return data


def fig_intervals(rows: pd.DataFrame, root: Path) -> dict:
    """目标：图 B3，各档被拿下主机比例：三种基线、真值、三种 CRC 区间；以及推导级紧致度。"""
    host = rows[rows['level'] == 'host']
    strata = sorted(host.groupby(['template', 'tier']).groups)
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.2), gridspec_kw={'width_ratios': [2.2, 1]})
    ax = axes[0]
    data = {}
    for i, (tpl, tier) in enumerate(strata):
        part = host[(host['template'] == tpl) & (host['tier'] == tier)]
        truth = part.groupby('network')['truth_frac'].first().mean()
        ax.hlines(truth, i - 0.42, i + 0.42, color='black', lw=1.6, label='Truth' if i == 0 else None)
        for m, mk, col in (('observed', 'v', '#55A868'), ('documented', 'D', '#DD8452'), ('allow_all', '^', '#8172B2')):
            v = part[part['method'] == m]['hosts_frac'].mean()
            ax.scatter(i - 0.36, v, marker=mk, color=col, s=28, zorder=3, label=LABEL[m] if i == 0 else None)
            data[f'{tpl}|{tier}|{m}'] = v
        for si, scorer in enumerate(SCORERS):
            p = part[part['method'] == f'crc_{scorer}']
            up, lo = p['hosts_frac'].mean(), p['low_frac'].mean()
            x = i - 0.1 + si * 0.2
            ax.vlines(x, lo, up, color=COLOR[scorer], lw=5, alpha=0.85, label=LABEL[f'crc_{scorer}'] if i == 0 else None)
            data[f'{tpl}|{tier}|crc_{scorer}'] = {'low': lo, 'up': up}
        data[f'{tpl}|{tier}|truth'] = truth
    ax.set_xticks(range(len(strata)))
    ax.set_xticklabels([f'{t}\n{n} hosts' for t, n in strata], fontsize=8)
    ax.set_ylabel('Compromised internal hosts / hosts\n(mean of 2 scenarios, test)')
    ax.set_title('(a) Mean bounds per stratum: bar = [G_low, G_up] (host-level CRC, ε=0.1)', fontsize=9)
    ax.grid(axis='y', alpha=0.3)
    ax.legend(fontsize=7, frameon=False, ncol=4, loc='upper center', bbox_to_anchor=(0.5, -0.16))
    ax = axes[1]
    term = rows[rows['level'] == 'term']
    for si, scorer in enumerate(SCORERS):
        vals = [term[(term['template'] == t) & (term['tier'] == n) & (term['method'] == f'crc_{scorer}')]['tight_term'].mean()
                for t, n in strata]
        ax.bar(np.arange(len(strata)) + (si - 1) * 0.27, vals, 0.25, color=COLOR[scorer], edgecolor='black', lw=0.4,
               label=LABEL[scorer])
    ax.set_xticks(range(len(strata)))
    ax.set_xticklabels([f'{t[:4]}\n{n}' for t, n in strata], fontsize=8)
    ax.set_title('(b) Derivation-level tightness\n(|G_up|−|T|)/(|allow-all|−|T|), lower = tighter', fontsize=9)
    ax.grid(axis='y', alpha=0.3)
    ax.legend(fontsize=7, frameon=False)
    fig.suptitle('Fig. B3  Baselines vs CRC intervals on the S3 stress benchmark', fontsize=10)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    save(fig, root, 'figB3_intervals')
    return data


def stress_table(nets: list[dict]) -> pd.DataFrame:
    """目标：表 A，压力场景本身的特征（与 S1/S2a 默认设定对比）；输入全部网格结果；输出 DataFrame。"""
    rows = []
    for n in nets:
        s = n['stress']
        doc, obs = n['documented'], n['observed']
        rows.append({'template': n['template'], 'tier': n['tier'],
                     'vuln_rate_new': s['vul_true_new'] / max(1, s['vul_candidates']),
                     'vuln_rate_s1': s['vul_true_s1'] / max(1, s['vul_candidates']),
                     'neglected_frac': s['neglected_hosts'] / s['n_hosts'],
                     'false_in_D': 1 - n['hidden']['true_D'] / max(1, n['hidden']['D']),
                     'true_reach_undoc': s['true_hacl_undocumented'] / max(1, s['true_hacl']),
                     'truth_frac': np.mean([v['hosts'] / n['n_hosts'] for v in n['truth'].values()]),
                     'doc_miss_any': int(any(v['missed'] > 0 for v in doc['scenarios'].values())),
                     'doc_excess_any': int(any(v['excess'] > 0 for v in doc['scenarios'].values())),
                     'doc_missed_hosts': np.mean([v['missed'] for v in doc['scenarios'].values()]),
                     'doc_excess_hosts': np.mean([v['excess'] for v in doc['scenarios'].values()]),
                     'obs_miss_any': int(any(v['missed'] > 0 for v in obs['scenarios'].values()))})
    return pd.DataFrame(rows).groupby(['template', 'tier']).mean().round(3)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    args = parser.parse_args()
    config = load_bench_config(args.config)
    config['scorers'] = SCORERS
    root = output_root(config)
    nets = [read_json(p) for p in sorted((root / 'grid').glob('*.json'))]
    strata: dict = {}
    for n in nets:
        s = strata.setdefault((n['template'], n['tier']), {'cal': [], 'test': []})
        s['cal' if n['split'] == 'calibration' else 'test'].append(n)
    strata = {k: v for k, v in strata.items() if len(v['cal']) >= 10 and v['test']}
    eps = {'miss': config['epsilon_miss'], 'low': config['epsilon_low'], 'excess': config['epsilon_excess']}
    results, rows = {}, []
    for key, s in sorted(strata.items()):
        s['cal'].sort(key=lambda n: n['id'])
        crc, check = split_calibration(s['cal'], config['crc_fraction'], config['seed'])
        cals = {sc: {lv: calibrate(crc, check, sc, config, eps, level=lv) for lv in ('host', 'term')} for sc in SCORERS}
        for sc in SCORERS:
            for lv in ('host', 'term'):
                results[f'{key[0]}|{key[1]}|{sc}|{lv}'] = cals[sc][lv]
        for n in s['test']:
            rows.extend(method_rows(n, cals))
    df = pd.DataFrame(rows)
    out = root / 'results'
    (out / 'tables').mkdir(parents=True, exist_ok=True)
    write_json(out / 'crc_results.json', {'epsilon': eps, 'alpha': config['alpha'], 'crc_fraction': config['crc_fraction'],
                                          'strata': {f'{k[0]}|{k[1]}': {'cal': len(v['cal']), 'test': len(v['test'])}
                                                     for k, v in strata.items()}, 'results': results})
    df.to_json(out / 'method_rows.jsonl', orient='records', lines=True, force_ascii=False)
    # 表 A：压力场景特征
    ta = stress_table(nets)
    ta.to_csv(out / 'tables' / 'tableA_stress.csv')
    # 表 B：主机级 / 推导级方法对比
    cols = ['up_cover', 'low_valid', 'hosts_frac', 'missed', 'excess', 'target_missed', 'low_frac', 'width_host',
            'tight_host', 'frac_C_up', 'n_verify']
    tb = df[df['level'] == 'host'].groupby(['template', 'tier', 'method'])[[c for c in cols if c in df]].mean().round(3)
    tb.to_csv(out / 'tables' / 'tableB_host.csv')
    colt = ['up_cover_term', 'low_valid_term', 'tight_term', 'frac_C_up', 'n_verify']
    tt = df[(df['level'] == 'term') | df['method'].isin(['observed', 'documented', 'allow_all'])]
    tt = tt.groupby(['template', 'tier', 'method'])[colt].mean().round(3)
    tt.to_csv(out / 'tables' / 'tableC_term.csv')
    pooled = df[df['level'] == 'host'].groupby('method')[[c for c in cols if c in df]].mean().round(3)
    pooled.to_csv(out / 'tables' / 'tableB_host_pooled.csv')
    flags = pd.DataFrame([{'stratum': k.rsplit('|', 2)[0], 'scorer': k.split('|')[2], 'level': k.split('|')[3],
                           'k_up': v['k_up'], 'upper_fraction': v.get('upper_fraction'), 'lambda': v.get('lambda'),
                           'excess_mean_check': v.get('excess_mean_check'), 'excess_ucb': v.get('excess_ucb'),
                           'non_informative': v['non_informative'], 'n_crc': v['n_crc'], 'n_check': v['n_check']}
                          for k, v in results.items()])
    flags.to_csv(out / 'tables' / 'tableD_calibration.csv', index=False)
    scored = pd.concat([pd.read_pickle(root / 'scored' / f"{n['id']}.pkl.gz", compression='gzip')
                        for s in strata.values() for n in s['test']], ignore_index=True)
    figs = {'B1': fig_scorers(scored, root), 'B2': fig_coverage(strata, config, root), 'B3': fig_intervals(df, root)}
    write_json(root / 'figures' / 'fig_data_B.json', figs)
    with (out / 'tables' / 'all_tables.md').open('w', encoding='utf-8') as f:
        for name, t in (('Table A. Stress-scenario characteristics (mean per network)', ta),
                        ('Table B. Host-level comparison on test networks (CRC at ε=0.1, α=0.1)', tb),
                        ('Table B (pooled over strata)', pooled),
                        ('Table C. Derivation-level comparison', tt)):
            f.write(f'## {name}\n\n{md(t)}\n\n')
        f.write('## Table D. Calibration details\n\n' + md(flags, index=False) + '\n')
    print(ta.to_string())
    print(pooled.to_string())
    print(json.dumps({k: v for k, v in figs['B1'].items()}, indent=1)[:3000])


if __name__ == '__main__':
    main()
