"""S1 第 8 步：报告（只作报告，不作验收关卡）。

输出到 generate_network/<族>/reports/：
  rule_coverage.csv        22 条覆盖目标规则（加 vulExists 的 3 条）在各模板、各档、各场景中的触发比例，按触发来源分组，标出不在 30%–80% 的
  network_diversity.csv    每个模板每档：至少一台数据库被拿到 root 的网络占比、最短攻击步数分布、被拿下主机占比分布、
                           换成角色名后两两 F* 的 Jaccard 距离分布（每组 1,000 对）、完全重复的网络数
  template_predictability.csv  角色级事实中，在同组 ≥95% 网络里都出现的比例（衡量"只看模板就能猜出多少"）
  fidelity.csv             原生规模统计对照：真实测试床 vs 本网络族 vs 基线网络族（拟合版的基线是随机版）
  scale_trend.csv          比例型指标随规模的变化
  summary.md               主要数字
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step8_report.py --family fitted
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from tqdm import tqdm

from a2b.common import COMMON_DIR, family_dir, load_config, read_json, read_jsonl, read_text, rng_for
from a2b.generation.network import instantiate_template_rules
from a2b.generation.reach import Reach
from a2b.generation.vuln import VulnDB

RULE_MEANING = ['主体被攻陷后登录其有账户的主机', '本地提权到 root', '远程利用服务端漏洞', '客户端软件读恶意内容后被利用',
                '可写文件即放木马拿 root', '从已拿下的主机多跳访问', '从攻击者位置直接访问', '攻击者就在本机',
                '已能在主机执行代码', '经登录服务访问主机', '执行代码且账户有文件权限', '主体在已拿到 root 的主机上有账户',
                '以主体账户在其主机执行代码', '主机开着 sshd', '主机开着 vpnService', 'NFS：客户端→服务器',
                'NFS：服务器→只读挂载的客户端', 'NFS shell', '文件权限直接给出', 'vulExists/3 + vulProperty',
                'bugHyp（不生成）', 'dependsOn（不生成）', '粗心用户浏览外部恶意网站', '谨慎用户浏览外部恶意网站',
                '粗心用户浏览已被攻陷的内部网站']
RULE_SOURCE = {0: '模板', 1: '模板', 2: '模板（A7 使数据库可被攻击）', 3: 'A1 + A2（或 A2 + A3）', 4: 'A4 或 A5 的可写共享',
               5: '模板', 6: '模板', 7: 'A6', 8: '模板', 9: '模板', 10: 'A4', 11: '模板', 12: '模板', 13: '模板',
               14: '模板（只有模板 A 有 VPN）', 15: 'B：模板；A：A5', 16: 'B：模板；A：A5', 17: 'B：模板；A：A5', 18: 'A4',
               19: '模板', 20: 'K8 不生成', 21: 'K8 不生成', 22: 'A2（B 的 user 区另需 A8）', 23: 'A2（B 的 user 区另需 A8）',
               24: 'A2 + A3'}


def describe(values: list[float]) -> dict:
    """目标：给出一组数的均值、标准差和分位数；输入数值 list；输出 dict（空时为 None）。"""
    if not values:
        return {'n': 0, 'mean': None, 'std': None, 'p10': None, 'median': None, 'p90': None, 'min': None, 'max': None}
    array = np.array(values, dtype=float)
    return {'n': len(values), 'mean': round(float(array.mean()), 4), 'std': round(float(array.std()), 4),
            'p10': round(float(np.percentile(array, 10)), 4), 'median': round(float(np.median(array)), 4),
            'p90': round(float(np.percentile(array, 90)), 4), 'min': round(float(array.min()), 4),
            'max': round(float(array.max()), 4)}


def write_csv(path: Path, rows: list[dict]) -> None:
    """目标：写出 CSV（列取所有行的键的并集）；输入路径、dict list；输出 None。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def reachable_pair_fraction(inside: set[str], entries, endpoints) -> float | None:
    """目标：防火墙内有序主机对中，源能访问目的至少一个服务端点的比例；输入内部主机、放行条目、端点；输出 float 或 None。"""
    with_service = {h for h, _p, _port in endpoints if h in inside}
    pairs = {(s, d) for s, d, *_ in entries if s in inside and d in with_service and s != d}
    total = sum(1 for s in inside for d in with_service if s != d)
    return len(pairs) / total if total else None


def canonical_facts(folder: Path, network: dict) -> Counter:
    """目标：把事实里的主机编号换成角色名、主体编号换成主体类型，得到事实多重集；输入网络目录、network；输出 Counter。"""
    mapping = {h['id']: h['role'] for h in network['hosts']}
    mapping.update({p['id']: p['kind'] for p in network['principals']})
    result = Counter()
    for line in read_text(folder / 'facts.P.gz').splitlines():
        match = re.fullmatch(r'(\w+)\((.*)\)\.', line)
        if match:
            result[match[1] + '(' + ','.join(mapping.get(a, a) for a in match[2].split(',')) + ')'] += 1
    return result


def jaccard_distance(left: Counter, right: Counter) -> float:
    """目标：两个多重集的 Jaccard 距离；输入两个 Counter；输出 1 − Σmin/Σmax。"""
    keys = set(left) | set(right)
    low = sum(min(left[k], right[k]) for k in keys)
    high = sum(max(left[k], right[k]) for k in keys)
    return 1.0 - low / high if high else 0.0


def real_networks(templates: dict, vdb: VulnDB, drop: tuple) -> dict[str, list[dict]]:
    """目标：把真实测试床（AIT 8 个）和 CAM-LDS 各次运行整理成与生成网络同口径的指标；输入模板、漏洞库、丢弃级别；输出 {模板: [指标 dict]}。"""
    result = {}
    for name, template in templates.items():
        groups = defaultdict(list)
        for role, profiles in template['references'].items():
            for profile in profiles:
                groups[profile['reference']].append({**profile, 'role': role})
        rows = []
        for reference, hosts in sorted(groups.items()):
            zone_of = {h['host']: template['role_zone'][h['role']] for h in hosts}
            firewall = next((h['host'] for h in hosts if template['role_zone'][h['role']] == 'fw'), None)
            if firewall is None:
                continue
            zone_of['internet'] = 'inet'
            rules = instantiate_template_rules(template['rules'], lambda rs: [h['host'] for h in hosts if h['role'] in set(rs)])
            reach = Reach(zone_of, firewall, rules, template['policies'])
            endpoints = sorted({(h['host'], s['protocol'], int(s['port'])) for h in hosts for s in h['services']})
            inside = {h['host'] for h in hosts}
            allowed, _ = reach.table(sorted(inside), endpoints)
            candidates = []
            for h in hosts:
                cves = set()
                for item in h['services'] + h['clients'] + h['local']:
                    package = item.get('package')
                    cves |= {c for c, _ in vdb.matches(h['os'], package, h['packages'].get(package), drop)} if package else set()
                candidates.append(len(cves))
            rows.append({'reference': reference, 'n_inside': len(hosts),
                         'services_per_host': float(np.mean([len(h['services']) for h in hosts])),
                         'vulnerability_candidates_per_host': float(np.mean(candidates)),
                         'reachable_pair_fraction': reachable_pair_fraction(inside, list(allowed), endpoints)})
        result[name] = rows
    return result


def generated_metrics(folder: Path, network: dict) -> dict:
    """目标：生成网络的同口径指标；输入网络目录、network；输出 dict。"""
    inside = {h['id'] for h in network['hosts']}
    entries = read_json(folder / 'reachability.json.gz')
    return {'services_per_host': float(np.mean([len(h['services']) for h in network['hosts']])),
            'vulnerability_candidates_per_host': float(np.mean([h.get('vulnerability_candidates', 0) for h in network['hosts']])),
            'reachable_pair_fraction': reachable_pair_fraction(inside, entries, [tuple(e) for e in network['endpoints']])}


def main() -> None:
    """目标：汇总一个网络族的全部报告；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', choices=['fitted', 'random'], required=True)
    args = parser.parse_args()
    config = load_config(args.family)
    root, out = family_dir(config), family_dir(config) / 'reports'
    rows = [r for r in read_jsonl(root / 'manifest.jsonl') if r['status'] in ('generated', 'exists')]
    report = config['report']
    tiers = defaultdict(list)
    native = defaultdict(list)
    for row in rows:
        (native if row['mode'] == 'fidelity' else tiers)[(row['template'], row.get('tier'))].append(row)
    coverage, diversity, predictability, trend = [], [], [], []
    low, high = report['rule_coverage']['target_trigger_range']
    for (template, tier), group in tqdm(sorted(tiers.items()), desc='报告：规模档', unit='组'):
        rule_hits = defaultdict(Counter)
        per_scenario = defaultdict(lambda: defaultdict(list))
        canon, reach_fractions = [], []
        for row in group:
            folder = Path(row['path'])
            network = read_json(folder / 'network.json.gz')
            any_rules, ok_runs = set(), 0
            for scenario in config['scenarios']:
                path = folder / f'mulval_{scenario}.json.gz'
                if not path.is_file():
                    continue
                result = read_json(path)
                if result.get('status') != 'ok':
                    per_scenario[scenario]['failed'].append(1)
                    continue
                ok_runs += 1
                fired = {int(k) for k, v in result['rule_counts'].items() if v > 0}
                any_rules |= fired
                for rule in fired:
                    rule_hits[scenario][rule] += 1
                rule_hits[scenario]['_n'] += 1
                stats = per_scenario[scenario]
                stats['reached'].append(1.0 if result['target_reached'] else 0.0)
                if result['shortest_and_steps'] is not None:
                    stats['steps'].append(result['shortest_and_steps'])
                    stats['hops'].append(result['shortest_host_hops'])
                stats['compromised'].append(len(result['compromised_hosts']) / result['n_inside_hosts'])
            if ok_runs:                                  # 只统计至少有一个场景推理成功的网络
                for rule in any_rules:
                    rule_hits['any'][rule] += 1
                rule_hits['any']['_n'] += 1
            canon.append(canonical_facts(folder, network))
            reach_fractions.append(generated_metrics(folder, network)['reachable_pair_fraction'])
        for scenario, hits in rule_hits.items():
            n = hits['_n']
            for rule in range(len(RULE_MEANING)):
                fraction = hits[rule] / n if n else None
                coverage.append({'template': template, 'tier': tier, 'scenario': scenario, 'rule': rule,
                                 'meaning': RULE_MEANING[rule], 'trigger_source': RULE_SOURCE[rule], 'networks': n,
                                 'trigger_fraction': None if fraction is None else round(fraction, 4),
                                 'in_target_range': None if fraction is None or rule in (19, 20, 21) else low <= fraction <= high})
        rng = rng_for('jaccard', args.family, template, tier)
        pairs = report['network_diversity']['pairwise_fact_jaccard']['pairs_per_template_tier']
        distances = []
        if len(canon) > 1:
            for _ in range(pairs):
                i, j = rng.choice(len(canon), size=2, replace=False)
                distances.append(jaccard_distance(canon[int(i)], canon[int(j)]))
        hashes = Counter(hashlib.sha256(json.dumps(sorted(c.items())).encode()).hexdigest() for c in canon)
        duplicates = sum(v - 1 for v in hashes.values() if v > 1)
        for scenario in config['scenarios']:
            stats = per_scenario[scenario]
            diversity.append({'template': template, 'tier': tier, 'scenario': scenario, 'networks': len(group),
                              'mulval_failed': len(stats['failed']),
                              'target_compromised_fraction': describe(stats['reached'])['mean'],
                              **{f'steps_{k}': v for k, v in describe(stats['steps']).items()},
                              **{f'host_hops_{k}': v for k, v in describe(stats['hops']).items() if k in ('mean', 'median')},
                              **{f'compromised_fraction_{k}': v for k, v in describe(stats['compromised']).items()},
                              **{f'jaccard_{k}': v for k, v in describe(distances).items()},
                              'exact_duplicates': duplicates})
        threshold = report['template_predictability']['threshold']
        prevalence = Counter(k for c in canon for k in c)
        shares = [sum(1 for k in c if prevalence[k] / len(canon) >= threshold) / len(c) for c in canon if c]
        predictability.append({'template': template, 'tier': tier, 'threshold': threshold,
                               **{f'share_{k}': v for k, v in describe(shares).items()}})
        trend.append({'template': template, 'tier': tier,
                      **{f'reachable_pair_fraction_{k}': v for k, v in describe([x for x in reach_fractions if x is not None]).items()
                         if k in ('mean', 'std')},
                      **{f'{s}_target_compromised': describe(per_scenario[s]['reached'])['mean'] for s in config['scenarios']},
                      **{f'{s}_steps_mean': describe(per_scenario[s]['steps'])['mean'] for s in config['scenarios']},
                      **{f'{s}_compromised_fraction_mean': describe(per_scenario[s]['compromised'])['mean'] for s in config['scenarios']}})
    # 原生规模统计对照：真实网络 vs 本族 vs 基线族
    templates = read_json(COMMON_DIR / 'templates.json')['templates']
    vdb = VulnDB()
    drop = tuple(sorted(config['vulnerabilities']['drop_priorities']))
    real = real_networks(templates, vdb, drop)
    families = {args.family: native}
    baseline = report['fidelity'].get('baseline_family')
    if baseline and baseline != args.family:
        other_root = family_dir(load_config(baseline))
        other = defaultdict(list)
        for row in read_jsonl(other_root / 'manifest.jsonl'):
            if row['status'] in ('generated', 'exists') and row['mode'] == 'fidelity':
                other[(row['template'], row.get('tier'))].append(row)
        families[baseline] = other
    fidelity = []
    for template in templates:
        measured = {}
        for family, groups in families.items():
            values = defaultdict(list)
            for row in tqdm(groups.get((template, None), []), desc=f'报告：原生规模 {template} {family}', unit='网络', leave=False):
                folder = Path(row['path'])
                for metric, value in generated_metrics(folder, read_json(folder / 'network.json.gz')).items():
                    if value is not None:
                        values[metric].append(value)
            measured[family] = values
        for metric in report['fidelity']['metrics']:
            real_values = [r[metric] for r in real[template] if r[metric] is not None]
            line = {'template': template, 'metric': metric, 'real_n': len(real_values),
                    'real_mean': describe(real_values)['mean'], 'real_std': describe(real_values)['std']}
            for family, values in measured.items():
                d = describe(values.get(metric, []))
                line.update({f'{family}_n': d['n'], f'{family}_mean': d['mean'], f'{family}_std': d['std'],
                             f'{family}_real_within_range': (sum(1 for v in real_values if d['min'] is not None and d['min'] <= v <= d['max'])
                                                             / len(real_values)) if real_values and d['n'] else None})
            fidelity.append(line)
    write_csv(out / 'rule_coverage.csv', coverage)
    write_csv(out / 'network_diversity.csv', diversity)
    write_csv(out / 'template_predictability.csv', predictability)
    write_csv(out / 'fidelity.csv', fidelity)
    write_csv(out / 'scale_trend.csv', trend)
    lines = [f'# S1 报告：{args.family}', '', '只作报告，不作验收关卡。各表含义见 step8_report.py 开头的说明。', '']
    outside = [c for c in coverage if c['scenario'] == 'any' and c['in_target_range'] is False]
    lines.append(f'- 规则覆盖：任一场景下触发比例不在 {low:.0%}–{high:.0%} 的（模板, 档, 规则）共 {len(outside)} 组，见 rule_coverage.csv。')
    lines.append(f"- 完全重复的网络：{sum(d['exact_duplicates'] for d in diversity if d['scenario'] == config['scenarios'][0])} 个（应为 0）。")
    for item in predictability:
        lines.append(f"- 模板可预测度 {item['template']} n{item['tier']}：平均 {item['share_mean']}（角色级事实中在 ≥{item['threshold']:.0%} 网络里都出现的比例）。")
    for item in fidelity:
        lines.append(f"- 统计对照 {item['template']} {item['metric']}：真实 {item['real_mean']}±{item['real_std']}（n={item['real_n']}）；"
                     + '；'.join(f"{f} {item.get(f + '_mean')}±{item.get(f + '_std')}" for f in families))
    (out / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
