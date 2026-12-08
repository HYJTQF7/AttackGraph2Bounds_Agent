"""S1 第 5 步：来回测试（方案 5.4 第 3 项），每个生成网络都做。

1. 把实际配置（Shorewall 文本 + 每台主机的本机防火墙状态）交给 NetworkModel（内存入口，判定逻辑不变），
   对全部（源主机, 服务端点）判定，和生成器独立计算的真值表逐条对照。任何不一致或 unknown 都算生成器错误。
2. 再写一份语义等价、写法不同的配置（拆主机列表、换序、加重复规则、改端口写法；借鉴 ToDiff），
   NetworkModel 对两份配置的判定必须完全一样。
3. 统计 NetworkModel 各类判定原因出现的次数，说明数据覆盖了检查程序的哪些分支。
输出：generate_network/<族>/checks/round_trip.jsonl（每个网络一行）、round_trip_mismatches.jsonl（每个网络最多 20 条）、
      round_trip_summary.json（总一致率、按模板的判定原因分布）。
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step5_check_round_trip.py --family fitted
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import json
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from tqdm import tqdm

from a2b.common import family_dir, load_config, read_json, read_jsonl, rng_for, write_json


def check_network(path: str, equivalent: bool) -> dict:
    """目标：对一个网络做来回测试，单个网络出错不影响其余网络；输入网络目录、是否做等价写法；输出 {'summary', 'mismatches'}。"""
    try:
        return _check_network(path, equivalent)
    except Exception as error:
        name = Path(path).name
        return {'summary': {'network': name, 'template': name.split('_')[0], 'mode': None, 'tier': None, 'decisions': 0,
                            'mismatches': 1, 'mismatch_kinds': {'error': 1}, 'error': f'{type(error).__name__}: {error}',
                            'variant_differences': None, 'reasons': {}}, 'mismatches': []}


def _check_network(path: str, equivalent: bool) -> dict:
    """目标：来回测试的主体；输入网络目录、是否做等价写法；输出 {'summary', 'mismatches'}。"""
    from a2b.generation.netmodel import InMemoryNetworkModel, decisions, endpoint_list
    from a2b.generation.reach import equivalent_rules, render_shorewall
    folder = Path(path)
    network = read_json(folder / 'network.json.gz')
    truth = {(s, d, p, int(port)) for s, d, p, port, _origin in read_json(folder / 'reachability.json.gz')}
    endpoints = endpoint_list(network)
    model = InMemoryNetworkModel(network, network['shorewall'])
    observed = decisions(model, endpoints)
    sources = [h['id'] for h in network['hosts']] + [network['internet']['id']]
    domain = [(s, e['host'], e['protocol'], e['port']) for s in sources for e in endpoints if e['host'] != s]
    kinds, mismatches = Counter(), []
    for key in domain:
        status, reason = observed.get(key, ('missing', 'not_returned_by_networkmodel'))
        expected = 'allow' if key in truth else 'deny'
        if status != expected:
            kind = 'unknown' if status == 'unknown' else ('missing' if status == 'missing' else f'{expected}_vs_{status}')
            kinds[kind] += 1
            if len(mismatches) < 20:
                mismatches.append({'network': network['id'], 'src': key[0], 'dst': key[1], 'protocol': key[2],
                                   'port': key[3], 'truth': expected, 'networkmodel': status, 'reason': reason})
    reasons = Counter(f"{observed[k][1]}:{observed[k][0]}" for k in domain if k in observed)
    variant_differences = None
    if equivalent:
        rng = rng_for('equivalent_rendering', network['id'])
        files = render_shorewall(network, equivalent_rules(network['rules_actual'], rng))
        second = decisions(InMemoryNetworkModel(network, files), endpoints)
        variant_differences = sum(1 for key in domain if second.get(key) is None or second[key][0] != observed.get(key, ('',))[0])
    summary = {'network': network['id'], 'template': network['template'], 'mode': network['mode'], 'tier': network['tier'],
               'decisions': len(domain), 'mismatches': sum(kinds.values()), 'mismatch_kinds': dict(kinds),
               'variant_differences': variant_differences, 'reasons': dict(reasons)}
    return {'summary': summary, 'mismatches': mismatches}


def main() -> None:
    """目标：并行对一个网络族做来回测试并汇总；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', choices=['fitted', 'random'], required=True)
    parser.add_argument('--workers', type=int, default=None)
    args = parser.parse_args()
    config = load_config(args.family)
    settings = config['checks']['round_trip']
    root = family_dir(config)
    rows = [r for r in read_jsonl(root / 'manifest.jsonl') if r['status'] in ('generated', 'exists')]
    out = root / 'checks'
    out.mkdir(parents=True, exist_ok=True)
    summaries, mismatches = [], []
    with ProcessPoolExecutor(max_workers=args.workers or int(settings['workers'])) as pool:
        fraction = float(settings.get('equivalent_rendering_fraction', 1.0))
        futures = [pool.submit(check_network, r['path'], bool(settings.get('equivalent_rendering', True))
                               and rng_for('equivalent_sample', r['id']).random() < fraction) for r in rows]
        for future in tqdm(as_completed(futures), total=len(futures), desc=f'来回测试（{args.family}）', unit='网络'):
            result = future.result()
            summaries.append(result['summary'])
            mismatches.extend(result['mismatches'])
            if result['summary']['mismatches'] or result['summary']['variant_differences']:
                tqdm.write(f"[不一致] {result['summary']['network']}: {result['summary']['mismatch_kinds']} "
                           f"等价写法差异 {result['summary']['variant_differences']}")
    summaries.sort(key=lambda s: s['network'])
    with (out / 'round_trip.jsonl').open('w', encoding='utf-8') as stream:
        for row in summaries:
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
    with (out / 'round_trip_mismatches.jsonl').open('w', encoding='utf-8') as stream:
        for row in mismatches:
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
    by_template = defaultdict(Counter)
    for row in summaries:
        by_template[row['template']].update(row['reasons'])
    total = sum(s['decisions'] for s in summaries)
    wrong = sum(s['mismatches'] for s in summaries)
    report = {'family': args.family, 'networks': len(summaries), 'decisions': total, 'mismatches': wrong,
              'agreement_rate': 1 - wrong / total if total else None,
              'networks_with_mismatch': sum(1 for s in summaries if s['mismatches']),
              'variant_differences': sum(s['variant_differences'] or 0 for s in summaries),
              'decision_reason_coverage': {t: dict(c.most_common()) for t, c in by_template.items()}}
    write_json(out / 'round_trip_summary.json', report)
    print(json.dumps({k: v for k, v in report.items() if k != 'decision_reason_coverage'}, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
