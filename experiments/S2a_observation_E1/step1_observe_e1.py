"""S2a 第 1 步：在 S1 的网络上构造 O、D、C，求三张攻击图，统计 E1（动机实验）。

对每个选中的网络：
  1. 读真值 T，预计算文档化可达、枚举可达和漏洞候选，并检查它们与 S1 一致（sanity）；
  2. 求真值图 closure(T)（两个攻击场景）；
  3. 对每种遮挡（随机缺口、探针覆盖缺口）和每个观测强度 v，构造 O、D、C，求
       只看到的图 closure(O)、按文档的图 closure(O ∪ D)、全放行 closure(O ∪ D ∪ C)；
  4. 记录被拿下的主机、攻击目标、结论数和各类事实的数量；展示网络另存逐台主机的结果（图 1、图 3 用）。
选哪些网络：统计用每个模板、每档 test 划分的前 networks_per_tier 个；展示用每档 1 个（被拿下比例最接近该档中位数）。
输出（generate_network/s2a/，见 config/observe_v1.yaml 的 output_dir）：
  networks/<编号>.json   每个网络一份完整结果（已存在则跳过，--replace 重算）
  e1_rows.jsonl          全部统计行（每个网络 × 场景 × 遮挡 × 强度一行）
  showcase.json          展示网络的选取依据和逐台主机结果
  run_info.json          运行参数、sanity 汇总、耗时
运行（项目根目录下）：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S2a_observation_E1/step1_observe_e1.py
  只跑展示网络（几分钟，先确认流程）：加 --showcase-only
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import json
import statistics
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from tqdm import tqdm

from a2b.common import PROJECT  # noqa: E402
from a2b.derivation.engine import Closure  # noqa: E402
from a2b.observation.observe import Prepared, class_counts, load_observe_config, output_root, shared_resources  # noqa: E402
from a2b.common import read_json, read_jsonl, write_json

_STATE: dict = {}


# ------------------------------------------------------------------ 选网络
def manifest_rows(config: dict) -> list[dict]:
    """目标：读 S1 的网络清单；输入观测配置；输出已生成的分档网络行 list。"""
    rows = read_jsonl(PROJECT / 'generate_network' / config['family'] / 'manifest.jsonl')
    return [r for r in rows if r['status'] in ('generated', 'exists') and r.get('mode') == 'tier']


def pick_showcase(config: dict, rows: list[dict]) -> list[dict]:
    """目标：每档选 1 个展示网络；输入观测配置、清单行；输出 [{'tier','id','path','fraction','median'}]。

    在展示模板、test 划分里，取外部场景真实被拿下主机比例（S1 的 M(F*)）最接近该档中位数的网络；并列时取编号小的。
    """
    spec = config['showcase']
    chosen = []
    for tier in spec['tiers']:
        candidates = sorted((r for r in rows if r['template'] == spec['template'] and r['tier'] == tier
                             and r['split'] == config['split']), key=lambda r: r['id'])
        fractions = []
        for r in candidates:
            record = read_json(Path(r['path']) / 'mulval_external.json.gz')
            if record.get('status') == 'ok':
                fractions.append((len(record['compromised_hosts']) / max(1, record['n_inside_hosts']), r))
        if not fractions:
            raise SystemExit(f'没有可用的展示网络：{spec["template"]} n{tier}')
        median = statistics.median(f for f, _ in fractions)
        fraction, row = min(fractions, key=lambda x: (abs(x[0] - median), x[1]['id']))
        chosen.append({'tier': tier, 'id': row['id'], 'path': row['path'], 'fraction': fraction, 'median': median})
    return chosen


def stats_jobs(config: dict, rows: list[dict]) -> list[dict]:
    """目标：列出统计用的网络；输入观测配置、清单行；输出清单行 list（每个模板、每档 test 划分的前 N 个）。"""
    jobs = []
    for template in config['templates']:
        for tier in config['tiers']:
            selected = sorted((r for r in rows if r['template'] == template and r['tier'] == tier
                               and r['split'] == config['split']), key=lambda r: r['id'])
            jobs.extend(selected[:config['networks_per_tier']])
    return jobs


# ------------------------------------------------------------------ 每个网络
def init_worker(config: dict) -> None:
    """目标：工作进程载入只读资料；输入观测配置；输出 None。"""
    vdb, catalog, drop = shared_resources(config['family'])
    _STATE.update(config=config, vdb=vdb, catalog=catalog, drop=drop, closure=Closure())


def host_table(network: dict, results: dict) -> list[dict]:
    """目标：整理逐台主机的结果（图 3 用）；输入 network、{图名: Closure.run 的结果}；输出每台主机一行。"""
    sets = {name: set(r['compromised']) for name, r in results.items()}
    rows = []
    for host in network['hosts']:
        row = {'id': host['id'], 'role': host['role'], 'zone': host['zone'], 'is_target': host['id'] in network['targets']}
        row.update({name: host['id'] in s for name, s in sets.items()})
        rows.append(row)
    return rows


def process_network(path: str, showcase: bool) -> dict:
    """目标：处理一个网络的全部场景、遮挡和强度；输入网络目录、是否展示网络；输出结果 dict（同时写入 networks/<编号>.json）。"""
    config, closure = _STATE['config'], _STATE['closure']
    started = time.time()
    prepared = Prepared(Path(path), config['family'], _STATE['vdb'], _STATE['catalog'], _STATE['drop'])
    network = prepared.network
    hidden = config['hidden_classes']
    levels = sorted(set(config['visibility_levels']) | {config['default_level']})
    result = {'id': network['id'], 'template': network['template'], 'tier': network['tier'], 'split': network['split'],
              'n_hosts': len(network['hosts']), 'targets': network['targets'], 'scenarios': network['scenarios'],
              'path': path, 'showcase': showcase, 'sanity': prepared.sanity(hidden), 'rows': [], 'hosts': {}}
    truth = {}
    for scenario in network['scenarios']:
        truth[scenario] = closure.run(network, prepared.truth, scenario)
        s1 = read_json(Path(path) / f'mulval_{scenario}.json.gz')
        result['sanity'][f'truth_vs_s1_{scenario}'] = (len(set(s1.get('answers', [])) ^ truth[scenario]['terms'])
                                                        if s1.get('status') == 'ok' else None)
    for mask in config['masks']:
        for level in levels:
            facts = prepared.observe(config, mask, level)
            graphs = {'observed': facts['O'], 'documented': facts['O'] | facts['D'],
                      'allow_all': facts['O'] | facts['D'] | facts['C']}
            counts = {k: class_counts(v, hidden) for k, v in facts.items()}
            false_d = class_counts(facts['D'] - prepared.truth, hidden)
            true_c = class_counts(facts['C'] & prepared.truth, hidden)
            uncovered = class_counts({t for t in prepared.truth if t.split('(', 1)[0] in hidden}
                                     - facts['O'] - facts['D'] - facts['C'], hidden)
            for scenario in network['scenarios']:
                runs = {name: closure.run(network, f, scenario) for name, f in graphs.items()}
                runs['truth'] = truth[scenario]
                t_set = set(truth[scenario]['compromised'])
                row = {'network': network['id'], 'template': network['template'], 'tier': network['tier'],
                       'n_hosts': len(network['hosts']), 'scenario': scenario, 'mask': mask, 'level': level,
                       'is_default': level == config['default_level'], 'n_targets': len(network['targets']),
                       'counts': counts, 'D_false': false_d, 'C_true': true_c, 'T_uncovered': uncovered}
                for name, run in runs.items():
                    c_set = set(run['compromised'])
                    row[f'{name}_hosts'] = len(c_set)
                    row[f'{name}_targets'] = sum(run['targets'].values())
                    row[f'{name}_terms'] = len(run['terms'])
                    if name != 'truth':
                        row[f'{name}_missed_hosts'] = len(t_set - c_set)
                        row[f'{name}_excess_hosts'] = len(c_set - t_set)
                        row[f'{name}_missed_terms'] = len(truth[scenario]['terms'] - run['terms'])
                        row[f'{name}_excess_terms'] = len(run['terms'] - truth[scenario]['terms'])
                result['rows'].append(row)
                if showcase and level == config['default_level']:
                    result['hosts'][f'{scenario}|{mask}'] = host_table(network, runs)
    result['seconds'] = round(time.time() - started, 1)
    write_json(output_root(config) / 'networks' / f"{network['id']}.json", result)
    return result


def run_safe(path: str, showcase: bool) -> dict:
    """目标：包一层异常处理，单个网络出错不影响其他网络；输入同 process_network；输出结果或错误 dict。"""
    try:
        return process_network(path, showcase)
    except Exception as error:   # 出错的网络记下来，最后统一报告
        return {'id': Path(path).name, 'path': path, 'error': f'{type(error).__name__}: {error}',
                'traceback': traceback.format_exc()[-2000:]}


# ------------------------------------------------------------------ 主流程
def main() -> None:
    """目标：选网络、并行处理、汇总输出；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None, help='观测配置（默认 configs/observation/observe_v1.yaml）')
    parser.add_argument('--workers', type=int, default=4, help='并行进程数；200 台的网络单进程内存较大，可用内存约 10 GB 时不要超过 4')
    parser.add_argument('--showcase-only', action='store_true', help='只处理 4 个展示网络')
    parser.add_argument('--replace', action='store_true', help='已有结果也重算')
    args = parser.parse_args()
    config = load_observe_config(args.config)
    root = output_root(config)
    rows = manifest_rows(config)
    if not rows:
        raise SystemExit('S1 清单为空：请先完成 S1')
    showcase = pick_showcase(config, rows)
    showcase_paths = {s['path'] for s in showcase}
    jobs = [s['path'] for s in showcase] if args.showcase_only else list(dict.fromkeys(
        [s['path'] for s in showcase] + [r['path'] for r in stats_jobs(config, rows)]))
    todo = [p for p in jobs if args.replace or not (root / 'networks' / f'{Path(p).name}.json').is_file()]
    tqdm.write(f'共 {len(jobs)} 个网络，其中 {len(jobs) - len(todo)} 个已有结果，本次处理 {len(todo)} 个')
    started, errors = time.time(), []
    if todo:
        with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(config,)) as pool:
            futures = {pool.submit(run_safe, p, p in showcase_paths): p for p in todo}
            for future in tqdm(as_completed(futures), total=len(futures), desc='S2a 观测与三张图', unit='网络'):
                out = future.result()
                if 'error' in out:
                    errors.append(out)
                    tqdm.write(f"[出错] {out['id']}: {out['error']}"[:300])
    results = [read_json(root / 'networks' / f'{Path(p).name}.json') for p in jobs
               if (root / 'networks' / f'{Path(p).name}.json').is_file()]
    with (root / 'e1_rows.jsonl').open('w', encoding='utf-8') as stream:
        for r in results:
            for row in r['rows']:
                row['showcase'] = r['path'] in showcase_paths
                stream.write(json.dumps(row, ensure_ascii=False) + '\n')
    by_id = {r['id']: r for r in results}
    write_json(root / 'showcase.json', {
        'selection': showcase,
        'networks': {s['id']: {k: by_id[s['id']][k] for k in ('tier', 'n_hosts', 'targets', 'scenarios', 'hosts')}
                     for s in showcase if s['id'] in by_id}})
    sanity_keys = sorted({k for r in results for k, v in r['sanity'].items() if isinstance(v, (int, float))})
    sanity = {k: sum(r['sanity'].get(k) or 0 for r in results) for k in sanity_keys}
    write_json(root / 'run_info.json', {
        'config': config, 'n_networks': len(results), 'errors': [{k: e[k] for k in ('id', 'error')} for e in errors],
        'sanity_totals': sanity, 'seconds_this_run': round(time.time() - started, 1),
        'seconds_per_network': {r['id']: r['seconds'] for r in results}})
    bad = {k: v for k, v in sanity.items() if k in ('hacl_mismatch', 'vul_not_candidate', 'hacl_not_enumerated')
           or k.startswith('truth_vs_s1')}
    print(json.dumps({'networks': len(results), 'errors': len(errors), 'must_be_zero': bad}, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
