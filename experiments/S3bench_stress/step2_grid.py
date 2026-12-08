"""S3bench 第 2 步：校准、测试网络上打分，沿阈值网格求 G_up / G_low 的攻击图（口径同 S2b 第 3 步，输出格式也相同，
所以第 3 步可以直接复用 S2b 的 CRC 函数）。另记录压力场景本身的统计（漂移量、漏洞真值数）。
输出：generate_network/s3bench/grid/<编号>.json、scored/<编号>.pkl.gz
运行（项目根目录下，先跑完第 1 步）：
  OMP_NUM_THREADS=1 PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S3bench_stress/step2_grid.py --workers 5 --tiers 25 50
  OMP_NUM_THREADS=1 PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S3bench_stress/step2_grid.py --workers 5 --tiers 100
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from a2b.common import PROJECT  # noqa: E402
from a2b.calibration.thresholds import admitted_cls, taus_json  # noqa: E402
from lib_bench import load_bench_config, output_root  # noqa: E402
from a2b.observation.stress import make_prepared  # noqa: E402
from a2b.scoring.witness import witness_table  # noqa: E402
from a2b.derivation.engine import Closure  # noqa: E402
from a2b.observation.observe import load_observe_config, shared_resources  # noqa: E402
from a2b.common import write_json  # noqa: E402
from a2b.compat import load_pickle  # noqa: E402
from step1_train import select_networks

_STATE: dict = {}


def init_worker(config: dict) -> None:
    observe = load_observe_config(PROJECT / config['observe_config'])
    models = load_pickle(output_root(config) / 'models' / 'scorers.pkl')
    _STATE.update(config=config, observe=observe, shared=shared_resources(observe['family']), closure=Closure(), **models)


def summarize(run: dict, truth: dict) -> dict:
    c, t = set(run['compromised']), set(truth['compromised'])
    return {'hosts': len(c), 'missed': len(t - c), 'excess': len(c - t),
            'targets': sum(run['targets'].values()),
            'target_missed': sum(1 for k, v in truth['targets'].items() if v and not run['targets'][k]),
            'target_excess': sum(1 for k, v in run['targets'].items() if v and not truth['targets'][k]),
            'terms': len(run['terms']), 'terms_missed': len(truth['terms'] - run['terms']),
            'terms_excess': len(run['terms'] - truth['terms'])}


def evaluate(path: str, split: str) -> dict:
    try:
        started = time.time()
        config, observe, closure = _STATE['config'], _STATE['observe'], _STATE['closure']
        prepared = make_prepared(path, observe, _STATE['shared'], config)
        network = prepared.network
        facts = prepared.observe(observe, config['mask'], config['level'])
        table = witness_table(prepared, facts)
        scores = {name: scorer.score(table) for name, scorer in _STATE['scorers'].items()}
        root = output_root(config)
        scored = table[['term', 'cls', 'source', 'label']].copy()
        for name, s in scores.items():
            scored[f's_{name}'] = s
        cache: dict = {}
        truth = {sc: closure.run(network, prepared.truth, sc) for sc in network['scenarios']}

        def record(extra_d: frozenset, extra_c: frozenset) -> dict:
            key = (extra_d, extra_c)
            if key not in cache:
                fs = facts['O'] | extra_d | extra_c
                cache[key] = {sc: closure.run(network, fs, sc) for sc in network['scenarios']}
            runs = cache[key]
            return {'n_D': len(extra_d), 'n_C': len(extra_c),
                    'true_D': sum(1 for t in extra_d if t in prepared.truth),
                    'true_C': sum(1 for t in extra_c if t in prepared.truth),
                    'scenarios': {sc: summarize(runs[sc], truth[sc]) for sc in network['scenarios']}}

        all_d, all_c = frozenset(facts['D']), frozenset(facts['C'])
        result = {'id': network['id'], 'template': network['template'], 'tier': network['tier'], 'split': split,
                  'n_hosts': len(network['hosts']), 'n_targets': len(network['targets']), 'path': path,
                  'stress': prepared.stress_stats(),
                  'hidden': {'D': len(all_d), 'C': len(all_c),
                             'true_D': int(table.loc[table['source'] == 'D', 'label'].sum()),
                             'true_C': int(table.loc[table['source'] == 'C', 'label'].sum())},
                  'truth': {sc: {'hosts': len(truth[sc]['compromised']), 'targets': sum(truth[sc]['targets'].values()),
                                 'terms': len(truth[sc]['terms'])} for sc in network['scenarios']},
                  'observed': record(frozenset(), frozenset()),
                  'documented': record(all_d, frozenset()),
                  'allow_all': record(all_d, all_c),
                  'scorers': {}}
        for name, grid in _STATE['grids_cls'].items():
            s = scores[name]
            upper = [{'fraction': f, 'tau': taus_json(tau), **record(all_d, frozenset(admitted_cls(table, s, 'C', tau)))}
                     for f, tau in grid['upper']]
            lower = [{'lambda': lam, 'tau_D': taus_json(td), 'tau_C': taus_json(tc),
                      **record(frozenset(admitted_cls(table, s, 'D', td)), frozenset(admitted_cls(table, s, 'C', tc)))}
                     for lam, td, tc in grid['lower']]
            result['scorers'][name] = {'upper': upper, 'lower': lower}
        result['n_closures'] = (len(cache) + 1) * len(network['scenarios'])
        result['seconds'] = round(time.time() - started, 1)
        write_json(root / 'grid' / f"{network['id']}.json", result)
        (root / 'scored').mkdir(parents=True, exist_ok=True)
        scored.to_pickle(root / 'scored' / f"{network['id']}.pkl.gz", compression='gzip')
        return {'id': network['id'], 'seconds': result['seconds']}
    except Exception as error:
        return {'id': Path(path).name, 'error': f'{type(error).__name__}: {error}', 'traceback': traceback.format_exc()[-2000:]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--workers', type=int, default=5)
    parser.add_argument('--tiers', type=int, nargs='*', default=None)
    parser.add_argument('--limit', type=int, default=None)
    parser.add_argument('--replace', action='store_true')
    args = parser.parse_args()
    config = load_bench_config(args.config)
    root = output_root(config)
    jobs = []
    for split in ('calibration', 'test'):
        rows = [r for r in select_networks(config, split) if args.tiers is None or r['tier'] in args.tiers]
        jobs.extend((r['path'], split, r['n_hosts']) for r in rows[:args.limit])
    todo = [j for j in jobs if args.replace or not (root / 'grid' / f'{Path(j[0]).name}.json').is_file()]
    todo.sort(key=lambda j: -j[2])
    print(f'共 {len(jobs)} 个网络，本次处理 {len(todo)} 个', flush=True)
    errors, done, started = [], 0, time.time()
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(config,)) as pool:
        for f in as_completed([pool.submit(evaluate, p, s) for p, s, _ in todo]):
            r = f.result()
            done += 1
            if 'error' in r:
                errors.append(r)
                print(f"[出错] {r['id']}: {r['error']}\n{r['traceback']}", flush=True)
            elif done % 10 == 0 or done == len(todo):
                print(f'{done}/{len(todo)}  {time.time() - started:.0f}s  last {r["id"]} {r["seconds"]}s', flush=True)
    write_json(root / 'logs' / f'step2_errors_{"_".join(map(str, args.tiers or ["all"]))}.json', errors)
    print(f'完成，出错 {len(errors)} 个')


if __name__ == '__main__':
    main()
