"""S2b 第 3 步：在校准、测试划分的网络上打分，并沿阈值网格求 G_up、G_low 的攻击图（最小模型，口径同 S1/S2a）。

对每个网络：
  1. 构造 O、D、C（S2a 观测模型，默认随机缺口 v=0.6），给 D ∪ C 建特征表，用两种打分器打分；
  2. 求真值图、只看到的图 closure(O)、全放行 closure(O ∪ D ∪ C)；
  3. 每种打分器沿上界网格求 closure(G_up(τ))、沿下界路径求 closure(G_low(λ))，记录被拿下主机数、漏报、多报、目标；
  两个攻击场景都算。相同的事实集合只算一次。
CRC 只需要每个网络在每个网格点上的损失，所以第 4 步可以在不再求最小模型的情况下扫描 ε、反复重分校准集和测试集。
输出（generate_network/s2b/）：grid/<编号>.json（网格结果）、scored/<编号>.pkl.gz（每条隐藏事实的标签和两种分数）
运行（项目根目录下，先跑完第 2 步）：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S2b_scoring_CRC/step3_evaluate_grid.py --workers 8 --tiers 25 50 100
  200 台的网络单个最小模型约 13 秒、内存约 1.6 GB，单独跑：--tiers 200 --workers 4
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

from tqdm import tqdm

from a2b.common import PROJECT  # noqa: E402
from a2b.calibration.thresholds import admitted, to_jsonable  # noqa: E402
from a2b.scoring.features import fact_table  # noqa: E402
from lib_s2b import load_s2b_config, output_root  # noqa: E402
from a2b.derivation.engine import Closure  # noqa: E402
from a2b.observation.observe import Prepared, load_observe_config, shared_resources  # noqa: E402
from a2b.common import write_json  # noqa: E402
from a2b.compat import load_pickle  # noqa: E402
from step1_train_tables import select_networks

_STATE: dict = {}


def init_worker(config: dict) -> None:
    """目标：工作进程载入只读资料、打分器和最小模型求解器；输入 S2b 配置；输出 None。"""
    observe = load_observe_config(PROJECT / config['observe_config'])
    vdb, catalog, drop = shared_resources(observe['family'])
    models = load_pickle(output_root(config) / 'models' / 'scorers.pkl')
    _STATE.update(config=config, observe=observe, vdb=vdb, catalog=catalog, drop=drop, closure=Closure(), **models)


def summarize(run: dict, truth: dict, network: dict) -> dict:
    """目标：一次攻击图结果相对真值的摘要；输入 Closure.run 的结果、真值结果、network；输出计数 dict。"""
    c, t = set(run['compromised']), set(truth['compromised'])
    return {'hosts': len(c), 'missed': len(t - c), 'excess': len(c - t),
            'targets': sum(run['targets'].values()),
            'target_missed': sum(1 for k, v in truth['targets'].items() if v and not run['targets'][k]),
            'target_excess': sum(1 for k, v in run['targets'].items() if v and not truth['targets'][k]),
            'terms': len(run['terms']), 'terms_missed': len(truth['terms'] - run['terms']),
            'terms_excess': len(run['terms'] - truth['terms'])}


def evaluate(path: str, split: str) -> dict:
    """目标：一个校准或测试网络的全部网格点；输入网络目录、划分名；输出摘要 dict（同时写出 grid/ 和 scored/ 文件）。"""
    try:
        started = time.time()
        config, observe, closure = _STATE['config'], _STATE['observe'], _STATE['closure']
        prepared = Prepared(Path(path), observe['family'], _STATE['vdb'], _STATE['catalog'], _STATE['drop'])
        network = prepared.network
        facts = prepared.observe(observe, config['mask'], config['level'])
        table = fact_table(prepared, facts)
        scores = {name: scorer.score(table) for name, scorer in _STATE['scorers'].items()}
        root = output_root(config)
        scored = table[['term', 'cls', 'source', 'label']].copy()
        for name, s in scores.items():
            scored[f's_{name}'] = s
        cache: dict = {}

        def graph(extra_d: frozenset, extra_c: frozenset) -> dict:
            key = (extra_d, extra_c)
            if key not in cache:
                fact_set = facts['O'] | extra_d | extra_c
                cache[key] = {sc: closure.run(network, fact_set, sc) for sc in network['scenarios']}
            return cache[key]

        truth = {sc: closure.run(network, prepared.truth, sc) for sc in network['scenarios']}
        all_d, all_c = frozenset(facts['D']), frozenset(facts['C'])
        hidden_true = {src: int(table.loc[table['source'] == src, 'label'].sum()) for src in ('D', 'C')}

        def record(extra_d: frozenset, extra_c: frozenset) -> dict:
            runs = graph(extra_d, extra_c)
            return {'n_D': len(extra_d), 'n_C': len(extra_c),
                    'true_D': sum(1 for t in extra_d if t in prepared.truth),
                    'true_C': sum(1 for t in extra_c if t in prepared.truth),
                    'scenarios': {sc: summarize(runs[sc], truth[sc], network) for sc in network['scenarios']}}

        result = {'id': network['id'], 'template': network['template'], 'tier': network['tier'], 'split': split,
                  'n_hosts': len(network['hosts']), 'n_targets': len(network['targets']), 'path': path,
                  'hidden': {'D': len(all_d), 'C': len(all_c), 'true_D': hidden_true['D'], 'true_C': hidden_true['C']},
                  'truth': {sc: {'hosts': len(truth[sc]['compromised']), 'targets': sum(truth[sc]['targets'].values()),
                                 'terms': len(truth[sc]['terms'])}
                            for sc in network['scenarios']},
                  'observed': record(frozenset(), frozenset()),
                  'documented': record(all_d, frozenset()),
                  'allow_all': record(all_d, all_c),
                  'scorers': {}}
        for name, grid in _STATE['grids'].items():
            s = scores[name]
            upper = []
            for fraction, tau in grid['upper']:
                upper.append({'fraction': fraction, 'tau': to_jsonable(tau),
                              **record(all_d, frozenset(admitted(table, s, 'C', tau)))})
            lower = []
            for lam, tau_d, tau_c in grid['lower']:
                lower.append({'lambda': lam, 'tau_D': to_jsonable(tau_d), 'tau_C': to_jsonable(tau_c),
                              **record(frozenset(admitted(table, s, 'D', tau_d)), frozenset(admitted(table, s, 'C', tau_c)))})
            result['scorers'][name] = {'upper': upper, 'lower': lower}
        result['n_closures'] = len(cache) * len(network['scenarios']) + len(network['scenarios'])
        result['seconds'] = round(time.time() - started, 1)
        write_json(root / 'grid' / f"{network['id']}.json", result)
        (root / 'scored').mkdir(parents=True, exist_ok=True)
        scored.to_pickle(root / 'scored' / f"{network['id']}.pkl.gz", compression='gzip')
        return {'id': network['id'], 'seconds': result['seconds'], 'closures': result['n_closures']}
    except Exception as error:
        return {'id': Path(path).name, 'error': f'{type(error).__name__}: {error}', 'traceback': traceback.format_exc()[-2000:]}


def main() -> None:
    """目标：并行处理校准、测试网络；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--workers', type=int, default=8)
    parser.add_argument('--tiers', type=int, nargs='*', default=None, help='只处理这些档（默认全部）')
    parser.add_argument('--limit', type=int, default=None, help='每个划分最多处理前几个网络（试跑用）')
    parser.add_argument('--replace', action='store_true')
    args = parser.parse_args()
    config = load_s2b_config(args.config)
    root = output_root(config)
    jobs = []
    for split in ('calibration', 'test'):
        rows = [r for r in select_networks(config, split) if args.tiers is None or r['tier'] in args.tiers]
        jobs.extend((r['path'], split, r['n_hosts']) for r in rows[:args.limit])
    todo = [j for j in jobs if args.replace or not (root / 'grid' / f'{Path(j[0]).name}.json').is_file()]
    todo.sort(key=lambda j: -j[2])   # 大网络先跑，避免最后只剩一个大网络在跑
    tqdm.write(f'共 {len(jobs)} 个网络，本次处理 {len(todo)} 个')
    errors = []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(config,)) as pool:
        futures = [pool.submit(evaluate, p, s) for p, s, _ in todo]
        for f in tqdm(as_completed(futures), total=len(futures), desc='S2b 网格', unit='网络', mininterval=30):
            r = f.result()
            if 'error' in r:
                errors.append(r)
                tqdm.write(f"[出错] {r['id']}: {r['error']}\n{r['traceback']}")
    write_json(root / 'logs' / f'step3_errors_{"_".join(map(str, args.tiers or ["all"]))}.json', errors)
    print(f'完成，出错 {len(errors)} 个')


if __name__ == '__main__':
    main()
