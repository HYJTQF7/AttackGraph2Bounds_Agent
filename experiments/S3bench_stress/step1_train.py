"""S3bench 第 1 步：在训练网络上构造压力场景的 O/D/C，建特征表（事实级 + 见证特征），训练三种打分器，定阈值网格。

打分器：
  gbdt_witness  事实级特征 + 见证/结构特征（同网络已扫描主机的同 CVE 证实率、同角色证实率、资产清单标记、端点级漂移见证）
  gbdt_fact     只用 S2b 的事实级特征（S2b 的 GBDT，主对照）
  template      只看模板的频率基线（S2b 的 template）
输出：generate_network/s3bench/tables/train/*.pkl.gz、models/scorers.pkl、models/grids.json、models/train_summary.json
运行（项目根目录下）：
  OMP_NUM_THREADS=2 PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S3bench_stress/step1_train.py --workers 6
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import pickle
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import numpy as np
import pandas as pd

from a2b.scoring.features import FEATURES  # noqa: E402
from a2b.scoring.witness import FEATURES_WITNESS, FeatureGBDT, witness_table  # noqa: E402
from a2b.common import PROJECT  # noqa: E402
from lib_bench import load_bench_config, output_root  # noqa: E402
from a2b.observation.stress import make_prepared  # noqa: E402
from a2b.observation.observe import load_observe_config, shared_resources  # noqa: E402
from a2b.scoring.scorers import TemplateScorer  # noqa: E402
from a2b.calibration.thresholds import build_grids, to_jsonable  # noqa: E402
from a2b.common import read_jsonl, write_json

_STATE: dict = {}


def select_networks(config: dict, split: str) -> list[dict]:
    """目标：按配置选一个划分的网络（与 S2b 相同的选法：每模板 × 档按编号取前 N 个）；输入配置、划分名；输出清单行。"""
    observe = load_observe_config(PROJECT / config['observe_config'])
    rows = read_jsonl(PROJECT / 'generate_network' / observe['family'] / 'manifest.jsonl')
    rows = [r for r in rows if r['status'] in ('generated', 'exists') and r.get('mode') == 'tier' and r['split'] == split]
    chosen = []
    for template in config['templates']:
        for tier in config['tiers']:
            part = sorted((r for r in rows if r['template'] == template and r['tier'] == tier), key=lambda r: r['id'])
            chosen.extend(part[:config['networks'][split][tier]])
    return chosen


def init_worker(config: dict) -> None:
    observe = load_observe_config(PROJECT / config['observe_config'])
    _STATE.update(config=config, observe=observe, shared=shared_resources(observe['family']))


def build(path: str, out: str) -> dict:
    """目标：一个训练网络的特征表；输入网络目录、输出文件；输出摘要。"""
    try:
        config, observe = _STATE['config'], _STATE['observe']
        prepared = make_prepared(path, observe, _STATE['shared'], config)
        facts = prepared.observe(observe, config['mask'], config['level'])
        table = witness_table(prepared, facts)
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        table.to_pickle(out, compression='gzip')
        return {'id': Path(path).name, 'rows': len(table), 'stress': prepared.stress_stats()}
    except Exception as error:
        return {'id': Path(path).name, 'error': f'{type(error).__name__}: {error}', 'traceback': traceback.format_exc()[-1500:]}


def load_train(config: dict) -> pd.DataFrame:
    """目标：读训练特征表并按网络抽样（少数类全留，同 S2b）；输入配置；输出 DataFrame。"""
    folder = output_root(config) / 'tables' / 'train'
    rng = np.random.default_rng(config['seed'])
    parts, cap = [], config['max_train_rows_per_network']
    for path in sorted(folder.glob('*.pkl.gz')):
        df = pd.read_pickle(path, compression='gzip')
        df['network'] = path.name.split('.')[0]
        rare = ((df['source'] == 'C') & (df['label'] == 1)) | ((df['source'] == 'D') & (df['label'] == 0))
        rest = df[~rare]
        if len(df) > cap:
            keep = rng.choice(len(rest), size=max(0, cap - int(rare.sum())), replace=False)
            df = pd.concat([df[rare], rest.iloc[np.sort(keep)]])
        parts.append(df)
    return pd.concat(parts, ignore_index=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--workers', type=int, default=6)
    args = parser.parse_args()
    config = load_bench_config(args.config)
    root = output_root(config)
    folder = root / 'tables' / 'train'
    jobs = [(r['path'], str(folder / f"{r['id']}.pkl.gz")) for r in select_networks(config, 'train')]
    todo = [j for j in jobs if not Path(j[1]).is_file()]
    print(f'训练网络 {len(jobs)} 个，本次建表 {len(todo)} 个', flush=True)
    started, stress = time.time(), []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(config,)) as pool:
        for f in as_completed([pool.submit(build, p, o) for p, o in todo]):
            r = f.result()
            if 'error' in r:
                print('[出错]', r['id'], r['error'], r['traceback'], flush=True)
            else:
                stress.append({'id': r['id'], **r['stress']})
    print(f'建表 {time.time() - started:.0f} 秒', flush=True)
    train = load_train(config)
    print(f'训练行 {len(train)}，网络 {train["network"].nunique()} 个')
    print(train.groupby(['cls', 'source'])['label'].agg(['sum', 'count']))
    scorers = {'gbdt_witness': FeatureGBDT(config['gbdt'], config['seed'], FEATURES_WITNESS).fit(train),
               'gbdt_fact': FeatureGBDT(config['gbdt'], config['seed'], FEATURES).fit(train),
               'template': TemplateScorer().fit(train)}
    train_scores = {}
    for name, scorer in scorers.items():
        s = scorer.score(train)
        train_scores[name] = {src: s[(train['source'] == src).to_numpy()] for src in ('C', 'D')}
    grids = build_grids(config, train_scores)
    (root / 'models').mkdir(parents=True, exist_ok=True)
    with (root / 'models' / 'scorers.pkl').open('wb') as stream:
        pickle.dump({'scorers': scorers, 'grids': grids}, stream)
    write_json(root / 'models' / 'grids.json',
               {n: {k: [[to_jsonable(x) for x in p] for p in v] for k, v in g.items()} for n, g in grids.items()})
    write_json(root / 'models' / 'train_summary.json',
               {'rows': len(train), 'networks': int(train['network'].nunique()),
                'label_counts': {f'{c}|{s}': [int(a), int(b)] for (c, s), (a, b) in
                                 train.groupby(['cls', 'source'])['label'].agg(['sum', 'count']).iterrows()},
                'stress_new_tables': stress, 'seconds': round(time.time() - started, 1)})
    print(f'完成，{time.time() - started:.0f} 秒')


if __name__ == '__main__':
    main()
