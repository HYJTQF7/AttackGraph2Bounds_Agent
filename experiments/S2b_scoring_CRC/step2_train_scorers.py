"""S2b 第 2 步：在训练网络的隐藏事实上训练两种打分器，并按训练集分数定阈值网格（网格在看校准集之前固定）。

打分器：
  gbdt      事实级特征的 GBDT（每个事实类别一个 HistGradientBoostingClassifier）
  template  只看模板的频率基线：训练集同模板、同档里同一个角色级事实为真的频率
输出（generate_network/s2b/）：models/scorers.pkl（两个打分器和阈值网格）、models/train_summary.json
运行（项目根目录下，先跑完第 1 步）：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S2b_scoring_CRC/step2_train_scorers.py
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import pickle
import time

import numpy as np
import pandas as pd

from a2b.scoring.scorers import GBDTScorer, TemplateScorer  # noqa: E402
from a2b.calibration.thresholds import build_grids, to_jsonable  # noqa: E402
from lib_s2b import load_s2b_config, output_root  # noqa: E402
from a2b.common import write_json


def load_train(config: dict) -> pd.DataFrame:
    """目标：读全部训练特征表并按网络抽样；输入配置；输出 DataFrame（多一列 network）。

    每个网络最多 max_train_rows_per_network 行；C 里的真事实和 D 里的假事实（少数类）全部保留，其余随机抽。
    """
    folder = output_root(config) / 'tables' / 'train'
    rng = np.random.default_rng(config['seed'])
    parts = []
    cap = config['max_train_rows_per_network']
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
    """目标：训练两种打分器、定阈值网格；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    args = parser.parse_args()
    config = load_s2b_config(args.config)
    started = time.time()
    train = load_train(config)
    print(f'训练行 {len(train)}，网络 {train["network"].nunique()} 个')
    print(train.groupby(['cls', 'source'])['label'].agg(['sum', 'count']))
    scorers = {'gbdt': GBDTScorer(config['gbdt'], config['seed']).fit(train),
               'template': TemplateScorer().fit(train)}
    train_scores = {}
    for name, scorer in scorers.items():
        s = scorer.score(train)
        train_scores[name] = {src: s[(train['source'] == src).to_numpy()] for src in ('C', 'D')}
    grids = build_grids(config, train_scores)
    root = output_root(config) / 'models'
    root.mkdir(parents=True, exist_ok=True)
    with (root / 'scorers.pkl').open('wb') as stream:
        pickle.dump({'scorers': scorers, 'grids': grids}, stream)
    summary = {'rows': len(train), 'networks': int(train['network'].nunique()),
               'by_class': {f'{c}|{s}': {'true': int(v['sum']), 'n': int(v['count'])}
                            for (c, s), v in train.groupby(['cls', 'source'])['label'].agg(['sum', 'count']).iterrows()},
               'grids': {k: {g: [[to_jsonable(x) for x in row] for row in rows] for g, rows in v.items()}
                         for k, v in grids.items()},
               'seconds': round(time.time() - started, 1)}
    write_json(root / 'train_summary.json', summary)
    print(f'完成，用时 {summary["seconds"]} 秒')


if __name__ == '__main__':
    main()
