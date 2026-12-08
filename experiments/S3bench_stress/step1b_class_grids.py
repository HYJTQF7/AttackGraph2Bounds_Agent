"""S3bench 第 1b 步：用训练集分数按事实类别建阈值网格（类别条件分位数），写回 models/scorers.pkl 的 grids_cls。
运行（项目根目录下，第 1 步之后）：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S3bench_stress/step1b_class_grids.py
"""
from __future__ import annotations

import pickle
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

from a2b.compat import load_pickle  # noqa: E402
from a2b.calibration.thresholds import build_grids_cls, taus_json  # noqa: E402
from lib_bench import load_bench_config, output_root  # noqa: E402
from a2b.common import write_json  # noqa: E402
from step1_train import load_train  # noqa: E402


def main() -> None:
    config = load_bench_config()
    root = output_root(config)
    models = load_pickle(root / 'models' / 'scorers.pkl')
    train = load_train(config)
    train_scores = {}
    for name, scorer in models['scorers'].items():
        s = scorer.score(train)
        train_scores[name] = {src: {c: s[((train['source'] == src) & (train['cls'] == c)).to_numpy()]
                                    for c in sorted(train.loc[train['source'] == src, 'cls'].unique())}
                              for src in ('C', 'D')}
    models['grids_cls'] = build_grids_cls(config, train_scores)
    with (root / 'models' / 'scorers.pkl').open('wb') as f:
        pickle.dump(models, f)
    write_json(root / 'models' / 'grids_cls.json',
               {n: {'upper': [[f, taus_json(t)] for f, t in g['upper']],
                    'lower': [[l, taus_json(d), taus_json(c)] for l, d, c in g['lower']]}
                for n, g in models['grids_cls'].items()})
    print('完成')


if __name__ == '__main__':
    main()
