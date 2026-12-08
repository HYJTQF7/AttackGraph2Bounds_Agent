"""S3bench 第 1b 步：用训练集分数按事实类别建阈值网格（类别条件分位数），写回 models/scorers.pkl 的 grids_cls。
运行（项目根目录下，第 1 步之后）：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u S3bench/step1b_class_grids.py
"""
import pickle

from lib_bench import build_grids_cls, load_bench_config, output_root, taus_json
from lib_common import write_json
from step1_train import load_train


def main() -> None:
    config = load_bench_config()
    root = output_root(config)
    with (root / 'models' / 'scorers.pkl').open('rb') as f:
        models = pickle.load(f)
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
