"""S3bench 第 5 步：画 ROC 曲线（图 B1 里 AUROC 数字背后的曲线），英文标签，适合放进幻灯片。

用第 2 步保存的测试网络分数（scored/<编号>.pkl.gz，只取 test 划分），不重新打分。
三个面板：漏洞 ∈ C（找真的）、可达 ∈ C（找真的，影子规则）、可达 ∈ D（找假的，过期文档；正例 = 假，分数取 1 − s）。
输出：generate_network/s3bench/figures/figB5_roc.png|pdf、fig_data_B5.json
运行（项目根目录下）：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S3bench_stress/step5_roc.py
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import pandas as pd

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
from sklearn.metrics import roc_auc_score, roc_curve  # noqa: E402

from lib_bench import load_bench_config, output_root  # noqa: E402
from a2b.common import read_json, write_json  # noqa: E402

plt.rcParams['font.family'] = 'DejaVu Sans'
SCORERS = ['gbdt_witness', 'gbdt_fact', 'template']
LABEL = {'gbdt_witness': 'Witness GBDT (ours)', 'gbdt_fact': 'Fact-level GBDT', 'template': 'Template-only baseline'}
COLOR = {'gbdt_witness': '#C44E52', 'gbdt_fact': '#4C72B0', 'template': '#8C8C8C'}
STYLE = {'gbdt_witness': '-', 'gbdt_fact': '--', 'template': ':'}
PANELS = [('vulExists', 'C', '(a) Vulnerability facts in C\n(positive = truly exploitable)'),
          ('hacl', 'C', '(b) Reachability facts in C\n(positive = true; shadow rules)'),
          ('hacl', 'D', '(c) Reachability facts in D\n(positive = false; stale documentation)')]


def main() -> None:
    config = load_bench_config()
    root = output_root(config)
    ids = [read_json(p)['id'] for p in sorted((root / 'grid').glob('*.json')) if read_json(p)['split'] == 'test']
    scored = pd.concat([pd.read_pickle(root / 'scored' / f'{i}.pkl.gz', compression='gzip') for i in ids],
                       ignore_index=True)
    fig, axes = plt.subplots(1, 3, figsize=(14.5, 4.9))
    data = {'n_test_networks': len(ids)}
    for ax, (cls, src, title) in zip(axes, PANELS):
        part = scored[(scored['cls'] == cls) & (scored['source'] == src)]
        y = part['label'].to_numpy() if src == 'C' else 1 - part['label'].to_numpy()
        for scorer in SCORERS:
            s = part[f's_{scorer}'].to_numpy() if src == 'C' else 1 - part[f's_{scorer}'].to_numpy()
            fpr, tpr, _ = roc_curve(y, s)
            auc = roc_auc_score(y, s)
            ax.plot(fpr, tpr, STYLE[scorer], color=COLOR[scorer], lw=2.2 if scorer == 'gbdt_witness' else 1.8,
                    label=f'{LABEL[scorer]}  (AUROC = {auc:.2f})')
            data[f'{cls}|{src}|{scorer}'] = {'auroc': float(auc), 'n': int(len(y)), 'positives': int(y.sum())}
        ax.plot([0, 1], [0, 1], color='black', lw=0.8, alpha=0.6, label='Random (AUROC = 0.50)')
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1.01)
        ax.set_aspect('equal')
        ax.set_xlabel('False positive rate')
        ax.set_ylabel('True positive rate')
        ax.set_title(f'{title}\nn = {len(y):,}, positives = {int(y.sum()):,}', fontsize=10)
        ax.grid(alpha=0.3)
        ax.legend(fontsize=8, loc='lower right', frameon=True, framealpha=0.9)
    fig.suptitle(f'ROC curves of hidden-fact scorers on the S3 stress benchmark (test split, {len(ids)} networks)',
                 fontsize=11)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    folder = root / 'figures'
    fig.savefig(folder / 'figB5_roc.png', dpi=220, bbox_inches='tight')
    fig.savefig(folder / 'figB5_roc.pdf', bbox_inches='tight')
    plt.close(fig)
    write_json(folder / 'fig_data_B5.json', data)
    print(data)


if __name__ == '__main__':
    main()
