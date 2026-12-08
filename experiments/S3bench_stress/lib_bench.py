"""S3bench experiment helpers: config, output paths, Markdown tables.

The reusable pieces of the old S3bench/lib_bench.py now live in the pipeline package:
  stress scenario (StressPrepared, make_prepared) -> a2b/observation/stress.py
  witness features, FeatureGBDT                   -> a2b/scoring/witness.py
  per-class thresholds                            -> a2b/calibration/thresholds.py
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

from pathlib import Path

import pandas as pd  # noqa: E402
import yaml  # noqa: E402

from a2b.common import PROJECT  # noqa: E402

CONFIG_PATH = PROJECT / 'configs' / 'stress' / 'bench_v1.yaml'


def load_bench_config(path: Path | None = None) -> dict:
    """目标：读取 S3bench 配置；输入配置路径（默认 configs/stress/bench_v1.yaml）；输出 dict。"""
    path = Path(path) if path else CONFIG_PATH
    config = yaml.safe_load(path.read_text(encoding='utf-8'))
    config['config_path'] = str(path)
    return config


def output_root(config: dict) -> Path:
    """目标：S3bench 输出目录；输入配置；输出 Path。"""
    return PROJECT / config['output_dir']


def md(df: pd.DataFrame, index: bool = True) -> str:
    """目标：DataFrame 写成 Markdown 表（不依赖 tabulate）；输入 DataFrame、是否带索引；输出字符串。"""
    d = df.reset_index() if index else df
    fmt = lambda v: f'{v:.3f}' if isinstance(v, float) else str(v)  # noqa: E731
    lines = ['| ' + ' | '.join(map(str, d.columns)) + ' |', '|' + '---|' * len(d.columns)]
    lines += ['| ' + ' | '.join(fmt(v) for v in row) + ' |' for row in d.itertuples(index=False)]
    return '\n'.join(lines)
