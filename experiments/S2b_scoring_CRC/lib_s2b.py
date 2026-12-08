"""S2b experiment helpers: config and output paths.

The reusable pieces of the old S2b/lib_s2b.py now live in the pipeline package:
  features   -> a2b/scoring/features.py   (fact_table, FEATURES, CATEGORICAL)
  scorers    -> a2b/scoring/scorers.py    (GBDTScorer, TemplateScorer)
  thresholds -> a2b/calibration/thresholds.py (build_grids, admitted, to_jsonable, from_jsonable)
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

from pathlib import Path

import yaml  # noqa: E402

from a2b.common import PROJECT  # noqa: E402

CONFIG_PATH = PROJECT / 'configs' / 'scoring' / 's2b_v1.yaml'


def load_s2b_config(path: Path | None = None) -> dict:
    """目标：读取 S2b 配置；输入配置文件路径（默认 configs/scoring/s2b_v1.yaml）；输出 dict。"""
    path = Path(path) if path else CONFIG_PATH
    config = yaml.safe_load(path.read_text(encoding='utf-8'))
    config['config_path'] = str(path)
    return config


def output_root(config: dict) -> Path:
    """目标：S2b 的输出目录；输入配置；输出 Path。"""
    return PROJECT / config['output_dir']
