"""统一 AIT 实验结果目录；不在导入时创建文件。"""
from __future__ import annotations
from pathlib import Path
from .inventory import ROOT

RESULT_ROOT = ROOT.parent / 'result/AITtest'


def resolve_output(path: Path | str | None = None) -> Path:
    """目标：统一输出位置；输入可选 Path/str；输出绝对 Path，不创建目录。"""
    candidate = Path(path) if path is not None else RESULT_ROOT
    resolved = (candidate if candidate.is_absolute() else ROOT.parent / candidate).resolve()
    if not resolved.is_relative_to(RESULT_ROOT.resolve()):
        raise ValueError(f'输出必须在 {RESULT_ROOT} 或其子目录中')
    return resolved
