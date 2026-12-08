"""兼容旧入口；实现已移至项目根目录data_preprocessing，不在导入时运行处理。"""
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[2]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from data_preprocessing.vulnerabilities import (assets, effects, choose_effects, load_review,
    audit_vulnerability_facts, match_all as shared_match_all)
from data_preprocessing.services import program_name


def match_all(raw, oval_dir, tw_root, output, review_path=None, manual_only=False):
    """目标：兼容旧参数并调用公共匹配；输入Path和bool；输出统计dict。"""
    return shared_match_all(raw, oval_dir, tw_root.parent/'data', output, review_path, manual_only, detailed_output=True)
