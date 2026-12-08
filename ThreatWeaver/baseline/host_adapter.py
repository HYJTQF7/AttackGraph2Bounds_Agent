"""旧版B输入适配兼容入口；实现统一在根目录data_preprocessing。"""
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[2]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from data_preprocessing.legacy_host_adapter import *
