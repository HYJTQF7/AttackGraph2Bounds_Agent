"""旧版inventory兼容入口；实现统一在根目录data_preprocessing，导入不启动前处理。"""
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[2]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from data_preprocessing.legacy_inventory import *
