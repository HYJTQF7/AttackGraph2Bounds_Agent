"""兼容旧入口；实现已移至项目根目录data_preprocessing，不在导入时运行处理。"""
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[2]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from data_preprocessing.schema import EngineFact, Event, Fact
