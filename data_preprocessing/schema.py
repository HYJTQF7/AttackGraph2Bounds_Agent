"""统一事件和事实结构；原始值保留在证据中，进入引擎前编码。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .common import ARITIES

EngineFact = tuple[str, tuple[str, ...]]


@dataclass(frozen=True)
class Event:
    """目标：承载一条标准事件；输入主机/微秒时间/类型/来源/字段；输出 Event。"""
    host: str
    timestamp_us: int
    kind: str
    source: str
    line: int
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Fact:
    """目标：承载带证据的原始事实；输入谓词/参数/可见时间/证据；输出 Fact。"""
    predicate: str
    arguments: tuple[str, ...]
    timestamp_us: int
    evidence: dict[str, Any] = field(default_factory=dict)

    def engine_fact(self) -> EngineFact:
        """目标：取得引擎输入；无额外输入；输出 (str, tuple[str, ...])。"""
        return self.predicate, self.arguments

    def validate(self) -> None:
        """目标：检查原始事实契约；输入自身字段；输出 None，非法时抛 ValueError。"""
        if self.predicate not in ARITIES or len(self.arguments) != ARITIES[self.predicate]:
            raise ValueError(f'非法谓词或参数个数：{self.engine_fact()}')
        if any(not isinstance(a, str) or not a for a in self.arguments):
            raise ValueError('事实参数必须是非空 str')
        if not isinstance(self.timestamp_us, int):
            raise ValueError('timestamp_us 必须是整数微秒')
