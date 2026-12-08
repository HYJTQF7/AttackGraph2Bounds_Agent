"""公共文件、时间与事实编码工具；不依赖任何攻击图引擎。"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
DATA = PROJECT / 'data'
ARITIES = {'attackerLocated': 1, 'hacl': 4, 'vulExists': 5, 'hostServiceInfo': 5,
           'filesWithAccess': 4, 'hasAccount': 2, 'illegalLogIn': 3}


def sha256(path: Path) -> str:
    """目标：标识源文件；输入Path；输出SHA256 str。"""
    return digest(path)


def digest(path: Path, algorithm: str = 'sha256') -> str:
    """目标：计算文件摘要；输入Path、算法str；输出str。"""
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def write_json(path: Path, data: object) -> None:
    """目标：原子保存正式索引；输入Path、JSON兼容对象；输出None。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.writing')
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False, default=str)+'\n', encoding='utf-8')
    temporary.replace(path)


def write_jsonl(path: Path, rows) -> None:
    """目标：流式保存逐项记录；输入Path、dict迭代器；输出None。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.writing')
    with temporary.open('w', encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False)+'\n')
    temporary.replace(path)


def read_jsonl(path: Path):
    """目标：逐行读取公共记录；输入Path；输出dict生成器，坏行直接报错。"""
    with path.open(encoding='utf-8-sig') as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def write_csv(path: Path, rows, fields: list[str]) -> None:
    """目标：保存必要核对清单；输入Path、记录迭代器、列名list；输出None。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)


def stable_hash(value: object) -> str:
    """目标：为抽样/对照生成稳定身份；输入JSON兼容对象；输出str。"""
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def local_name(tag: str) -> str:
    """目标：忽略XML命名空间；输入str；输出str。"""
    return tag.rsplit('}', 1)[-1]


def atom(value: str, mapping: dict[str, str]) -> str:
    """目标：无损编码逻辑常量；输入原值str、反向映射dict；输出安全str。"""
    value = str(value)
    safe = value if re.fullmatch(r'(?:[a-z][A-Za-z0-9_]*|[0-9]+)', value) else 'id_'+hashlib.sha256(value.encode()).hexdigest()
    if safe in mapping and mapping[safe] != value:
        raise ValueError(f'常量编码冲突：{safe}')
    mapping[safe] = value
    return safe


def reference(path: Path, project: Path = PROJECT) -> str:
    """目标：消除旧软链接路径；输入文件和项目Path；输出项目相对str。"""
    return path.resolve().relative_to(project.resolve()).as_posix()


def source_path(value: str, project: Path = PROJECT) -> Path:
    """目标：解析旧证据路径和公共路径；输入str、项目Path；输出现有文件Path。"""
    path = Path(value)
    if path.is_file():
        return path.resolve()
    for prefix in ('data/ait/', 'data/cve/', 'data/Ubuntu_18.04_CVE/'):
        if prefix in value:
            candidate = project / value[value.index(prefix):]
            if candidate.is_file():
                return candidate.resolve()
    candidate = project/value
    if candidate.is_file():
        return candidate.resolve()
    raise FileNotFoundError(value)


def iso_us(value: str) -> int:
    """目标：解析时间到UTC整数微秒；输入ISO str；输出int。"""
    moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    delta = moment.astimezone(timezone.utc)-datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days*86400+delta.seconds)*1000000+delta.microseconds


def utc(value: int) -> str:
    """目标：显示整数微秒；输入int；输出UTC ISO str。"""
    from datetime import timedelta
    return (datetime(1970, 1, 1, tzinfo=timezone.utc)+timedelta(microseconds=value)).isoformat()
