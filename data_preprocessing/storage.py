"""公共冻结输入存储；SQLite限制内存，编码兼容逻辑事实。"""
import json
import sqlite3
from pathlib import Path
from .common import ARITIES, atom


def connect(path: Path) -> sqlite3.Connection:
    """目标：创建事实和规范化事件库；输入 Path；输出 sqlite3.Connection。"""
    db = sqlite3.connect(path)
    db.executescript('''
    CREATE TABLE facts(literal TEXT PRIMARY KEY,predicate TEXT,args TEXT,ts INTEGER,evidence TEXT,observations INTEGER);
    CREATE TABLE events(ts INTEGER,kind TEXT,source TEXT,line INTEGER,payload TEXT);
    CREATE INDEX event_time ON events(ts,source,line);
    CREATE INDEX fact_time ON facts(ts,literal);
    ''')
    return db


def add_fact(db: sqlite3.Connection, predicate: str, arguments: list[str], timestamp: int,
             evidence: dict, mapping: dict[str, str]) -> None:
    """目标：按语义去重并保留最早证据；输入 Connection、str、list[str]、int、dict、dict；输出 None。"""
    if predicate not in ARITIES or len(arguments) != ARITIES[predicate] or any(v == '' for v in arguments):
        raise ValueError(f'非法原始事实：{predicate}/{len(arguments)}')
    encoded = [atom(str(v), mapping) for v in arguments]
    literal = predicate + '(' + ','.join(encoded) + ')'
    db.execute('''INSERT INTO facts VALUES(?,?,?,?,?,1) ON CONFLICT(literal) DO UPDATE SET
       evidence=CASE WHEN excluded.ts<facts.ts THEN excluded.evidence ELSE facts.evidence END,
       ts=MIN(facts.ts,excluded.ts),observations=facts.observations+1''',
       (literal, predicate, json.dumps(encoded), timestamp, json.dumps(evidence, ensure_ascii=False)))
