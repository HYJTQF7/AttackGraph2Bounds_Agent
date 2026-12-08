"""路径保护、只读数据库和结果管理；不修改旧实验输入。"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import re
import sqlite3
import sys
import traceback
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from Ait_s1_run import Tee
from ait.engine import RULE_SHA256
from ait.inventory import ROOT, save_json
from ait.outputs import RESULT_ROOT, resolve_output
from tw_common import trace_key

RULES = ROOT / 'rules/interaction.yaml'
OLD_RUN = ROOT / 'results/ait/20261015T164455_118267Z'
OLD_INCREMENTAL = ROOT / 'S1_incremental'
ACCEPTANCE_PROFILE = 'facts_and_incremental_minimal_v3'
# 已与官方1.0.0 wheel核对的核心源码摘要；只读检查，不修改安装包。
CORE_SHA256 = {
    'threat_weaver/core/analyze.py': '188a502d163e3ec7d0d33a31a782cfa7f58818a402bd043621a537a10f4d820b',
    'threat_weaver/core/graph.py': '40b326d7ea484f519f28e078a0445f73d3c44b5e6720157cbfd6165b9ae602d6',
    'threat_weaver/utils/pattern.py': '4007bf126bfaa408f2ca23859c1d79c577316234c40d96cd0f74962dd4c69470',
    'threat_weaver/utils/indexes.py': 'd1eedb4951f9e20ba85f53956a70c90a635f9947c1615e264a0155bbdb9cd2d1',
}


def digest(path: Path) -> str:
    """目标：计算流式文件摘要；输入 Path；输出 SHA256 str。"""
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def result_root(path: Path | None = None) -> Path:
    """目标：确定A/B共用结果根；输入可选 Path；输出绝对 Path，不创建目录。"""
    return resolve_output(path)


def source_hashes() -> dict[str, str]:
    """目标：记录验收代码版本；无输入；输出相对源码路径到SHA256的 dict。"""
    paths = [ROOT / 'Ait_ab_run.py', ROOT / 'Ait_s1_run.py', ROOT / 'tw_common.py',
             *sorted((ROOT / 'ait').glob('*.py')), *sorted((ROOT / 'baseline').glob('*.py'))]
    paths.extend(sorted((ROOT.parent/'data_preprocessing').glob('*.py')))
    return {(str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else '../data_preprocessing/'+path.name):digest(path) for path in paths}


def read_json(path: Path) -> dict:
    """目标：读取已有 JSON；输入 Path；输出 dict。"""
    return json.loads(path.read_text(encoding='utf-8-sig'))


def readonly(path: Path) -> sqlite3.Connection:
    """目标：以只读方式访问事实库；输入 Path；输出 Connection。"""
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    db.execute('PRAGMA query_only=ON')
    return db


def check_environment() -> dict:
    """目标：校验固定规则和库；无输入；输出环境 dict，版本改变则停止。"""
    distribution = importlib.metadata.distribution('threat-weaver')
    version = distribution.version
    checksum = digest(RULES)
    if version != '1.0.0' or checksum != RULE_SHA256:
        raise RuntimeError('ThreatWeaver 版本或官方规则摘要与冻结基线不同')
    for relative, expected in CORE_SHA256.items():
        path = Path(distribution.locate_file(relative))
        if not path.is_file() or digest(path) != expected:
            raise RuntimeError(f'官方核心源码摘要不同：{relative}')
    return {'python': sys.version, 'executable': sys.executable, 'threat_weaver': version,
            'rules_sha256': checksum, 'core_source_sha256': CORE_SHA256}


def parse_fact(text: str) -> tuple[str, tuple[str, ...]]:
    """目标：读取安全编码的事实文本；输入 str；输出谓词与参数 tuple。"""
    match = re.fullmatch(r'([a-z][A-Za-z0-9_]*)\(([^()]*)\)\.?', text.strip())
    if not match:
        raise ValueError(f'不支持的事实：{text[:200]}')
    args = tuple(part.strip() for part in match[2].split(','))
    if not args or any(not re.fullmatch(r'[a-z][A-Za-z0-9_]*|[0-9]+', a) for a in args):
        raise ValueError(f'未安全编码的参数：{text[:200]}')
    return match[1], args


def load_facts(path: Path) -> list[tuple]:
    """目标：按可见时间读冻结事实；输入 SQLite Path；输出六列 tuple 列表。"""
    with readonly(path) as db:
        return db.execute('SELECT literal,predicate,args,ts,evidence,observations FROM facts ORDER BY ts,literal').fetchall()


def compare_sets(left: set, right: set) -> dict:
    """目标：保留集合的真实差异；输入两个 set；输出可序列化 dict。"""
    return {'match': left == right, 'only_left': sorted(left - right, key=str),
            'only_right': sorted(right - left, key=str)}


def run_engine(facts: list[tuple], rules: Path = RULES, cold: bool = False) -> tuple:
    """目标：运行官方引擎并去重推导；输入事实列表/Path/bool；输出引擎、图、推导 set。"""
    from threat_weaver import analyze, graph
    analyzer, viewer, seen = analyze.LogicalAGAnalyzer(yaml_path=str(rules)), graph.MulVALGraph(), set()
    if cold:
        for fact in facts:
            analyzer.add_fact(*fact)
        traces = analyzer.generate(initial_predicate='attackerLocated') if facts else []
        for trace in traces:
            key = trace_key(trace)
            if key not in seen:
                seen.add(key)
                viewer.insert(trace)
    else:
        for fact in facts:
            for trace in analyzer.update(*fact):
                key = trace_key(trace)
                if key not in seen:
                    seen.add(key)
                    viewer.insert(trace)
    return analyzer, viewer, seen


@contextmanager
def experiment_run(stage: str, parent: Path | None = None):
    """目标：管理一次手动运行的日志和状态；输入阶段 str/可选父目录；输出 Path 上下文。"""
    environment = check_environment()
    parent = result_root(parent) / stage
    directory = parent / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    directory.mkdir(parents=True, exist_ok=False)
    manifest = {'stage': stage, 'status': 'running', 'environment': environment,
                'acceptance_profile': ACCEPTANCE_PROFILE, 'source_sha256': source_hashes()}
    save_json(directory / 'manifest.json', manifest)
    with (directory / 'console.log').open('w', encoding='utf-8', buffering=1) as log:
        with redirect_stdout(Tee(sys.stdout, log)), redirect_stderr(Tee(sys.stderr, log)):
            print(f'阶段 {stage}，本次结果：{directory}', flush=True)
            try:
                yield directory
            except KeyboardInterrupt:
                save_json(directory / 'manifest.json', {**manifest, 'status': 'interrupted'})
                raise
            except BaseException as error:
                save_json(directory / 'failure.json', {'type': type(error).__name__, 'error': str(error),
                          'traceback': traceback.format_exc()})
                save_json(directory / 'manifest.json', {**manifest, 'status': 'failed'})
                raise
            else:
                summary = read_json(directory / 'summary.json') if (directory / 'summary.json').exists() else {}
                save_json(directory / 'manifest.json', {**manifest, 'status': summary.get('status', 'completed'),
                          'summary': summary})
                print(f'阶段 {stage} 结束：{summary.get("status", "completed")}；{directory}', flush=True)
