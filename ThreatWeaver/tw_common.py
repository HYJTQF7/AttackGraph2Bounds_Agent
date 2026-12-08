"""结果保存、事实格式和图语义比较工具。"""

import csv
import json
import re
from pathlib import Path
from typing import Any, Iterable

Fact = tuple[str, tuple[str, ...]]


def write_json(path: Path, value: Any) -> None:
    """目标：保存 JSON 数据。
    输入：path 为 Path，value 为 JSON 兼容对象。
    输出：None；生成 UTF-8 JSON 文件。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n', encoding='utf-8')


def write_csv(path: Path, fields: list[str], rows: Iterable[dict]) -> None:
    """目标：保存表格记录。
    输入：path 为 Path，fields 为 list[str]，rows 为可迭代的 dict 记录。
    输出：None；生成带表头的 CSV 文件。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', newline='', encoding='utf-8') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def atom(value: str) -> str:
    """目标：验证事实参数是当前解析器可安全读取的单个常量。
    输入：value 为 str，只允许字母、数字、下划线、点、冒号和短横线。
    输出：原 str；不支持的字符或变量形式抛出 ValueError。
    """
    if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9][A-Za-z0-9_.:-]*', value):
        raise ValueError(f'Unsupported fact atom: {value!r}')
    return value


def literal(fact: Fact) -> str:
    """目标：把结构化事实转换成 .P 文本中的一条事实。
    输入：fact 为 tuple[str, tuple[str, ...]]，含谓词与参数。
    输出：str，例如 hacl(c1,c2,tcp,443)。
    """
    predicate, arguments = fact
    return predicate + '(' + ','.join(arguments) + ')'


def trace_key(trace: list) -> tuple:
    """目标：按前提、规则和结论内容为推理记录去重。
    输入：trace 为 [list[str], str, list[str]]。
    输出：可放入 set 的 tuple，保留不同规则应用。
    """
    return tuple(sorted(trace[0])), trace[1], tuple(sorted(trace[2]))


def canonical_graph(network: Any) -> dict:
    """目标：生成与自动节点编号无关的图比较表示。
    输入：network 为 networkx.DiGraph，节点含 dtype 与 fact 属性。
    输出：dict，包含排序后的语义节点与语义边列表。
    """
    identities = {}
    for node, attributes in network.nodes(data=True):
        if attributes['dtype'] == 'AND':
            parents = sorted(network.nodes[p]['fact'] for p in network.predecessors(node))
            children = sorted(network.nodes[p]['fact'] for p in network.successors(node))
            identity = ['rule', attributes['fact'], parents, children]
        else:
            identity = ['fact', attributes['dtype'], attributes['fact']]
        identities[node] = json.dumps(identity, ensure_ascii=False)
    return {'nodes': sorted(identities.values()),
            'edges': sorted([identities[a], identities[b]] for a, b in network.edges())}
