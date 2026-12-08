"""Stage 5 (derivation engine), input side: load the rule/fact schema and assemble the MulVAL input
program (facts + attacker location + queries) for one network and attack scenario; summarise
MulVAL results.  Shared by both back ends.  (Old path: S1/lib_mulval.py.)

MulVAL 输入的拼装和推理结果的统计。推理本身复用 a2b/derivation/mulval_xsb.py 的 infer 和 decode_trace。"""
from __future__ import annotations

from collections import Counter

import networkx as nx

from a2b.common import PROJECT
from data_preprocessing.derived_binding import load_binding_schema
from data_preprocessing.derived_fact import parse_literal

SCHEMA_PATH = PROJECT / 'data/derived_fact_schema.yaml'


def load_schema() -> dict:
    """目标：读规则与派生事实定义（25 条生效规则、9 个派生谓词）；输入无；输出 schema dict。"""
    return load_binding_schema(SCHEMA_PATH)


def build_inputs(network: dict, facts_text: str, scenario: str, schema: dict) -> tuple[str, str]:
    """目标：拼出一个攻击场景的 MulVAL 输入和查询；输入 network dict、事实文本、场景名、schema；输出 (input.P 文本, queries.P 文本)。

    查询与 mulval_xsb.prepare_window 相同：所有派生谓词的无约束查询；netAccess 绑定到服务端点（gt_endpoint）；
    accessMaliciousInput 的软件参数绑定到主机上装的客户端程序（gt_client）。
    """
    attacker = network['scenarios'][scenario]
    input_text = facts_text + f'attackerLocated({attacker}).\n'
    queries = {f"gt_query({d['derived_fact']}({','.join('_' for _ in range(d['arity']))}))." for d in schema['derived_facts']}
    inside = {h['id'] for h in network['hosts']}
    for host, proto, port in network['endpoints']:
        if host in inside:
            queries.add(f'gt_endpoint({host},{proto},{port}).')
    queries.add('gt_query(netAccess(H,P,D)) :- gt_endpoint(H,P,D).')
    users = {}
    for principal, host, _account in network['accounts']:
        users.setdefault(host, set()).add(principal)
    clients = False
    for host in network['hosts']:
        for client in host['clients']:
            for principal in sorted(users.get(host['id'], ())):
                queries.add(f"gt_client({host['id']},{principal},{client['program']}).")
                clients = True
    if clients:
        queries.add('gt_query(accessMaliciousInput(H,V,S)) :- gt_client(H,V,S).')
    return input_text, ''.join(q + '\n' for q in sorted(queries))


def fact_parts(term: str) -> tuple[str, list[str]]:
    """目标：拆出事实的谓词和常量参数；输入如 'execCode(h0012,root)'；输出 (谓词, 参数 list)。"""
    parsed = parse_literal(term)
    return parsed['predicate'], [str(a.get('value', a.get('name', '_'))) for a in parsed['arguments']]


def analyze(result: dict, graph: nx.DiGraph, network: dict, scenario: str) -> dict:
    """目标：从一次推理中统计报告要用的量；输入 infer 结果、decode_trace 得到的图、network、场景；输出 dict。

    最短攻击步数：攻击图中从 attackerLocated 到 execCode(db_i, root) 的最短有向路径上的规则实例数（AND 节点数），
    以及路径上经过的 execCode 事实数（拿下的主机数）；取所有数据库中的最小值。
    M(F*) 取 findall 答案与攻击图里推出的（OR）事实的并集：实测 XSB 的 findall 会漏掉少数经规则 1（本地提权）
    推出的 execCode(h, root)，而它们的两个前提都在答案里、也在原生攻击图里。只在攻击图里出现的结论另存一份。
    """
    derived = {d['engine_term'] for _, d in graph.nodes(data=True) if d.get('node_type') == 'OR' and d.get('is_ground', True)}
    findall = set(result['answers'])
    answers = sorted(findall | derived)
    trace_only = sorted(derived - findall)
    rule_counts = Counter(d['rule_number'] for _, d in graph.nodes(data=True) if d.get('node_type') == 'AND')
    compromised = sorted({fact_parts(a)[1][0] for a in answers if a.startswith('execCode(')})
    by_term = {d.get('engine_term'): n for n, d in graph.nodes(data=True) if d.get('engine_term')}
    attacker = network['scenarios'][scenario]
    source = by_term.get(f'attackerLocated({attacker})')
    targets, best, answer_set = {}, None, set(answers)
    for database in network['targets']:
        term = f'execCode({database},root)'
        targets[database] = term in answer_set
        node = by_term.get(term)
        if source is None or node is None:
            continue
        try:
            path = nx.shortest_path(graph, source, node)
        except nx.NetworkXNoPath:
            continue
        steps = sum(1 for n in path if graph.nodes[n].get('node_type') == 'AND')
        hops = sum(1 for n in path if graph.nodes[n].get('predicate') == 'execCode')
        if best is None or steps < best[0]:
            best = (steps, hops)
    return {'answers': answers, 'trace_only_answers': trace_only, 'rule_counts': {str(k): v for k, v in sorted(rule_counts.items())},
            'n_nodes': graph.number_of_nodes(), 'n_edges': graph.number_of_edges(),
            'targets': targets, 'target_reached': any(targets.values()),
            'shortest_and_steps': best[0] if best else None, 'shortest_host_hops': best[1] if best else None,
            'compromised_hosts': compromised, 'n_inside_hosts': len(network['hosts'])}
