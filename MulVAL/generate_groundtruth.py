"""Generate 30-minute AIT reference graphs with the original MulVAL/XSB rules.

Only graphml/*.graphml and svg/*.svg are retained. GraphML stores used facts, rule
IDs, source references and hashes, without duplicating the CNS or input datasets.
Engine intermediates are deleted. Observed flows do not automatically become permission.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
import csv
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import xml.etree.ElementTree as ET

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

import networkx as nx
from tqdm import tqdm

from data_preprocessing.common import atom, sha256, stable_hash
from data_preprocessing.cns_graph import load_canonical_window, open_readonly
from data_preprocessing.derived_binding import build_binding_views, load_binding_schema
from data_preprocessing.derived_fact import parse_literal, split_arguments
from data_preprocessing.ait_evidence import bind_ait_evidence, collect_ait_evidence

RUNTIME = PROJECT / '.tools/mulval-runtime'


def encoded(value: object) -> str:
    """目标：将单个常量编码为安全逻辑项；输入 object；输出 Prolog str。"""
    return atom(str(value), {})


def literal(predicate: str, arguments: list | tuple) -> str:
    """目标：序列化平面事实；输入谓词 str/参数序列；输出不带句号的 str。"""
    return predicate + '(' + ','.join(encoded(value) for value in arguments) + ')'


def compound(text: str) -> tuple[str, list[str]]:
    """目标：拆解 trace 的外层复合项；输入 str；输出谓词 str 与参数文本 list[str]。"""
    text = text.strip().removesuffix('.')
    match = re.fullmatch(r'([a-z][A-Za-z0-9_]*)\((.*)\)', text, flags=re.S)
    if not match:
        raise ValueError('Unsupported trace term: ' + text[:200])
    return match[1], split_arguments(match[2])


def canonical_fact(text: str) -> str:
    """目标：规范 trace 中的事实身份；输入平面谓词 str；输出无多余空格的 str。"""
    parsed = parse_literal(text.strip().removesuffix('.'))
    values, variables = [], {}
    for term in parsed['arguments']:
        if term['kind'] == 'constant':
            values.append(encoded(term['value']))
        else:
            # Preserve wildcard support in the upstream example/trace without
            # treating generated XSB heap-variable names as entity identities.
            name = term.get('name', '_')
            key = name if name != '_' else ('anonymous', len(values))
            variables.setdefault(key, '_V' + str(len(variables)))
            values.append(variables[key])
    return parsed['predicate'] + '(' + ','.join(values) + ')'


def infer(input_text: str, query_text: str, *, timeout: int = 120) -> dict:
    """目标：调用原始 MulVAL 分析器获取真实推导；输入事实/查询 str、超时 int；输出 trace/answers/native dict。

    查询所有当前规则头，并用 CNS 端点补足 netAccess 的有限协议/端口域。
    只导出已证明且 ground 的答案；输入 primitive 本身没有规则解释时不伪造 AND。
    """
    xsb = RUNTIME / 'XSB/bin/xsb'
    if not xsb.is_file():
        raise FileNotFoundError('Run MulVAL/setup_runtime.py first')
    modules = RUNTIME / 'analyzer'
    with tempfile.TemporaryDirectory(prefix='mulval-') as folder:
        work = Path(folder)
        (work / 'input.P').write_text(input_text)
        (work / 'queries.P').write_text(query_text)
        # These are original upstream modules; only their paths are adapted.
        prologue = '\n'.join(f":-['{modules / name}']." for name in
                             ('libmulval', 'translate', 'attack_trace', 'auxiliary'))
        driver = prologue + f"""
:-dynamic meta/1.
:-load_dyn('{PROJECT / 'MulVAL/upstream/kb/interaction_rules.P'}').
:-load_dyn('input.P').
:-load_dyn('queries.P').
:-load_dyn('{modules / 'advances_notrim.P'}').
:-assert(traceMode(completeTrace2)).
:-assert(cvss(_,none)).

gt_trace_one(G) :- write_clause_to_stdout(attack(G)),
                  (output_trace(G) -> true ; true).

gt_run :- mulval_preprocess,
          findall(G,(gt_query(G),call(G),ground(G)),Raw), sort(Raw,Goals),
          tell('answers.P'), list_apply(Goals,write_clause_to_stdout), told,
          tell('trace_output.P'),
          iterate(primitive(C),(functor(C,P,A),write_clause_to_stdout(primitive(P,A)))),
          iterate(derived(C),(functor(C,P,A),write_clause_to_stdout(derived(P,A)))),
          iterate(meta(C),(functor(C,P,A),write_clause_to_stdout(meta(P,A)))),
          list_apply(Goals,gt_trace_one), told,
          writeln('GROUNDTRUTH_OK').
"""
        (work / 'run.P').write_text(driver)
        result = subprocess.run([str(xsb), '--nobanner', '--quietload'],
                                input="[run].\ngt_run.\nhalt.\n", text=True, cwd=work,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        if result.returncode or 'GROUNDTRUTH_OK' not in result.stdout or '++Error' in result.stdout:
            raise RuntimeError('XSB failed:\n' + result.stdout[-6000:])
        trace = (work / 'trace_output.P').read_text()
        answers = sorted({canonical_fact(line) for line in (work / 'answers.P').read_text().splitlines() if line.strip()})
        native = subprocess.run([str(RUNTIME / 'attack_graph/attack_graph'), '-l', 'trace_output.P'],
                                cwd=work, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout)
        if native.returncode:
            raise RuntimeError('Original MulVAL graph generator failed:\n' + native.stderr[-3000:])
        return {'trace': trace, 'answers': answers, 'native': native.stdout}


def decode_trace(result: dict, rules: list[dict], values: dict[str, str], hosts: dict[str, str]) -> nx.DiGraph:
    """目标：将 MulVAL trace 转为事实/规则图；输入引擎结果、规则与常量映射；输出 DiGraph，方向为前提→规则→结论。"""
    graph = nx.DiGraph()
    steps = {}
    for line in result['trace'].splitlines():
        if not line.startswith('possible_duplicate_trace_step('):
            continue
        _, outer = compound(line)
        _, parts = compound(outer[0])
        index = int(parts[0])
        _, description = compound(parts[1])
        head = canonical_fact(parts[2])
        causes = [canonical_fact(item) for item in split_arguments(parts[3].strip()[1:-1])]
        key = stable_hash([index, head, sorted(causes)])
        steps[key] = (index, head, causes, description)
    heads = {step[1] for step in steps.values()}

    def add_fact(term: str) -> str:
        """目标：共享相同 ground fact 节点；输入规范逻辑项 str；输出稳定节点 ID str。"""
        nid = 'fact:' + stable_hash(term)
        if nid not in graph:
            parsed = parse_literal(term)
            raw = [t['value'] if t['kind'] == 'constant' else t.get('name', '_')
                   for t in parsed['arguments']]
            unbound = [i for i, t in enumerate(parsed['arguments']) if t['kind'] != 'constant']
            args = [values.get(str(a), a) for a in raw]
            bound = [hosts.get(str(a), values.get(str(a), a)) for a in raw]
            display = parsed['predicate'] + '(' + ', '.join(str(a) for a in args) + ')'
            graph.add_node(nid, node_type='OR' if term in heads else 'LEAF',
                           predicate=parsed['predicate'], arity=len(raw), engine_term=term,
                           arguments_json=json.dumps(args), bound_arguments_json=json.dumps(bound),
                           is_ground=not unbound, unbound_positions_json=json.dumps(unbound),
                           label=display, observed=False, observed_record_count=0)
        return nid

    for key in sorted(steps):
        index, head, causes, description = steps[key]
        if not 0 <= index < len(rules):
            raise ValueError('Trace rule number does not match the unchanged ruleset')
        rule = rules[index]
        description_value = parse_literal('d(' + description[0] + ')')['arguments'][0]['value']
        if description_value != rule['description']:
            raise ValueError('Trace/source rule descriptions disagree')
        target = add_fact(head)
        rid = 'and:' + key
        guards = [c for c in causes if c.startswith(('advances(', 'cvss('))]
        visible = [c for c in causes if c not in guards]
        graph.add_node(rid, node_type='AND', rule_id=rule['rule_id'], rule_number=index,
                       rule_description=str(description_value), metric=float(description[1]),
                       conclusion=head, premises_json=json.dumps(visible), guards_json=json.dumps(guards),
                       label=f'R{index}: {description_value}')
        for cause in sorted(set(visible)):
            graph.add_edge(add_fact(cause), rid, relation='premise')
        graph.add_edge(rid, target, relation='conclusion')
    # Verify that converting traces did not lose an original generator fact or rule instance.
    native_facts, native_rules, native_edges = set(), 0, 0
    native_nodes, native_arcs = {}, []
    for row in csv.reader(io.StringIO(result['native'])):
        if len(row) >= 3 and row[2] in ('LEAF', 'OR'):
            term = canonical_fact(row[1])
            native_facts.add(term)
            native_nodes[row[0]] = ('fact', term)
        elif len(row) >= 3 and row[2] == 'AND':
            native_rules += 1
            native_nodes[row[0]] = ('rule', int(re.match(r'RULE (\d+)', row[1])[1]))
        elif row and row[0].isdigit():
            native_edges += 1
            native_arcs.append((row[0], row[1]))
    actual_facts = {d['engine_term'] for _, d in graph.nodes(data=True) if d['node_type'] != 'AND'}
    if native_facts != actual_facts:
        raise ValueError(f'Native/GraphML fact mismatch: {len(native_facts)}/{len(actual_facts)}')
    native_instances = set()
    native_rule_keys = {}
    native_incoming, native_outgoing = {}, {}
    for src, dst in native_arcs:
        native_incoming.setdefault(dst, []).append(src)
        native_outgoing.setdefault(src, []).append(dst)
    for nid, (kind, index) in native_nodes.items():
        if kind != 'rule':
            continue
        conclusions = [native_nodes[src][1] for src in native_incoming.get(nid, [])]
        premises = sorted(native_nodes[dst][1] for dst in native_outgoing.get(nid, []))
        if len(conclusions) != 1:
            raise ValueError('Native AND instance must have exactly one conclusion')
        signature = (index, conclusions[0], tuple(premises))
        native_instances.add(signature)
        native_rule_keys[nid] = signature
    instances = {(d['rule_number'], d['conclusion'], tuple(sorted(json.loads(d['premises_json']))))
                 for _, d in graph.nodes(data=True) if d['node_type'] == 'AND'}
    if native_instances != instances:
        raise ValueError('Native/GraphML rule-instance dependencies disagree')
    # completeTrace2 can repeat the same proof when it supports several queried
    # goals. The native converter retains those AND copies. Compare both graphs
    # after the SAME semantic deduplication, including every dependency edge.
    def native_key(nid: str) -> tuple:
        """目标：规范原生节点身份；输入节点ID str；输出事实或规则实例的tuple，用于依赖边核对。"""
        kind, value = native_nodes[nid]
        return ('fact', value) if kind == 'fact' else ('rule', native_rule_keys[nid])

    def graph_key(nid: str) -> tuple:
        """目标：规范转换后节点身份；输入节点ID str；输出同格式tuple，避免依赖任意编号。"""
        node = graph.nodes[nid]
        if node['node_type'] != 'AND':
            return ('fact', node['engine_term'])
        return ('rule', (node['rule_number'], node['conclusion'],
                         tuple(sorted(json.loads(node['premises_json'])))))

    native_dependencies = {(native_key(dst), native_key(src)) for src, dst in native_arcs}
    converted_dependencies = {(graph_key(src), graph_key(dst)) for src, dst in graph.edges}
    if native_dependencies != converted_dependencies:
        raise ValueError('Native/GraphML semantic dependency edges disagree')
    graph.graph['native_conversion_verified'] = True
    graph.graph['native_raw_rule_instances'] = native_rules
    graph.graph['native_duplicate_rule_instances'] = native_rules - len(native_instances)
    graph.graph['native_raw_edge_count'] = native_edges
    graph.graph['native_semantic_edge_count'] = len(native_dependencies)
    graph.graph['proven_answer_count'] = len(result['answers'])
    return graph


def prepare_window(snapshot: dict, schema: dict, mode: str, attacker: str,
                   evidence: dict | None = None) -> dict:
    """目标：把 CNS 转成同一窗口的 MulVAL 输入；输入快照/规范 dict、模式/起点 str；输出事实、查询、映射和来源 dict。"""
    if evidence is not None:
        snapshot = bind_ait_evidence(snapshot, evidence)
    by_id = {h['host_id']: h for h in snapshot['hosts']}
    names = {hid: encoded(h.get('name') or hid) for hid, h in by_id.items()}
    host_ids = {value: hid for hid, value in names.items()}
    values = {value: by_id[hid].get('name') or hid for hid, value in names.items()}
    facts, origins, allowed = set(), {}, {}

    def add(predicate: str, arguments: list, evidence=None) -> str:
        """目标：去重事实并保留常量/来源；输入谓词 str、参数 list、可选来源；输出规范项 str。"""
        term = literal(predicate, arguments)
        facts.add(term)
        for value in arguments:
            values.setdefault(encoded(value), value)
        if evidence:
            origins.setdefault(term, []).extend(evidence if isinstance(evidence, list) else [evidence])
        return term

    source_host = next((h for h in snapshot['hosts'] if h.get('name') == attacker), None)
    if not source_host:
        raise ValueError('Unknown attacker host: ' + attacker)
    add('attackerLocated', [names[source_host['host_id']]])
    for row in snapshot['accessibility']:
        if row['status'] != 'allow' or mode == 'observed-allowed' and row['basis'] != 'flow_endpoint_configuration':
            continue
        src, dst = row['src_host_id'], row['dst_host_id']
        term = add('hacl', [names[src], names[dst], row['protocol'], row['dst_port']],
                   {'accessibility_id': row['accessibility_id'], 'basis': row['basis'],
                    'rule_ids': row['matched_rule_ids']})
        allowed.setdefault(term, []).append(row)
    for h in snapshot['hosts']:
        for service in h['services']:
            if service['verified'] and service['run_as'] and service['bind_scope'] not in ('loopback', 'unknown'):
                add('networkServiceInfo', [names[h['host_id']], service['program'], service['protocol'],
                                          service['port'], service['run_as']], service['source_refs'])
    for row in snapshot.get('evidence_bindings', {}).get('network_services', []):
        term = add('networkServiceInfo', [names[row['host_id']], row['program'], row['protocol'],
                                         row['port'], row['account']], row['source_refs'])
        origins.setdefault(term, []).append({'basis': row['basis'], 'source': 'packaged_AIT_evidence'})
    for row in snapshot['vulnerabilities']:
        add('vulExists', [names[row['host_id']], row['cve_id'], row['program'],
                          row['exploit_method'], row['impact_type']], row['source_refs'])
    # Read existing explicit bindings; no guessed account/file/client facts are added.
    views = build_binding_views(snapshot, schema)
    for row in views['accounts']:
        add('hasAccount', [row['principal_id'], names[row['host_id']], row['account']], row.get('source_refs'))
    for row in views['file_permissions']:
        add('localFileProtection', [names[row['host_id']], row['account'], row['access'], row['path']], row.get('source_refs'))
    for row in views['client_applications']:
        add('clientProgram', [names[row['host_id']], row['program']], row.get('source_refs'))
    queries = set()
    for definition in schema['derived_facts']:
        predicate = definition['derived_fact']
        queries.add('gt_query(' + predicate + '(' + ','.join('_' for _ in range(definition['arity'])) + ')).')
    for row in views['candidate_endpoints']:
        queries.add('gt_endpoint(' + ','.join(encoded(v) for v in
                                            (names[row['host_id']], row['protocol'], row['port'])) + ').')
    queries.add('gt_query(netAccess(H,P,D)) :- gt_endpoint(H,P,D).')
    for row in snapshot.get('evidence_bindings', {}).get('network_services', []):
        queries.add('gt_endpoint(' + ','.join(encoded(v) for v in
                                            (names[row['host_id']], row['protocol'], row['port'])) + ').')
    # Software is unbound in several upstream malicious-input rules. Restrict
    # grounding to evidence-backed client bindings instead of fabricating values.
    for row in views['client_applications']:
        queries.add('gt_client(' + ','.join(encoded(v) for v in
                                          (names[row['host_id']], row['principal_id'], row['program'])) + ').')
    if views['client_applications']:
        queries.add('gt_query(accessMaliciousInput(H,V,S)) :- gt_client(H,V,S).')
    input_text = '\n'.join(term + '.' for term in sorted(facts)) + '\n'
    return {'input': input_text, 'queries': '\n'.join(sorted(queries)) + '\n',
            'values': values, 'hosts': host_ids, 'facts': sorted(facts), 'origins': origins,
            'allowed': allowed, 'names': names}


def annotate(graph: nx.DiGraph, snapshot: dict, prepared: dict, metadata: dict) -> None:
    """目标：把窗口、观测和来源嵌入 GraphML；输入图/快照/适配结果/元数据；输出 None，原位更新。"""
    observed = {}
    for flow in snapshot['observed_flows']:
        for term, accesses in prepared['allowed'].items():
            matches = any(a['src_host_id'] == flow['src_host_id'] and
                          a.get('observed_dst_host_id', a['dst_host_id']) == flow['dst_host_id'] and
                          a['protocol'] == flow['protocol'] and a['dst_port'] == flow['dst_port']
                          for a in accesses)
            if matches:
                observed.setdefault(term, []).append(flow)
    for _, data in graph.nodes(data=True):
        term = data.get('engine_term')
        if term:
            flows = observed.get(term, [])
            data['observed'] = bool(flows)
            data['observed_record_count'] = sum(f['record_count'] for f in flows)
            data['flow_ids_json'] = json.dumps([f['flow_id'] for f in flows])
            data['input_sources_json'] = json.dumps(prepared['origins'].get(term, []))
    window = snapshot['window']
    graph.graph.update(metadata)
    graph.graph.update(window_id=window['window_id'], window_start=window['start_time'],
                       window_end=window['end_time'], state_version=window['state_version'],
                       window_semantics='independent [start,end); no accumulation across windows',
                       edge_direction='premise -> AND rule instance -> conclusion',
                       observed_flow_groups=len(snapshot['observed_flows']),
                       hacl_count=len(prepared['allowed']),
                       nodes=graph.number_of_nodes(), edges=graph.number_of_edges(),
                       label_semantics='MulVAL reference under frozen inputs; not observed successful attacks',
                       none_semantics='no supported target conclusion for a candidate; not an attack-graph node')


def render_svg(graph: nx.DiGraph, destination: Path, dot: Path) -> None:
    """目标：绘制完整逻辑图；输入 DiGraph、输出/Graphviz Path；输出 None，不保留 DOT。"""
    quote = lambda value: json.dumps(str(value), ensure_ascii=False)
    title = graph.graph.get('render_title') or (f"Window {graph.graph['window_id']:03d} | {graph.graph['window_start']} to {graph.graph['window_end']}\n"
             f"MulVAL | attacker: {graph.graph['attacker']} | hacl: {graph.graph['reachability_mode']}\n"
             'Blue: LEAF | Red: OR | Green: AND | Orange border: observed hacl\n'
             f"{graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges; arrows: premise -> rule -> conclusion")
    engine = graph.graph.get('layout_engine', 'dot')
    lines = ['digraph G {', 'graph [rankdir=LR, bgcolor="white", labelloc=t, start=42, overlap=prism, label=' + quote(title) + '];',
             'node [fontname="DejaVu Sans", fontsize=10, style=filled];',
             'edge [color="#687787", arrowsize=0.5];']
    for nid, data in sorted(graph.nodes(data=True)):
        kind = data['node_type']
        shape, fill = {'LEAF': ('box', '#e8f2ff'), 'OR': ('ellipse', '#ffe4df'),
                       'AND': ('diamond', '#e1f3df')}[kind]
        label = '\n'.join(textwrap.wrap(data['label'], width=48, break_long_words=False))
        border = '#e48213' if data.get('observed') else '#526173'
        lines.append(f'{quote(nid)} [label={quote(label)}, tooltip={quote(data["label"])}, '
                     f'shape={shape}, fillcolor="{fill}", color="{border}", '
                     f'penwidth={2.5 if data.get("observed") else 1}];')
    for src, dst in sorted(graph.edges):
        lines.append(f'{quote(src)} -> {quote(dst)};')
    lines.append('}')
    result = subprocess.run([str(dot), '-K' + engine, '-Tsvg', '-o', str(destination)], input='\n'.join(lines),
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=graph.graph.get('svg_timeout', 180))
    if result.returncode:
        raise RuntimeError('SVG rendering failed: ' + result.stderr[-2000:])
    tree = ET.parse(destination)
    ns = {'s': 'http://www.w3.org/2000/svg'}
    groups = tree.findall('.//s:g', ns)
    if sum(g.get('class') == 'node' for g in groups) != graph.number_of_nodes():
        raise ValueError('SVG node count disagrees with GraphML')
    if sum(g.get('class') == 'edge' for g in groups) != graph.number_of_edges():
        raise ValueError('SVG edge count disagrees with GraphML')


def self_test(schema: dict) -> None:
    """目标：用上游三主机示例核对转换与原生建图；输入 schema dict；输出 None，失败抛异常。"""
    example = (PROJECT / 'MulVAL/upstream/testcases/3host/input.P').read_text()
    # Keep exactly the original example's attack goal.
    result = infer(example, 'gt_query(G) :- attackGoal(G).\n')
    graph = decode_trace(result, schema['active_rules'], {}, {})
    if 'execCode(workStation,root)' not in result['answers'] or not any(
            d['node_type'] == 'AND' for _, d in graph.nodes(data=True)):
        raise ValueError('Original three-host example did not yield the expected attack')
    print(f'Original 3-host fixture passed: {graph.number_of_nodes()} nodes, '
          f'{graph.number_of_edges()} edges; native converter matches.', flush=True)


def main() -> None:
    """目标：生成指定窗口的两种最终文件；输入 CLI 参数；输出 None，进度和汇总写终端。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, default=PROJECT / 'data/ait_gnn/cns.sqlite')
    parser.add_argument('--output', type=Path, default=PROJECT / 'data/GroundTruth')
    parser.add_argument('--reachability', choices=['configured', 'observed-allowed'], default='configured')
    parser.add_argument('--attacker', default='attacker_0')
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--windows', type=int, nargs='+')
    parser.add_argument('--replace', action='store_true')
    parser.add_argument('--self-test-only', action='store_true')
    parser.add_argument('--evidence', choices=['raw', 'none'], default='raw',
                        help='raw supplements prerequisites from packaged AIT; none reproduces the earlier CNS-only adapter')
    args = parser.parse_args()
    schema = load_binding_schema(PROJECT / 'data/derived_fact_schema.yaml')
    self_test(schema)
    if args.self_test_only:
        return
    evidence = collect_ait_evidence(PROJECT) if args.evidence == 'raw' else None
    with open_readonly(args.database) as db:
        windows = [r[0] for r in db.execute('SELECT window_id FROM windows ORDER BY window_id')]
        widths = {r[0] for r in db.execute('SELECT DISTINCT end_us-start_us FROM windows')}
    if widths != {30 * 60 * 1_000_000}:
        raise ValueError('The CNS database must contain 30-minute windows')
    if args.windows is not None:
        if not set(args.windows).issubset(windows):
            parser.error('Unknown window id')
        windows = sorted(set(args.windows))
    if args.workers < 1:
        parser.error('--workers must be positive')
    runtime_info = json.loads((RUNTIME / 'runtime.json').read_text())
    metadata = {'engine': 'MulVAL original rules + XSB 5.0 completeTrace2',
                'xsb_version': runtime_info['xsb_release'],
                'attacker': args.attacker, 'reachability_mode': args.reachability,
                'source_database': str(args.database.resolve().relative_to(PROJECT)),
                'source_database_sha256': sha256(args.database),
                'rules_sha256': sha256(PROJECT / 'MulVAL/upstream/kb/interaction_rules.P'),
                'vulnerability_sha256': sha256(PROJECT / 'data/vulnerability_facts.jsonl'),
                'generator_sha256': sha256(Path(__file__)),
                'runtime_metadata': '.tools/mulval-runtime/runtime.json',
                'runtime_metadata_sha256': sha256(RUNTIME / 'runtime.json'),
                'binding_schema': 'data/derived_fact_schema.yaml',
                'binding_schema_sha256': sha256(PROJECT / 'data/derived_fact_schema.yaml'),
                'raw_evidence_mode': args.evidence,
                'raw_evidence_sha256': evidence['sha256'] if evidence is not None else 'none',
                'service_identity_semantics': 'original MulVAL process-privilege abstraction; not successful login or confirmed exploitation',
                'target_predicates_json': json.dumps([d['derived_fact'] for d in schema['derived_facts']]),
                'grounding_scope': 'all ground rule-head answers; netAccess additionally grounded on CNS candidate endpoints',
                'observation_role': 'window evidence; only configuration-allow becomes hacl in configured mode'}
    out = args.output.resolve()
    if out != (PROJECT / 'data/GroundTruth').resolve():
        parser.error('This entry point writes only data/GroundTruth')
    for folder in ('graphml', 'svg'):
        (out / folder).mkdir(parents=True, exist_ok=True)
    if not args.replace and (any((out / 'graphml').glob('*.graphml')) or any((out / 'svg').glob('*.svg'))):
        parser.error('Output exists; use --replace to replace generated files without backups')
    dot = PROJECT / '.tools/graphviz/bin/dot'
    if not dot.is_file():
        parser.error('Project-local Graphviz is missing')
    cache, cache_lock = {}, threading.Lock()

    def process(window_id: int) -> dict:
        """目标：独立推理、导出并验收一个窗口；输入 int；输出窗口统计 dict。"""
        start = time.perf_counter()
        snapshot = load_canonical_window(args.database, window_id)
        prepared = prepare_window(snapshot, schema, args.reachability, args.attacker, evidence=evidence)
        key = stable_hash([prepared['input'], prepared['queries']])
        # Hold this lock only for one engine call/cache lookup. SVG work overlaps.
        with cache_lock:
            if key not in cache:
                result = infer(prepared['input'], prepared['queries'])
                cache[key] = decode_trace(result, schema['active_rules'], prepared['values'], prepared['hosts'])
            graph = copy.deepcopy(cache[key])
        annotate(graph, snapshot, prepared, metadata)
        graph.graph['engine_input_sha256'] = stable_hash(prepared['input'])
        stamp = lambda value: re.sub(r'[-:]', '', value).replace('+0000', 'Z')
        name = f"window_{window_id:03d}_{stamp(snapshot['window']['start_time'])}_{stamp(snapshot['window']['end_time'])}"
        with tempfile.TemporaryDirectory(prefix='mulval-export-') as folder:
            temporary = Path(folder)
            xml = temporary / (name + '.graphml')
            svg = temporary / (name + '.svg')
            nx.write_graphml(graph, xml, infer_numeric_types=True)
            loaded = nx.read_graphml(xml)
            if set(loaded.nodes) != set(graph.nodes) or set(loaded.edges) != set(graph.edges):
                raise ValueError('GraphML round-trip changed the graph')
            render_svg(graph, svg, dot)
            # Copy only the two verified final artifacts. No CSV/DOT/P/log backups.
            import shutil
            for source, target in ((xml, out / 'graphml' / xml.name), (svg, out / 'svg' / svg.name)):
                shutil.copyfile(source, target)
        counts = Counter(d['node_type'] for _, d in graph.nodes(data=True))
        return {'window': window_id, 'nodes': graph.number_of_nodes(), 'edges': graph.number_of_edges(),
                'types': dict(counts), 'seconds': round(time.perf_counter() - start, 2)}

    completed = []
    print(f'Generating {len(windows)} independent windows; hacl={args.reachability}; attacker={args.attacker}', flush=True)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(process, wid): wid for wid in windows}
        for future in tqdm(as_completed(futures), total=len(futures), desc='MulVAL 30-minute graphs', unit='window'):
            report = future.result()
            completed.append(report)
            tqdm.write(json.dumps(report, ensure_ascii=False))
    if sha256(args.database) != metadata['source_database_sha256']:
        raise ValueError('CNS input changed during generation')
    if sha256(PROJECT / 'data/vulnerability_facts.jsonl') != metadata['vulnerability_sha256']:
        raise ValueError('Frozen vulnerability assignment changed during generation')
    print(json.dumps({'completed': len(completed), 'engine_input_variants': len(cache),
                      'graphml': str(out / 'graphml'), 'svg': str(out / 'svg'),
                      'nodes_min_max': [min(r['nodes'] for r in completed), max(r['nodes'] for r in completed)],
                      'edges_min_max': [min(r['edges'] for r in completed), max(r['edges'] for r in completed)]},
                     ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
