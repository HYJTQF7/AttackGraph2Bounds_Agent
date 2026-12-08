"""三阶段 AIT 增量实验：实际推理、阶段对照、增量着色及十条原始日志核验。"""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import os
import re
import sqlite3
import sys
import textwrap
from collections import Counter
from decimal import Decimal
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import graphviz
import networkx as nx
import yaml
from tqdm import tqdm
from threat_weaver import analyze, graph
from Ait_s1_run import Tee
from ait.engine import RULE_SHA256, full_rebuild
from ait.facts import utc
from ait.inventory import save_csv, save_json
from ait.outputs import RESULT_ROOT, resolve_output
from tw_common import canonical_graph, trace_key

SOURCE = ROOT / 'results/ait/20261015T164455_118267Z'


def digest(path: Path) -> str:
    """目标：校验文件未变化；输入 Path；输出 SHA256 str。"""
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def literal(fact: tuple) -> str:
    """目标：格式化结构化事实；输入 (str,tuple[str])；输出不带句点的 str。"""
    return fact[0] + '(' + ','.join(fact[1]) + ')'


def identities(network: nx.DiGraph) -> dict:
    """目标：使用语义而非节点编号标识增量；输入 DiGraph；输出 node→稳定 str 字典。"""
    result = {}
    for node, attrs in network.nodes(data=True):
        if attrs['dtype'] == 'AND':
            key = ['rule', attrs['fact'], sorted(network.nodes[p]['fact'] for p in network.predecessors(node)),
                   sorted(network.nodes[p]['fact'] for p in network.successors(node))]
        else:
            key = ['fact', attrs['dtype'], attrs['fact']]
        result[node] = json.dumps(key, ensure_ascii=False)
    return result


def sets(network: nx.DiGraph) -> tuple[set, set]:
    """目标：提取图的语义集合；输入 DiGraph；输出 (节点 set,边 set)。"""
    names = identities(network)
    return set(names.values()), {(names[a], names[b]) for a, b in network.edges()}


def diff(left: set, right: set) -> dict:
    """目标：保留真实差异；输入两个 set；输出可序列化 dict。"""
    return {'match': left == right, 'only_incremental': sorted(left - right, key=str),
            'only_cold': sorted(right - left, key=str)}


def pretty(text: str, mapping: dict) -> str:
    """目标：还原安全标识，便于读图；输入 str、dict；输出显示用 str，不修改引擎事实。"""
    if '(' not in text:
        return text
    name, tail = text.split('(', 1)
    arguments = tail[:-1].split(',')
    return name + '(' + ','.join(mapping.get(v, v) for v in arguments) + ')'


def node_label(attrs: dict, mapping: dict, samples: dict) -> str:
    """目标：生成简短节点标签；输入属性/映射/日志编号 dict；输出 str。"""
    text = pretty(attrs['fact'], mapping)
    if attrs['dtype'] == 'AND':
        return {'direct network access': 'Rule: direct access',
                'browsing a malicious website': 'Rule: malicious website'}.get(text, text)
    predicate, values = text.split('(', 1)
    args = values[:-1].split(',')
    if predicate == 'hacl':
        label = f"hacl\n{args[0]} -> {args[1]}\n{args[2]}/{args[3]}"
    elif predicate == 'netAccess':
        label = f"netAccess\n{args[0]}\n{args[1]}/{args[2]}"
    else:
        label = predicate + '\n' + ', '.join(args)
    if attrs['fact'] in samples:
        label = samples[attrs['fact']] + '\n' + label
    return label


def add_drawing(dot, network: nx.DiGraph, prefix: str, old_nodes: set, old_edges: set,
                mapping: dict, samples: dict, baseline: bool = False) -> None:
    """目标：按真实集合差异着色；输入 Graphviz/图/前缀/旧集合/映射；输出 None。"""
    names = identities(network)
    for node, attrs in network.nodes(data=True):
        added = names[node] not in old_nodes
        color = '#2563A6' if baseline else ('#C45C05' if added else '#7C8795')
        fill = '#EAF2FA' if baseline else ('#FFF0D8' if added else '#F1F3F5')
        label = node_label(attrs, mapping, samples)
        if added and not baseline:
            label = '+ NEW\n' + label
        dot.node(prefix + str(node), label=graphviz.escape(label),
                 shape={'LEAF': 'box', 'AND': 'ellipse', 'OR': 'diamond'}[attrs['dtype']],
                 color=color, fillcolor=fill, style='filled', penwidth='2.2' if added else '1',
                 fontname='DejaVu Sans', fontsize='10', margin='0.08,0.05')
    for a, b in network.edges():
        added = (names[a], names[b]) not in old_edges
        dot.edge(prefix + str(a), prefix + str(b),
                 color='#2563A6' if baseline else ('#C45C05' if added else '#A7AFB9'),
                 penwidth='2.2' if added else '1', arrowsize='0.55')


def render(dot: graphviz.Digraph, stem: Path) -> None:
    """目标：保存可放大图与报告图片；输入 Digraph、Path；输出 None/PNG；GraphML由调用方保存。"""
    stem.parent.mkdir(parents=True, exist_ok=True)
    stem.with_suffix('.png').write_bytes(dot.pipe(format='png'))


def full_figure(phase: dict, previous, mapping: dict, samples: dict, output: Path) -> None:
    """目标：生成一张累计阶段图；输入阶段 dict、上阶段图、映射/样本/目录；输出 None。"""
    network = phase['network']
    old_nodes, old_edges = sets(previous) if previous is not None else (set(), set())
    dot = graphviz.Digraph(graph_attr={'rankdir': 'LR', 'nodesep': '.12', 'ranksep': '.7',
                          'dpi': '135', 'labelloc': 't', 'fontsize': '16', 'pad': '.25',
                          'label': f"{phase['name']} cumulative graph | {len(network)} nodes, {network.number_of_edges()} edges\n"
                                   + ('BLUE = initial graph' if previous is None else 'ORANGE / +NEW = added since previous phase; GRAY = retained')})
    add_drawing(dot, network, '', old_nodes, old_edges, mapping, samples, previous is None)
    render(dot, output / 'graphs' / phase['name'])
    annotated = network.copy()
    ids = identities(network)
    for n in annotated:
        annotated.nodes[n].update(is_new_in_phase=ids[n] not in old_nodes,
                                 display_fact=pretty(annotated.nodes[n]['fact'], mapping),
                                 sample_log=samples.get(annotated.nodes[n]['fact'], ''))
    for a, b in annotated.edges():
        annotated.edges[a, b]['is_new_in_phase'] = (ids[a], ids[b]) not in old_edges
    nx.write_graphml(annotated, output / 'graphs' / (phase['name'] + '.graphml'))


def run_phases(database: Path, output: Path, hours: int) -> tuple[list[dict], dict, list[dict]]:
    """目标：执行三个真实累计阶段；输入数据库/输出 Path、窗口 int；输出阶段 list、设计 dict、指标 list。"""
    rules = ROOT / 'rules/interaction.yaml'
    if digest(rules) != RULE_SHA256 or importlib.metadata.version('threat-weaver') != '1.0.0':
        raise RuntimeError('固定引擎版本或规则摘要不匹配')
    db = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)
    rows = db.execute('SELECT literal,predicate,args,ts,evidence,observations FROM facts ORDER BY ts,literal').fetchall()
    db.close()
    origin, maximum = rows[0][3], rows[-1][3]
    width = hours * 3600 * 1_000_000
    if (maximum - origin) // width + 1 != 3:
        raise ValueError('当前窗口不会恰好产生三个阶段；请选合适的 --window-hours')
    design = {'source_database': str(database), 'source_database_sha256': digest(database),
              'source_preparation_config': json.loads((database.parent / 'preparation_config.json').read_text()),
              'window_hours': hours, 'window_count': 3, 'origin_utc': utc(origin),
              'last_fact_utc': utc(maximum), 'selection': 'fixed elapsed data-time windows; no attack labels',
              'engine_instances': '1 persistent incremental plus 3 fresh cold engines',
              'fact_level_update_calls_expected': len(rows), 'no_cve': True,
              'timing_note': 'single run; incremental delta vs cold cumulative workload; no speedup significance claim',
              'rules_sha256': digest(rules), 'threat_weaver_version': '1.0.0'}
    if design['source_preparation_config']['cve_mode'] != 'none':
        raise ValueError('本实验只接受无 CVE 的冻结输入')
    save_json(output / 'design.json', design)
    analyzer = analyze.LogicalAGAnalyzer(yaml_path=str(rules))
    viewer = graph.MulVALGraph(name='Three phase AIT')
    prefix, primitive, seen, phases, metrics = [], set(), set(), [], []
    trace_file = (output / 'traces.jsonl').open('w', encoding='utf-8')
    (output / 'facts').mkdir(exist_ok=True)
    for i in range(3):
        name = f'P{i + 1}'
        begin, end = origin + i * width, origin + (i + 1) * width
        batch = [r for r in rows if begin <= r[3] < end]
        graph_seconds, update_seconds, emitted = 0.0, 0.0, []
        for row in tqdm(batch, desc=f'{name}真实新增事实', unit='fact', file=sys.stdout, dynamic_ncols=True):
            fact = (row[1], tuple(json.loads(row[2])))
            prefix.append(fact)
            primitive.add(fact)
            start = perf_counter()
            traces = analyzer.update(*fact)
            update_seconds += perf_counter() - start
            start = perf_counter()
            for trace in traces:
                key = trace_key(trace)
                if key not in seen:
                    seen.add(key)
                    viewer.insert(trace)
                    record = {'phase': name, 'conditions': trace[0], 'rule': trace[1], 'conclusions': trace[2]}
                    emitted.append(record)
                    trace_file.write(json.dumps(record, ensure_ascii=False) + '\n')
            graph_seconds += perf_counter() - start
        trace_file.flush()
        network, known = viewer.graph.copy(), set(analyzer.id2prop.values())
        cold, cold_graph, cold_seen, cold_seconds, cold_graph_seconds = full_rebuild(prefix, rules)
        node_set, edge_set = sets(network)
        cold_nodes, cold_edges = sets(cold_graph.graph)
        previous_nodes, previous_edges = sets(phases[-1]['network']) if phases else (set(), set())
        check = {'known_facts': diff(known, set(cold.id2prop.values())), 'traces': diff(seen, cold_seen),
                 'nodes': diff(node_set, cold_nodes), 'edges': diff(edge_set, cold_edges)}
        checks_passed = all(v['match'] for v in check.values())
        save_json(output / 'checks' / f'{name}.json', check)
        phase = {'name': name, 'begin_us': begin, 'end_us': end, 'network': network,
                 'new_rows': batch, 'primitives': primitive.copy(), 'known': known, 'new_traces': emitted}
        phases.append(phase)
        row = {'phase': name, 'begin_utc': utc(begin), 'end_utc_exclusive': utc(end),
               'last_input_in_phase': utc(batch[-1][3]), 'new_input_facts': len(batch),
               'cumulative_input_facts': len(prefix), 'derived_facts': len(known - primitive),
               'graph_nodes': len(node_set), 'graph_edges': len(edge_set),
               'new_graph_nodes': len(node_set - previous_nodes), 'new_graph_edges': len(edge_set - previous_edges),
               'removed_nodes': len(previous_nodes - node_set), 'removed_edges': len(previous_edges - edge_set),
               'incremental_core_seconds': update_seconds, 'incremental_graph_seconds': graph_seconds,
               'cold_core_seconds': cold_seconds, 'cold_graph_seconds': cold_graph_seconds,
               'facts_match': check['known_facts']['match'], 'traces_match': check['traces']['match'],
               'graph_match': check['nodes']['match'] and check['edges']['match'], 'passed': checks_passed}
        metrics.append(row)
        save_csv(output / 'phase_metrics.csv', metrics, list(row))
        save_json(output / 'phases' / f'{name}.json', {**row,
                  'new_semantic_nodes': sorted(node_set - previous_nodes),
                  'new_semantic_edges': sorted(edge_set - previous_edges)})
        (output / 'facts' / f'{name}_delta.P').write_text('\n'.join(r[0] + '.' for r in batch) + '\n')
        (output / 'facts' / f'{name}_cumulative.P').write_text('\n'.join(sorted(literal(f) + '.' for f in primitive)) + '\n')
        print(f'{name}: 新增输入 {len(batch)}，累计图 {len(node_set)}/{len(edge_set)}，'
              f'新增图 {row["new_graph_nodes"]}/{row["new_graph_edges"]}，重算一致={checks_passed}', flush=True)
        del cold, cold_graph
    trace_file.close()
    return phases, design, metrics


def trace_nodes(network: nx.DiGraph, trace: dict) -> set:
    """目标：定位一条推导的规则与事实节点；输入图、trace dict；输出节点 set，缺失则报错。"""
    for node, data in network.nodes(data=True):
        if data['dtype'] != 'AND' or data['fact'] != trace['rule']:
            continue
        parents = {network.nodes[p]['fact'] for p in network.predecessors(node)}
        children = {network.nodes[p]['fact'] for p in network.successors(node)}
        if parents == set(trace['conditions']) and children == set(trace['conclusions']):
            return {node, *network.predecessors(node), *network.successors(node)}
    raise ValueError(f'图中缺少对应的完整规则应用：{trace}')


def select_samples(phases: list[dict], mapping: dict) -> list[dict]:
    """目标：选十个不同的新增通信事实；输入阶段列表、映射；输出一条 P2 加九条 P3 的 list[dict]。"""
    # 按可展示的新增结论选择不同事实，属于目的性追溯案例，不是随机准确率样本。
    result = []
    wanted = ['maliciousInput(intranet_server)', 'netAccess(vpn,udp,1194)',
              'netAccess(webserver,tcp,80)', 'netAccess(webserver,tcp,443)',
              'netAccess(mail,tcp,25)', 'netAccess(mail,tcp,143)',
              'netAccess(davey_mail,tcp,80)', 'netAccess(davey_mail,tcp,443)',
              'netAccess(morris_mail,tcp,443)']
    for index, count in [(1, 1), (2, 9)]:
        phase = phases[index]
        by_literal = {r[0]: r for r in phase['new_rows']}
        choices = []
        for trace in phase['new_traces']:
            flow = next((s for s in trace['conditions'] if s.startswith('hacl(') and s in by_literal), None)
            if flow:
                head = pretty(trace['conclusions'][0], mapping)
                priority = wanted.index(head) if head in wanted else 999
                choices.append((priority, head, flow, trace))
        selected = []
        used = set()
        for _, _, flow, trace in sorted(choices, key=lambda r: r[:3]):
            if flow in used:
                continue
            used.add(flow)
            row = by_literal[flow]
            selected.append({'log_id': f'L{len(result) + len(selected) + 1:02d}',
                             'group': 'A' if index == 1 else 'B', 'phase': phase['name'],
                             'fact': flow, 'arguments': json.loads(row[2]), 'first_ts_us': row[3],
                             'evidence': json.loads(row[4]), 'observations': row[5], 'trace': trace})
            if len(selected) == count:
                break
        if len(selected) != count:
            raise ValueError('新增事实不足十个，不能构造当前设计的日志样本')
        result.extend(selected)
    return result


def extract_and_check(samples: list[dict], phases: list[dict], mapping: dict, output: Path,
                      origin: int, width: int) -> list[dict]:
    """目标：从原 CSV 抽十行并独立核验事实/推理/图边；输入样本等对象；输出检查 list[dict]。"""
    requested = {}
    for sample in samples:
        requested.setdefault(sample['evidence']['raw_ref'], {})[sample['evidence']['line']] = sample
    for reference, line_samples in requested.items():
        with (ROOT / reference).open(encoding='utf-8', newline='') as stream:
            header_text = stream.readline()
            header = next(csv.reader([header_text]))
            for line_number, raw_line in enumerate(stream, 2):
                if line_number not in line_samples:
                    continue
                values = next(csv.reader([raw_line]))
                if len(values) != len(header):
                    raise ValueError('样本不是可独立读取的一行 CSV')
                raw = dict(zip(header, values))
                fields = {re.sub(r':\d+$', '', re.sub(r'^#(?:\d+#)?', '', key)): value
                          for key, value in raw.items()}
                line_samples[line_number]['raw_record'] = {'source_file': str(ROOT / reference),
                      'line': line_number, 'header': header_text.rstrip('\r\n'),
                      'raw_line': raw_line.rstrip('\r\n'), 'original_fields': raw, 'fields': fields}
    topology = yaml.safe_load((ROOT / 'data/ait/raw/logs/processing/config/servers.yaml').read_text())
    ip_hosts = {ip: host for host, row in topology.items() for ip in row.get('ipv4_addresses', [])}
    def resolve(role: str, address: str) -> str:
        """目标：独立核对日志到主机的映射；输入 role/IP str；输出 host str。"""
        return role if role in topology else ip_hosts.get(address, 'ip_' + address.replace('.', '_').replace(':', '_'))
    checks = []
    for sample in samples:
        if 'raw_record' not in sample:
            raise FileNotFoundError(f'未提取到原始日志 {sample["log_id"]}')
        fields = sample['raw_record']['fields']
        protocol = 'udp' if Path(sample['raw_record']['source_file']).name.startswith('udp') else 'tcp'
        timestamp = int(Decimal(fields['c_first_abs' if protocol == 'udp' else 'first']) * 1000)
        decoded = [mapping.get(v, v) for v in sample['arguments']]
        actual = [resolve(fields['role_cli'], fields['c_ip']), resolve(fields['role_serv'], fields['s_ip']),
                  protocol, str(int(fields['s_port']))]
        index = int(sample['phase'][-1]) - 1
        before, after = phases[index - 1], phases[index]
        trace_nodes(after['network'], sample['trace'])  # 断言完整的两条前提边与结论边真实存在。
        before_facts = {d['fact'] for _, d in before['network'].nodes(data=True)}
        after_facts = {d['fact'] for _, d in after['network'].nodes(data=True)}
        expected_head = ('netAccess(' + ','.join(sample['arguments'][1:]) + ')'
                         if sample['trace']['rule'] == 'direct network access'
                         else 'maliciousInput(' + sample['arguments'][0] + ')')
        rule_valid = (sample['arguments'][0] == 'attacker_0' if sample['trace']['rule'] == 'direct network access'
                      else sample['arguments'][1] == 'attacker_0' and protocol == 'tcp' and actual[3] in ['80', '443'])
        assertions = {'raw_values_match_evidence': fields['c_ip'] == sample['evidence']['raw_src']
                      and fields['s_ip'] == sample['evidence']['raw_dst']
                      and int(fields['c_port']) == sample['evidence']['src_port'],
                      'host_protocol_port_match': actual == decoded,
                      'raw_timestamp_matches_first_fact': timestamp == sample['first_ts_us'],
                      'first_fact_in_expected_phase': (timestamp - origin) // width == index,
                      'input_absent_before': sample['fact'] not in {literal(f) for f in before['primitives']},
                      'input_present_after': sample['fact'] in {literal(f) for f in after['primitives']},
                      'graph_fact_absent_before': sample['fact'] not in before_facts,
                      'graph_fact_present_after': sample['fact'] in after_facts,
                      'conclusion_absent_before': expected_head not in before_facts,
                      'conclusion_present_after': expected_head in after_facts,
                      'official_rule_parameters_match': rule_valid and sample['trace']['conclusions'] == [expected_head],
                      'complete_rule_edges_present': True}
        sample['verification'] = {**assertions, 'passed': all(assertions.values())}
        checks.append({'log_id': sample['log_id'], 'group': sample['group'], 'phase': sample['phase'],
                       'timestamp_utc': utc(timestamp), 'raw_source': fields['c_ip'], 'raw_destination': fields['s_ip'],
                       'source_port': fields['c_port'], 'protocol': protocol, 'destination_port': fields['s_port'],
                       'logical_source': actual[0], 'logical_destination': actual[1],
                       'source_file': sample['raw_record']['source_file'], 'source_line': sample['raw_record']['line'],
                       'input_fact': pretty(sample['fact'], mapping),
                       'conclusion': pretty(expected_head, mapping), **sample['verification']})
    logdir = output / 'logs10'
    logdir.mkdir(exist_ok=True)
    save_csv(logdir / 'verification.csv', checks, list(checks[0]))
    with (logdir / 'records.jsonl').open('w', encoding='utf-8') as stream:
        for sample in samples:
            stream.write(json.dumps(sample, ensure_ascii=False) + '\n')
    return checks


def comparison(group: str, samples: list[dict], phases: list[dict], mapping: dict, output: Path) -> dict:
    """目标：只截取两组带上下文的前后子图；输入组号/样本/阶段/映射/目录；输出图索引 dict。"""
    index = 1 if group == 'A' else 2
    before, after = phases[index - 1], phases[index]
    verified_group = [sample for sample in samples if sample['group'] == group]
    selected = verified_group if group == 'A' else verified_group[:3]
    context_trace = next(t for t in before['new_traces'] if t['rule'] == 'direct network access')
    context_nodes = trace_nodes(after['network'], context_trace)
    focus = set(context_nodes)
    for sample in selected:
        focus.update(trace_nodes(after['network'], sample['trace']))
    old_view = before['network'].subgraph(focus & set(before['network'])).copy()
    new_view = after['network'].subgraph(focus).copy()
    old_nodes, old_edges = sets(before['network'])
    aliases = {'attacker_0': 'attacker', 'intranet_server': 'intranet', 'webserver': 'web',
               'davey_mail': 'davey', 'morris_mail': 'morris', 'inet-firewall': 'firewall', 'inet-dns': 'dns'}
    visual_mapping = {key: aliases.get(value, value[3:].replace('_', '.')
                       if re.fullmatch(r'ip_[0-9_]+', value) else value) for key, value in mapping.items()}
    labels = {s['fact']: s['log_id'] for s in samples}
    dot = graphviz.Digraph(graph_attr={'rankdir': 'LR', 'dpi': '160', 'ranksep': '.35', 'nodesep': '.12',
                          'compound': 'true', 'pad': '.18', 'labelloc': 't', 'fontsize': '16',
                          'label': f"Subgraph {group}: {before['name']} -> {after['name']}\n"
                                   'GRAY = retained context; ORANGE / +NEW = verified additions; Lxx = raw log ID'})
    for side, phase, network in [('before', before, old_view), ('after', after, new_view)]:
        with dot.subgraph(name='cluster_' + side) as cluster:
            cluster.attr(label=f"{side.upper()} {phase['name']}", color='#CBD2D9', fontsize='14')
            add_drawing(cluster, network, side + '_', old_nodes, old_edges, visual_mapping, labels)
    render(dot, output / 'subgraphs' / f'{group}_comparison')
    nx.write_graphml(old_view, output / 'subgraphs' / f'{group}_before.graphml')
    nx.write_graphml(new_view, output / 'subgraphs' / f'{group}_after.graphml')
    result = {'group': group, 'before': before['name'], 'after': after['name'],
              'log_ids': [s['log_id'] for s in selected], 'context_trace': context_trace,
              'all_verified_group_log_ids': [s['log_id'] for s in verified_group],
              'crop_note': 'B 只展示 L02-L04 三条代表分支；其余已核验日志在 P3 完整图中带编号。',
              'before_nodes_edges': [len(old_view), old_view.number_of_edges()],
              'after_nodes_edges': [len(new_view), new_view.number_of_edges()],
              'display_aliases': aliases,
              'sampling_note': 'purposive examples of newly derived branches; not random accuracy sampling'}
    save_json(output / 'subgraphs' / f'{group}_mapping.json', result)
    return result


def execute(args) -> None:
    """目标：完成一次三阶段实验及十条证据核验；输入 Namespace；输出 None/真实结果文件。"""
    output = resolve_output(args.output)
    if (output / 'summary.json').exists():
        raise ValueError('不能覆盖已完成实验；请指定新的输出目录')
    output.mkdir(parents=True, exist_ok=True)
    database = args.prepared.resolve() / 'evidence.sqlite'
    expected = json.loads((args.prepared.parent / 'replay/summary.json').read_text())['database_sha256']
    if digest(database) != expected:
        raise ValueError('冻结数据库已变化，不能直接复用')
    dot = ROOT.parent / '.tools/graphviz/bin/dot'
    if dot.is_file():
        os.environ['PATH'] = str(dot.parent) + os.pathsep + os.environ.get('PATH', '')
    mapping = json.loads((database.parent / 'atom_mapping.json').read_text())
    started = perf_counter()
    phases, design, metrics = run_phases(database, output, args.window_hours)
    samples = select_samples(phases, mapping)
    checks = extract_and_check(samples, phases, mapping, output, phases[0]['begin_us'], args.window_hours * 3600 * 1_000_000)
    for index, phase in enumerate(phases):
        full_figure(phase, phases[index - 1]['network'] if index else None, mapping,
                    {s['fact']: s['log_id'] for s in samples}, output)
    groups = [comparison(group, samples, phases, mapping, output) for group in ['A', 'B']]
    pieces = [line for path in sorted((output / 'facts').glob('*_delta.P')) for line in path.read_text().splitlines() if line]
    union_ok = len(pieces) == len(set(pieces)) == len(phases[-1]['primitives'])
    union_ok = union_ok and set(pieces) == set((output / 'facts/P3_cumulative.P').read_text().splitlines())
    unchanged = digest(database) == expected
    passed = all(r['passed'] for r in metrics) and all(c['passed'] for c in checks) and union_ok and unchanged
    summary = {'status': 'passed' if passed else 'failed', 'stage_count': 3, 'window_hours': args.window_hours,
               'phase_metrics': metrics, 'sampled_logs': 10, 'passed_logs': sum(c['passed'] for c in checks),
               'distinct_sampled_facts': len({s['fact'] for s in samples}),
               'delta_union_equals_total': union_ok, 'source_database_unchanged': unchanged,
               'subgraphs': groups, 'total_wall_seconds': perf_counter() - started,
               'limitations': ['没有 CVE，不证明真实攻陷', '不是独立 MulVAL 对照',
                              '一次运行的耗时不构成统计性能结论', '十条日志为目的性案例，不估计总体准确率',
                              '底层按事实 update；减少的是快照及冷启动次数', '输入复用既有 S1，未重新解析全量日志'],
               'script_sha256': digest(Path(__file__))}
    save_json(output / 'summary.json', summary)
    print(f'三阶段完成；十条日志通过 {summary["passed_logs"]}/10；总体 {summary["status"]}；结果 {output}', flush=True)
    if not passed:
        raise RuntimeError('核验存在失败项，请查看 checks 与 verification.csv')


def main() -> None:
    """目标：读取命令行并同步终端日志；输入 CLI；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepared', type=Path, default=SOURCE / 'prepared')
    parser.add_argument('--output', type=Path, default=RESULT_ROOT / 'S1_incremental' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    parser.add_argument('--window-hours', type=int, default=36)
    args = parser.parse_args()
    args.output = resolve_output(args.output)
    if args.window_hours < 1 or (args.output / 'summary.json').exists():
        parser.error('窗口必须为正数，且不能覆盖已完成实验')
    args.output.mkdir(parents=True, exist_ok=True)
    out, err = sys.stdout, sys.stderr
    with (args.output / 'console.log').open('a', encoding='utf-8', buffering=1) as log:
        sys.stdout, sys.stderr = Tee(out, log), Tee(err, log)
        try:
            execute(args)
        finally:
            sys.stdout, sys.stderr = out, err


if __name__ == '__main__':
    main()
