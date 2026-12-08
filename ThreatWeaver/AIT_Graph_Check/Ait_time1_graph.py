"""从既有 AIT 结果抽取少量主机，生成单次离线快照攻击图。

只在用户启动 main() 后读取数据、调用未修改的官方引擎和写结果。
Time1 是忽略日志先后顺序的展示快照，不是原实验的 W1，也不是攻击实证。
默认选择 attacker_0 -> webserver -> cloud_share，每跳只保留一条通信、
一个匹配服务及一条已有的远程执行漏洞假设；不重新下载或匹配 CVE。
脚本安装到 ThreatWeaver/AIT_time1，结果单独写入其 results 子目录。
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET


DEFAULT_PROJECT = Path('/home/hongyi/桌面/Incremental_AttackGraph_Hypergame')
RULE_SHA256 = '5f06be0c8c731bcbdbf5796065b927947c90670bf822ed1ab3022ed51658e4d0'
GRAPHML = 'http://graphml.graphdrawing.org/xmlns'
YFILES = 'http://www.yworks.com/xml/graphml'
Fact = tuple[str, tuple[str, ...]]


def save_json(path: Path, value: object) -> None:
    """目标：保存说明；输入 Path、JSON 兼容对象；输出 None/UTF-8 文件。"""
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def literal(fact: Fact) -> str:
    """目标：格式化引擎事实；输入 (str, tuple[str,...])；输出不含句号的 str。"""
    return fact[0] + '(' + ','.join(fact[1]) + ')'


def find_run(tw_root: Path, requested: Path | None) -> Path:
    """目标：定位既有冻结输入；输入两个 Path/None；输出完整源结果目录 Path。"""
    candidates = [requested.resolve()] if requested else sorted(
        (tw_root / 'AIT_reproduce/results').glob('*'), reverse=True)
    for path in candidates:
        if ((path / 'experiment/prepared/evidence.sqlite').is_file()
                and (path / 'cve/vulnerability_facts.jsonl').is_file()):
            return path
    raise FileNotFoundError('找不到已有 evidence.sqlite 和 vulnerability_facts.jsonl；请指定 --source-run。')


def load_inputs(source: Path, hosts: list[str]) -> tuple[dict, dict, dict]:
    """目标：只读基础及 CVE 事实；输入源目录 Path、主机 list[str]；输出基础/CVE/编码映射 dict。"""
    from ait.facts import atom
    prepared = source / 'experiment/prepared'
    mapping = json.loads((prepared / 'atom_mapping.json').read_text(encoding='utf-8'))
    selected = {atom(host, mapping) for host in hosts}
    base = {}
    uri = (prepared / 'evidence.sqlite').resolve().as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        # 遍历去重事实而非重读全部原始日志；只保留小样本允许使用的谓词和主机。
        for pred, args, ts, evidence in db.execute(
                'SELECT predicate,args,ts,evidence FROM facts ORDER BY ts,literal'):
            values = tuple(json.loads(args))
            keep = pred in {'attackerLocated', 'hostServiceInfo'} and values[0] in selected
            keep |= pred == 'hacl' and set(values[:2]) <= selected
            if keep:
                fact = pred, values
                base[fact] = {'fact': literal(fact), 'timestamp_us': ts,
                              'evidence': json.loads(evidence)}
    cves = {}
    with (source / 'cve/vulnerability_facts.jsonl').open(encoding='utf-8') as stream:
        for line in stream:
            record = json.loads(line)
            args = record['arguments']
            if (record['predicate'] == 'vulExists' and len(args) == 5
                    and args[0] in hosts and args[3:] == ['remoteExploit', 'privEscalation']):
                fact = 'vulExists', tuple(atom(str(a), mapping) for a in args)
                if not record.get('evidence'):
                    raise ValueError('CVE 事实缺少证据，不用于展示。')
                cves[fact] = {'fact': literal(fact), 'source_record': record}
    return base, cves, mapping


def select_chain(base: dict, cves: dict, mapping: dict, hosts: list[str],
                 max_hops: int) -> tuple[dict, list[dict]]:
    """目标：按真实前提选小链；输入三个 dict、主机 list[str]、int；输出选中事实 dict、逐跳 list[dict]。"""
    inverse = {original: encoded for encoded, original in mapping.items()}
    seed = inverse.get(hosts[0], hosts[0])
    first = 'attackerLocated', (seed,)
    if first not in base:
        raise ValueError(f'源数据没有 {literal(first)}；不自动改变攻击起点。')
    picked, steps, visited = {first: base[first]}, [], {seed}
    current = seed
    # 每次只扩展一跳；只在通信、同端口服务和同程序 CVE 三者同时存在时采用。
    for _ in range(max_hops):
        options = []
        for flow in base:
            if flow[0] != 'hacl' or flow[1][0] != current or flow[1][1] in visited:
                continue
            _, dst, protocol, port = flow[1]
            for service in base:
                if service[0] != 'hostServiceInfo':
                    continue
                host, program, proto, number, _user = service[1]
                if (host, proto, number) != (dst, protocol, port):
                    continue
                for cve in cves:
                    if (cve[1][0], cve[1][2]) != (dst, program):
                        continue
                    # 按用户给定主机顺序、端口和 CVE 名排序，保证相同数据得到相同样本。
                    raw_host = mapping.get(dst, dst)
                    score = (hosts.index(raw_host), protocol, int(port),
                             mapping.get(cve[1][1], cve[1][1]), literal(service))
                    options.append((score, flow, service, cve))
        if not options:
            break
        _score, flow, service, cve = min(options)
        for fact in (flow, service):
            picked[fact] = base[fact]
        picked[cve] = cves[cve]
        current = flow[1][1]
        visited.add(current)
        steps.append({'source': mapping.get(flow[1][0], flow[1][0]),
                      'target': mapping.get(current, current),
                      'flow': literal(flow), 'service': literal(service), 'vulnerability': literal(cve)})
    if not steps:
        raise ValueError('给定主机没有通信＋服务＋CVE组成的完整第一跳；未生成虚构推理图。')
    return picked, steps


def build_graph(picked: dict, rules: Path) -> tuple[object, list]:
    """目标：调用官方引擎做一次完整推理；输入选中事实 dict、规则 Path；输出 NetworkX 图、推导 list。"""
    from threat_weaver import analyze, graph
    from tw_common import trace_key
    engine = analyze.LogicalAGAnalyzer(yaml_path=str(rules))
    for predicate, arguments in sorted(picked):
        engine.add_fact(predicate, arguments)
    traces = engine.generate(initial_predicate='attackerLocated')
    viewer, seen, unique = graph.MulVALGraph(name='AIT time1'), set(), []
    for trace in traces:
        key = trace_key(trace)
        if key not in seen:
            seen.add(key)
            unique.append(trace)
            viewer.insert(trace)
    if not viewer.graph:
        raise ValueError('官方引擎未生成推导；停止导出空图。')
    return viewer.graph, unique


def display_fact(text: str, mapping: dict) -> str:
    """目标：显示原始主机/CVE/用户而非哈希；输入事实 str、映射 dict；输出展示 str，推理参数不变。"""
    if '(' not in text or not text.endswith(')'):
        return text
    pred, values = text[:-1].split('(', 1)
    return pred + '(' + ','.join(mapping.get(a, a) for a in values.split(',')) + ')'


def node_label(data: dict, mapping: dict) -> str:
    """目标：构建可读节点标签；输入属性/映射 dict；输出含 LEAF/AND/OR 的多行 str。"""
    dtype, fact = data['dtype'], data['fact']
    raw = display_fact(fact, mapping)
    short = {'direct network access': 'direct network access',
             'multi-hop access': 'multi-hop access',
             'remote exploit of a a vulnerable host program': 'remote program exploit'}
    if dtype == 'AND':
        raw = short.get(fact, fact)
    title = dtype
    if fact.startswith('vulExists('):
        title += ' [CVE model assumption]'
    elif fact.startswith('attackerLocated('):
        title += ' [scenario assumption]'
    return title + '\n' + '\n'.join(textwrap.wrap(raw, width=44, break_long_words=False,
                                                 break_on_hyphens=False))


def make_dot(network, mapping: dict, direction: str) -> str:
    """目标：定义分层图布局与样式；输入图、dict、TB/LR str；输出 DOT str，不修改语义图。"""
    colors = {'LEAF': '#F4F4F4', 'AND': '#FFE2B3', 'OR': '#DCEEFF'}
    shapes = {'LEAF': 'box', 'AND': 'ellipse', 'OR': 'diamond'}
    lines = ['digraph Time1 {', f'rankdir={direction};',
             'graph [nodesep=0.35, ranksep=0.55, bgcolor="white", pad=0.25];',
             'node [fontname="DejaVu Sans", fontsize=10, style=filled, margin="0.12,0.08"];',
             'edge [arrowsize=0.7, color="#555555"];']
    for node, data in network.nodes(data=True):
        color = '#FFF2CC' if data['fact'].startswith('vulExists(') else colors[data['dtype']]
        lines.append(f'{json.dumps(str(node))} [label={json.dumps(node_label(data, mapping))}, '
                     f'shape={shapes[data["dtype"]]}, fillcolor="{color}"];')
    for left, right in network.edges():
        lines.append(f'{json.dumps(str(left))} -> {json.dumps(str(right))};')
    return '\n'.join(lines + ['}'])


def dot_output(dot: str, source: str, kind: str) -> bytes:
    """目标：调用本机 Graphviz；输入可执行路径/DOT/格式 str；输出 bytes，失败即报错。"""
    result = subprocess.run([dot, '-T' + kind], input=source.encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace'))
    return result.stdout


def export_yed(network, mapping: dict, plain: str, path: Path) -> None:
    """目标：写入 yEd 原生标签/形状/坐标；输入图、dict、Graphviz plain str、Path；输出 None/GraphML。"""
    ET.register_namespace('', GRAPHML)
    ET.register_namespace('y', YFILES)
    root = ET.Element(f'{{{GRAPHML}}}graphml')
    for key, name in [('fact', 'fact'), ('dtype', 'dtype'), ('display', 'display_fact')]:
        ET.SubElement(root, f'{{{GRAPHML}}}key', {'id': key, 'for': 'node',
                      'attr.name': name, 'attr.type': 'string'})
    ET.SubElement(root, f'{{{GRAPHML}}}key', {'id': 'ng', 'for': 'node', 'yfiles.type': 'nodegraphics'})
    ET.SubElement(root, f'{{{GRAPHML}}}key', {'id': 'eg', 'for': 'edge', 'yfiles.type': 'edgegraphics'})
    graph = ET.SubElement(root, f'{{{GRAPHML}}}graph', {'id': 'Time1', 'edgedefault': 'directed'})
    positions, routes, height = {}, {}, 0.0
    # Graphviz 用左下角坐标，yEd 用左上角坐标；统一换算为每英寸 72 个单位。
    for line in plain.splitlines():
        tokens = shlex.split(line)
        if not tokens:
            continue
        if tokens[0] == 'graph':
            height = float(tokens[3]) * 72
        elif tokens[0] == 'node':
            x, y, width, node_height = map(float, tokens[2:6])
            positions[tokens[1]] = tuple(v * 72 for v in (x, y, width, node_height))
        elif tokens[0] == 'edge':
            count = int(tokens[3])
            routes[tokens[1], tokens[2]] = [(float(tokens[4 + 2*i])*72,
                                            float(tokens[5 + 2*i])*72) for i in range(count)]
    for node, data in network.nodes(data=True):
        item = ET.SubElement(graph, f'{{{GRAPHML}}}node', {'id': str(node)})
        for key, value in [('fact', data['fact']), ('dtype', data['dtype']),
                           ('display', display_fact(data['fact'], mapping))]:
            ET.SubElement(item, f'{{{GRAPHML}}}data', {'key': key}).text = value
        graphics = ET.SubElement(item, f'{{{GRAPHML}}}data', {'key': 'ng'})
        shape = ET.SubElement(graphics, f'{{{YFILES}}}ShapeNode')
        x, y, width, node_height = positions[str(node)]
        ET.SubElement(shape, f'{{{YFILES}}}Geometry', {'x': str(x-width/2),
                      'y': str(height-y-node_height/2), 'width': str(width), 'height': str(node_height)})
        color = {'LEAF': '#F4F4F4', 'AND': '#FFE2B3', 'OR': '#DCEEFF'}[data['dtype']]
        if data['fact'].startswith('vulExists('):
            color = '#FFF2CC'
        ET.SubElement(shape, f'{{{YFILES}}}Fill', {'color': color, 'transparent': 'false'})
        ET.SubElement(shape, f'{{{YFILES}}}BorderStyle', {'color': '#444444', 'type': 'line', 'width': '1.0'})
        ET.SubElement(shape, f'{{{YFILES}}}NodeLabel', {'alignment': 'center', 'fontSize': '10',
                      'fontFamily': 'Dialog', 'modelName': 'internal', 'modelPosition': 'c',
                      'autoSizePolicy': 'content', 'visible': 'true'}).text = node_label(data, mapping)
        ET.SubElement(shape, f'{{{YFILES}}}Shape', {'type': {'LEAF': 'rectangle',
                      'AND': 'ellipse', 'OR': 'diamond'}[data['dtype']]})
    for index, (left, right) in enumerate(network.edges()):
        edge = ET.SubElement(graph, f'{{{GRAPHML}}}edge', {'id': f'e{index}',
                             'source': str(left), 'target': str(right)})
        poly = ET.SubElement(ET.SubElement(edge, f'{{{GRAPHML}}}data', {'key': 'eg'}),
                             f'{{{YFILES}}}PolyLineEdge')
        route = routes.get((str(left), str(right)), [])
        attrs = {'sx': '0.0', 'sy': '0.0', 'tx': '0.0', 'ty': '0.0'}
        if route:
            sx, sy, _, _ = positions[str(left)]
            tx, ty, _, _ = positions[str(right)]
            attrs = {'sx': str(route[0][0]-sx), 'sy': str(sy-route[0][1]),
                     'tx': str(route[-1][0]-tx), 'ty': str(ty-route[-1][1])}
        path_element = ET.SubElement(poly, f'{{{YFILES}}}Path', attrs)
        for x, y in route[1:-1]:
            ET.SubElement(path_element, f'{{{YFILES}}}Point', {'x': str(x), 'y': str(height-y)})
        ET.SubElement(poly, f'{{{YFILES}}}LineStyle', {'color': '#555555', 'type': 'line', 'width': '1.0'})
        ET.SubElement(poly, f'{{{YFILES}}}Arrows', {'source': 'none', 'target': 'standard'})
        ET.SubElement(poly, f'{{{YFILES}}}BendStyle', {'smoothed': 'false'})
    ET.indent(root)
    ET.ElementTree(root).write(path, encoding='utf-8', xml_declaration=True)


def selected_logs(source: Path, picked: dict, tw_root: Path, limit: int) -> list[dict]:
    """目标：抽取支持所选 hacl 的真实原始行；输入源 Path/事实 dict/项目 Path/int；输出最多 limit 条 dict。"""
    from ait.facts import normalize_header
    flows = {fact[1]: fact for fact in picked if fact[0] == 'hacl'}
    rows = {}
    # 先保留每条所选通信的原始证据，再补充同一通信关系的其他日志。
    for fact in flows.values():
        evidence = picked[fact]['evidence']
        rows[evidence['raw_ref'], int(evidence['line'])] = {'fact': literal(fact), 'event': evidence}
    uri = (source / 'experiment/prepared/evidence.sqlite').resolve().as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        for raw_ref, number, payload in db.execute(
                "SELECT source,line,payload FROM events WHERE kind='flow' ORDER BY ts,source,line"):
            if len(rows) >= limit:
                break
            event = json.loads(payload)
            key = (event.get('logical_src'), event.get('logical_dst'), event.get('protocol'), str(event.get('dst_port')))
            # payload 中的主机可能尚未编码，使用事实自己的原始证据比较。
            for fact in flows.values():
                ev = picked[fact]['evidence']
                expected = (ev['logical_src'], ev['logical_dst'], ev['protocol'], str(ev['dst_port']))
                if key == expected:
                    rows.setdefault((raw_ref, int(number)), {'fact': literal(fact), 'event': event})
    wanted = {}
    for (raw_ref, number), row in rows.items():
        wanted.setdefault(raw_ref, {})[number] = row
    result = []
    for ref, lines in sorted(wanted.items()):
        raw = (tw_root / ref).resolve()
        if not raw.is_relative_to((tw_root / 'data/ait/raw').resolve()):
            raise ValueError(f'日志证据路径越界：{ref}')
        with raw.open(encoding='utf-8') as stream:
            fields = []
            for number, text in enumerate(stream, 1):
                if number == 1:
                    fields = [normalize_header(v) for v in next(csv.reader([text]))]
                if number in lines:
                    values = next(csv.reader([text]))
                    if len(values) != len(fields):
                        raise ValueError(f'原始CSV行列数不一致：{ref}:{number}')
                    event = lines[number]['event']
                    parsed = dict(zip(fields, values))
                    matches = (parsed.get('c_ip') == event['raw_src']
                               and parsed.get('s_ip') == event['raw_dst']
                               and int(parsed['c_port']) == int(event['src_port'])
                               and int(parsed['s_port']) == int(event['dst_port']))
                    if not matches:
                        raise ValueError(f'原始日志与冻结证据四元组不一致：{ref}:{number}')
                    result.append({'source': str(raw), 'line': number, 'fact': lines[number]['fact'],
                                   'normalized_event': event, 'raw_line': text.rstrip('\r\n'),
                                   'raw_log_fields_verified': True})
                if number >= max(lines):
                    break
    if len(result) != len(rows):
        raise ValueError('未读到部分原始证据行；不能把缺失日志标记为已核对。')
    return result


def validate_graph(network, traces: list, picked: dict, graphml: Path, logs: list[dict]) -> dict:
    """目标：核对导出和推导连接；输入图/list/dict/Path/list；输出检查 dict，不声称独立规则验真。"""
    import networkx as nx
    inputs = {literal(fact) for fact in picked}
    trace_set = {(tuple(sorted(t[0])), t[1], tuple(sorted(t[2]))) for t in traces}
    actual, failures = set(), []
    for node, data in network.nodes(data=True):
        if data['dtype'] == 'LEAF' and data['fact'] not in inputs:
            failures.append(f'无输入来源的 LEAF：{node}')
        elif data['dtype'] == 'AND':
            parents, children = list(network.predecessors(node)), list(network.successors(node))
            if not parents or not children:
                failures.append(f'缺前提或结论：{node}')
            actual.add((tuple(sorted(network.nodes[p]['fact'] for p in parents)), data['fact'],
                        tuple(sorted(network.nodes[c]['fact'] for c in children))))
        elif data['dtype'] == 'OR' and not network.in_degree(node):
            failures.append(f'没有推导来源的 OR：{node}')
    valid_edges = all((network.nodes[a]['dtype'] in {'LEAF', 'OR'} and network.nodes[b]['dtype'] == 'AND')
                      or (network.nodes[a]['dtype'] == 'AND' and network.nodes[b]['dtype'] == 'OR')
                      for a, b in network.edges())
    readback = nx.read_graphml(graphml)
    nodes_equal = {str(n): (d['fact'], d['dtype']) for n, d in network.nodes(data=True)} == {
        str(n): (d['fact'], d['dtype']) for n, d in readback.nodes(data=True)}
    edges_equal = {(str(a), str(b)) for a, b in network.edges()} == set(readback.edges())
    graph_facts = {d['fact'] for _, d in network.nodes(data=True) if d['dtype'] != 'AND'}
    checks = {'all_selected_inputs_used_in_graph': inputs <= graph_facts,
              'graph_matches_official_traces': actual == trace_set and not failures,
              'edge_types_valid': valid_edges, 'graphml_roundtrip_equal': nodes_equal and edges_equal,
              'every_selected_flow_has_raw_log': all(any(log['fact'] == literal(f) for log in logs)
                                                    for f in picked if f[0] == 'hacl'),
              'raw_log_fields_match_frozen_evidence': all(log['raw_log_fields_verified'] for log in logs),
              'all_exported_logs_refer_to_graph_facts': all(log['fact'] in graph_facts for log in logs)}
    if not all(checks.values()):
        raise ValueError(f'小图检查未通过：{checks}；{failures}')
    return checks


def main() -> None:
    """目标：从用户终端执行一次小图实验；输入命令行参数；输出 None/新 time1 文件夹。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=DEFAULT_PROJECT)
    parser.add_argument('--source-run', type=Path)
    parser.add_argument('--hosts', nargs='+', default=['attacker_0', 'webserver', 'cloud_share'],
                        help='允许的主机，第一项必须是已有攻击起点；默认共3台。')
    parser.add_argument('--max-hops', type=int, default=2)
    parser.add_argument('--logs', type=int, default=10)
    parser.add_argument('--direction', choices=['TB', 'LR'], default='TB')
    parser.add_argument('--output', type=Path, help='新结果目录，必须不存在；默认项目 AIT_time1/results/time1_<时间>。')
    parser.add_argument('--install-to-project', action='store_true',
                        help='只安装这个新脚本到项目后再启动；不复制旧结果、不覆盖已有不同源码。')
    args = parser.parse_args()
    project = args.project_root.resolve()
    tw_root = project / 'ThreatWeaver'
    if not (tw_root / 'ait/facts.py').is_file():
        parser.error(f'项目目录不正确：{project}')
    if args.install_to_project:
        target = tw_root / 'AIT_time1/Ait_time1_graph.py'
        content = Path(__file__).read_bytes()
        if target.exists() and target.read_bytes() != content:
            parser.error(f'目标已有不同源码，未覆盖：{target}')
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_bytes(content)
        print(f'新脚本位置：{target}', flush=True)
        rest = [v for v in sys.argv[1:] if v != '--install-to-project']
        os.execv(sys.executable, [sys.executable, '-B', '-u', str(target), *rest])
    if not 2 <= len(args.hosts) <= 4 or len(set(args.hosts)) != len(args.hosts):
        parser.error('--hosts 需要2～4个不重复主机，防止再次生成大图。')
    if not 1 <= args.max_hops < len(args.hosts) or args.logs < args.max_hops:
        parser.error('--max-hops 需为1～主机数减1；--logs 至少覆盖每一跳。')
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(tw_root))
    rules = tw_root / 'rules/interaction.yaml'
    if hashlib.sha256(rules.read_bytes()).hexdigest() != RULE_SHA256:
        raise ValueError('interaction.yaml 与已冻结原始规则不同，停止。')
    dot = project / '.tools/graphviz/bin/dot'
    executable = str(dot) if dot.is_file() else shutil.which('dot')
    if not executable:
        raise FileNotFoundError('找不到本机 Graphviz dot；未执行推理或创建结果目录。')
    source = find_run(tw_root, args.source_run)
    print(f'[1/4] 只读已有输入：{source}', flush=True)
    base, cves, mapping = load_inputs(source, args.hosts)
    picked, steps = select_chain(base, cves, mapping, args.hosts, args.max_hops)
    print(f'[2/4] 选择 {len(steps)} 跳、{len(picked)} 条完整前提；官方引擎单次推理', flush=True)
    network, traces = build_graph(picked, rules)
    print(f'[3/4] 抽取对应日志；生成 {len(network)} 节点/{network.number_of_edges()} 边的小图', flush=True)
    logs = selected_logs(source, picked, tw_root, args.logs)
    dot_source = make_dot(network, mapping, args.direction)
    plain = dot_output(executable, dot_source, 'plain').decode()
    svg, png = dot_output(executable, dot_source, 'svg'), dot_output(executable, dot_source, 'png')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    result_root = (tw_root / 'AIT_time1/results').resolve()
    output = (args.output or result_root / ('time1_' + stamp)).resolve()
    if not output.is_relative_to(result_root) or output == result_root:
        raise ValueError('结果必须保存到独立的 ThreatWeaver/AIT_time1/results 下的新子目录。')
    output.mkdir(parents=True, exist_ok=False)
    export_yed(network, mapping, plain, output / 'time1.graphml')
    checks = validate_graph(network, traces, picked, output / 'time1.graphml', logs)
    (output / 'time1.svg').write_bytes(svg)
    (output / 'time1.png').write_bytes(png)
    (output / 'selected_facts.P').write_text('\n'.join(literal(f)+'.' for f in sorted(picked))+'\n', encoding='utf-8')
    with (output / 'selected_evidence.jsonl').open('w', encoding='utf-8') as stream:
        for fact, evidence in sorted(picked.items()):
            stream.write(json.dumps({'fact': literal(fact), 'display_fact': display_fact(literal(fact), mapping),
                                     **evidence}, ensure_ascii=False)+'\n')
    fact_nodes = {d['fact']: str(n) for n, d in network.nodes(data=True) if d['dtype'] != 'AND'}
    with (output / 'selected_logs.jsonl').open('w', encoding='utf-8') as stream:
        for row in logs:
            stream.write(json.dumps({**row, 'graph_node_id': fact_nodes[row['fact']]}, ensure_ascii=False)+'\n')
    used_hosts = list(dict.fromkeys([steps[0]['source'], *[s['target'] for s in steps]]))
    used_atoms = {a for fact in picked for a in fact[1]}
    save_json(output / 'summary.json', {'status': 'passed_with_declared_scope', 'source_run': str(source),
              'snapshot': 'time1_offline_subset_not_original_W1', 'hosts': used_hosts, 'steps': steps,
              'input_facts': len(picked), 'log_rows': len(logs), 'nodes': len(network),
              'edges': network.number_of_edges(), 'types': dict(Counter(d['dtype'] for _,d in network.nodes(data=True))),
              'checks': checks, 'traces': traces, 'rules_sha256': RULE_SHA256,
              'atom_mapping': {k: v for k, v in mapping.items() if k in used_atoms},
              'scope': ['仅为有意选择的小样本展示，不代表全数据覆盖率或论文性能',
                        '忽略时间顺序，配置/CVE作为离线快照；不是原W1',
                        'CVE沿用已有版本匹配及自动语义假设，没有补造漏洞、没有加入10%随机分配',
                        'execCode是规则推理结论，不是已发生漏洞利用的检测结果',
                        '检查的是输入来源、图与官方推导一致及GraphML读回，不是独立引擎证明']})
    print(f'[4/4] 检查通过。实际主机：{", ".join(used_hosts)}；原始日志 {len(logs)} 条', flush=True)
    print(f'结果直接保存：{output}\nyEd打开：{output / "time1.graphml"}', flush=True)


if __name__ == '__main__':
    main()
