"""攻击图的稳定编号、相邻快照差异和 yEd/Graphviz 导出；不执行实验。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import textwrap
import xml.etree.ElementTree as ET

import networkx as nx


G = 'http://graphml.graphdrawing.org/xmlns'
Y = 'http://www.yworks.com/xml/graphml'
NORMAL_FILL = {'LEAF': '#E6E6E6', 'AND': '#E6E6E6', 'OR': '#E6E6E6'}
SHAPES = {'LEAF': 'box', 'AND': 'ellipse', 'OR': 'diamond'}
LEGEND = 'Green: added node | Red: added edge | Purple: type changed | Gray: existing/initial'


def stable_graph(original: nx.DiGraph) -> nx.DiGraph:
    """目标：用语义编号代替引擎计数；输入 DiGraph；输出新 DiGraph，保持事实和连线不变。"""
    result, identifiers = nx.DiGraph(), {}
    for node, data in original.nodes(data=True):
        if data['dtype'] == 'AND':
            identity = ['rule', data['fact'],
                        sorted(original.nodes[p]['fact'] for p in original.predecessors(node)),
                        sorted(original.nodes[c]['fact'] for c in original.successors(node))]
        else:
            # 事实从 LEAF 变为 OR 时保留身份，另行标记类型变化。
            identity = ['fact', data['fact']]
        identifier = 'n_' + hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
        if identifier in result:
            raise ValueError('同一语义节点重复；请检查推导是否去重。')
        identifiers[node] = identifier
        result.add_node(identifier, fact=data['fact'], dtype=data['dtype'])
    result.add_edges_from((identifiers[a], identifiers[b]) for a, b in original.edges())
    return result


def graph_delta(previous: nx.DiGraph | None, current: nx.DiGraph) -> dict:
    """目标：只与上一窗比较；输入旧图/None、新图；输出新增/变化/消失节点边的 JSON 兼容 dict。"""
    before_nodes = set(previous) if previous is not None else set()
    before_edges = set(previous.edges()) if previous is not None else set()
    after_nodes, after_edges = set(current), set(current.edges())
    changed = [n for n in before_nodes & after_nodes
               if (previous.nodes[n]['fact'], previous.nodes[n]['dtype']) !=
                  (current.nodes[n]['fact'], current.nodes[n]['dtype'])]
    return {'comparison': 'previous_window' if previous is not None else 'initial_no_previous_window',
            'new_nodes': sorted(after_nodes - before_nodes),
            'new_edges': sorted(after_edges - before_edges), 'changed_nodes': sorted(changed),
            'removed_nodes': sorted(before_nodes - after_nodes),
            'removed_edges': sorted(before_edges - after_edges)}


def display_fact(text: str, mapping: dict[str, str]) -> str:
    """目标：把编码还原为可读主机/用户/CVE；输入 str、映射 dict；输出展示 str，不修改推理值。"""
    if '(' not in text or not text.endswith(')'):
        return text
    name, values = text[:-1].split('(', 1)
    return name + '(' + ','.join(mapping.get(v, v) for v in values.split(',')) + ')'


def mark_changes(network: nx.DiGraph, delta: dict, mapping: dict[str, str]) -> nx.DiGraph:
    """目标：添加当前窗展示属性；输入图/dict/dict；输出图副本，新增颜色不会延续到下一窗。"""
    view = network.copy()
    initial = delta['comparison'] == 'initial_no_previous_window'
    new_nodes, changed_nodes = set(delta['new_nodes']), set(delta['changed_nodes'])
    new_edges = {tuple(e) for e in delta['new_edges']}
    for number, node in enumerate(sorted(view), 1):
        data = view.nodes[node]
        change = 'initial' if initial else ('new' if node in new_nodes else
                  'changed' if node in changed_nodes else 'existing')
        data.update(change=change, display_fact=display_fact(data['fact'], mapping),
                    display_id=str(data.get('display_id', number)))
    for a, b, data in view.edges(data=True):
        data['change'] = 'initial' if initial else ('new' if (a, b) in new_edges else 'existing')
    return view


def node_style(data: dict) -> tuple[str, str, str]:
    """目标：颜色表达增量，文字只显示编号::事实或规则；输入属性 dict；输出颜色/边框/标签 tuple[str,str,str]。"""
    change, dtype = data['change'], data['dtype']
    fill = NORMAL_FILL[dtype]
    border = '#555555'
    if change == 'new':
        fill, border = '#D7F5D2', '#238636'
    elif change == 'changed':
        fill, border = '#E6D9FF', '#7E3FB2'
    text = data['display_id'] + '::' + data['display_fact']
    label = '\n'.join(textwrap.wrap(text, width=56, break_long_words=False, break_on_hyphens=False))
    return fill, border, label


def edge_label(view: nx.DiGraph, source: str, target: str) -> str:
    """目标：在前提到规则的边标and、规则到结论标or；输入 DiGraph/两个ID str；输出 str。"""
    if view.nodes[target]['dtype'] == 'AND':
        return 'and'
    if view.nodes[source]['dtype'] == 'AND' and view.nodes[target]['dtype'] == 'OR':
        return 'or'
    return ''


def dot_source(view: nx.DiGraph, title: str, direction: str) -> str:
    """目标：建立无顶部文字的分层布局；输入 DiGraph、元数据标题 str、方向 str；输出 DOT str。"""
    lines = ['digraph AttackGraph {', f'rankdir={direction};',
             'graph [nodesep=0.22, ranksep=0.45, pad=0.25, bgcolor="white", label=""];',
             'node [fontname="DejaVu Sans", fontsize=9, style=filled, margin="0.10,0.07"];',
             'edge [arrowsize=0.65, fontname="DejaVu Sans", fontsize=9];']
    for node, data in sorted(view.nodes(data=True)):
        fill, border, label = node_style(data)
        width = '2' if data['change'] in {'new', 'changed'} else '1'
        lines.append(f'{json.dumps(node)} [label={json.dumps(label)}, '
                     f'shape={SHAPES[data["dtype"]]}, fillcolor="{fill}", color="{border}", penwidth={width}];')
    for a, b, data in sorted(view.edges(data=True)):
        color, width = ('#D32F2F', '2.4') if data['change'] == 'new' else ('#999999', '1')
        lines.append(f'{json.dumps(a)} -> {json.dumps(b)} [color="{color}", penwidth={width}, '
                     f'label={json.dumps(edge_label(view, a, b))}];')
    return '\n'.join(lines + ['}'])


def call_dot(executable: str, source: str, kind: str) -> bytes:
    """目标：调用现有 Graphviz；输入三个 str；输出 bytes；不安装软件，失败抛异常。"""
    command = [executable, '-T' + kind]
    if kind == 'png':
        # PNG 是总览；限制像素尺寸，完整细节使用 SVG/yEd 放大。
        command.extend(['-Gsize=20,16', '-Gdpi=120'])
    done = subprocess.run(command, input=source.encode(), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=60)
    if done.returncode:
        raise RuntimeError(done.stderr.decode(errors='replace'))
    return done.stdout


def write_yed(view: nx.DiGraph, plain: str, path: Path, title: str) -> None:
    """目标：写入标签、形状、坐标和颜色；输入 DiGraph/plain str/Path/标题 str；输出 None/GraphML。"""
    ET.register_namespace('', G)
    ET.register_namespace('y', Y)
    root = ET.Element(f'{{{G}}}graphml')
    for name in ('fact', 'dtype', 'display_fact', 'display_id', 'change'):
        ET.SubElement(root, f'{{{G}}}key', {'id': 'n_' + name, 'for': 'node',
                      'attr.name': name, 'attr.type': 'string'})
    ET.SubElement(root, f'{{{G}}}key', {'id': 'e_change', 'for': 'edge',
                  'attr.name': 'change', 'attr.type': 'string'})
    ET.SubElement(root, f'{{{G}}}key', {'id': 'e_logic', 'for': 'edge',
                  'attr.name': 'logic', 'attr.type': 'string'})
    for name in ('title', 'legend'):
        ET.SubElement(root, f'{{{G}}}key', {'id': 'g_' + name, 'for': 'graph',
                      'attr.name': name, 'attr.type': 'string'})
    ET.SubElement(root, f'{{{G}}}key', {'id': 'ng', 'for': 'node', 'yfiles.type': 'nodegraphics'})
    ET.SubElement(root, f'{{{G}}}key', {'id': 'eg', 'for': 'edge', 'yfiles.type': 'edgegraphics'})
    graph = ET.SubElement(root, f'{{{G}}}graph', {'id': 'AttackGraph', 'edgedefault': 'directed'})
    for key, value in [('g_title', title), ('g_legend', LEGEND)]:
        ET.SubElement(graph, f'{{{G}}}data', {'key': key}).text = value
    positions, routes, height = {}, {}, 0.0
    # 仅转换坐标单位和上下方向，不对节点或边进行筛选。
    for line in plain.splitlines():
        t = shlex.split(line)
        if not t:
            continue
        if t[0] == 'graph':
            height = float(t[3]) * 72
        elif t[0] == 'node':
            positions[t[1]] = tuple(float(v)*72 for v in t[2:6])
        elif t[0] == 'edge':
            routes[t[1], t[2]] = [(float(t[4+2*i])*72, float(t[5+2*i])*72) for i in range(int(t[3]))]
    for node, data in sorted(view.nodes(data=True)):
        item = ET.SubElement(graph, f'{{{G}}}node', {'id': node})
        for name in ('fact', 'dtype', 'display_fact', 'display_id', 'change'):
            ET.SubElement(item, f'{{{G}}}data', {'key': 'n_' + name}).text = data[name]
        shape = ET.SubElement(ET.SubElement(item, f'{{{G}}}data', {'key': 'ng'}), f'{{{Y}}}ShapeNode')
        x, y, w, h = positions[node]
        ET.SubElement(shape, f'{{{Y}}}Geometry', {'x': str(x-w/2), 'y': str(height-y-h/2),
                      'width': str(w), 'height': str(h)})
        fill, border, label = node_style(data)
        ET.SubElement(shape, f'{{{Y}}}Fill', {'color': fill, 'transparent': 'false'})
        ET.SubElement(shape, f'{{{Y}}}BorderStyle', {'color': border, 'type': 'line',
                      'width': '2.0' if data['change'] in {'new', 'changed'} else '1.0'})
        ET.SubElement(shape, f'{{{Y}}}NodeLabel', {'alignment': 'center', 'fontSize': '9',
                      'fontFamily': 'Dialog', 'modelName': 'internal', 'modelPosition': 'c',
                      'autoSizePolicy': 'content', 'visible': 'true'}).text = label
        ET.SubElement(shape, f'{{{Y}}}Shape', {'type': {'LEAF': 'rectangle',
                      'AND': 'ellipse', 'OR': 'diamond'}[data['dtype']]})
    for index, (a, b, data) in enumerate(sorted(view.edges(data=True))):
        item = ET.SubElement(graph, f'{{{G}}}edge', {'id': f'e{index}', 'source': a, 'target': b})
        ET.SubElement(item, f'{{{G}}}data', {'key': 'e_change'}).text = data['change']
        logic = edge_label(view, a, b)
        ET.SubElement(item, f'{{{G}}}data', {'key': 'e_logic'}).text = logic
        poly = ET.SubElement(ET.SubElement(item, f'{{{G}}}data', {'key': 'eg'}), f'{{{Y}}}PolyLineEdge')
        route = routes.get((a, b), [])
        offsets = {'sx': '0', 'sy': '0', 'tx': '0', 'ty': '0'}
        if route:
            sx, sy, _, _ = positions[a]
            tx, ty, _, _ = positions[b]
            offsets = {'sx': str(route[0][0]-sx), 'sy': str(sy-route[0][1]),
                       'tx': str(route[-1][0]-tx), 'ty': str(ty-route[-1][1])}
        path_element = ET.SubElement(poly, f'{{{Y}}}Path', offsets)
        for x, y in route[1:-1]:
            ET.SubElement(path_element, f'{{{Y}}}Point', {'x': str(x), 'y': str(height-y)})
        color, width = ('#D32F2F', '2.4') if data['change'] == 'new' else ('#999999', '1.0')
        ET.SubElement(poly, f'{{{Y}}}LineStyle', {'color': color, 'type': 'line', 'width': width})
        ET.SubElement(poly, f'{{{Y}}}Arrows', {'source': 'none', 'target': 'standard'})
        ET.SubElement(poly, f'{{{Y}}}EdgeLabel', {'fontFamily': 'Dialog', 'fontSize': '9',
                      'textColor': '#333333', 'visible': 'true'}).text = logic
        ET.SubElement(poly, f'{{{Y}}}BendStyle', {'smoothed': 'false'})
    ET.indent(root)
    ET.ElementTree(root).write(path, encoding='utf-8', xml_declaration=True)


def export_snapshot(network: nx.DiGraph, delta: dict, mapping: dict, output: Path,
                    executable: str, title: str, direction: str) -> None:
    """目标：保存当前累计图的三种格式并读回核对；输入图/dict/dict/Path/三个str；输出 None。"""
    view = mark_changes(network, delta, mapping)
    source = dot_source(view, title, direction)
    plain = call_dot(executable, source, 'plain').decode()
    write_yed(view, plain, output / 'attack_graph.graphml', title)
    recovered = nx.read_graphml(output / 'attack_graph.graphml')
    expected_nodes = {n: (d['fact'], d['dtype'], d['change']) for n,d in view.nodes(data=True)}
    read_nodes = {n: (d['fact'], d['dtype'], d['change']) for n,d in recovered.nodes(data=True)}
    expected_edges = {(a,b,d['change']) for a,b,d in view.edges(data=True)}
    read_edges = {(a,b,d['change']) for a,b,d in recovered.edges(data=True)}
    if expected_nodes != read_nodes or expected_edges != read_edges:
        raise ValueError('GraphML读回与当前窗口图不一致。')
    (output / 'attack_graph.svg').write_bytes(call_dot(executable, source, 'svg'))
    (output / 'attack_graph.png').write_bytes(call_dot(executable, source, 'png'))
