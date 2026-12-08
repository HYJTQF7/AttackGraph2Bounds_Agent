"""Graph drawing, kept separate from derivation.

The derivation engines (a2b/derivation/) only compute *which* facts and conclusions follow from a
fact set; nothing in them depends on how a graph is drawn.  This module renders a derived attack
graph (a networkx DiGraph with LEAF / AND / OR nodes, as produced by
a2b.derivation.mulval_xsb.decode_trace) to SVG with Graphviz.

Node types in a MulVAL attack graph:
  LEAF  an input fact (e.g. a firewall rule `hacl(...)` or a vulnerability `vulExists(...)`);
  AND   one application of a rule (all premises are needed);
  OR    a derived fact (any one rule application that concludes it is enough).
(Old location: MulVAL/generate_groundtruth.py:render_svg.)
"""
from __future__ import annotations

import json
import subprocess
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

import networkx as nx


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
