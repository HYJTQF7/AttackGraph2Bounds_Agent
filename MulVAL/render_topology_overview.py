"""Render a small, explicitly aggregated SVG from a complete attack GraphML.

No inferred facts are added or removed from the GraphML. Aggregation is only a
display operation; a path between aggregate groups is not a grounded attack path.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

import networkx as nx

from data_preprocessing.ait_evidence import collect_ait_evidence
from data_preprocessing.common import sha256

NS = '{http://graphml.graphdrawing.org/xmlns}'


def summarize_graphml(path: Path) -> tuple[nx.DiGraph, dict]:
    """目标：流式汇总完整图；输入GraphML Path；输出显示DiGraph及原图属性dict，内存不保留完整大图。"""
    names, mapping, counts, ground, attrs, meta, dependencies = {}, {}, Counter(), Counter(), {}, {}, Counter()
    graph_element, stack = None, []
    for event, element in ET.iterparse(path, events=('start', 'end')):
        tag = element.tag.removeprefix(NS)
        if event == 'start':
            stack.append(tag)
            if tag == 'graph':
                graph_element = element
            continue
        if tag == 'key':
            names[element.get('id')] = element.get('attr.name')
        elif tag == 'data' and len(stack) > 1 and stack[-2] == 'graph':
            meta[names[element.get('key')]] = element.text or ''
        elif tag == 'node':
            row = {names[d.get('key')]: d.text or '' for d in element.findall(NS + 'data')}
            kind = row['node_type']
            key = ('AND', row['rule_number']) if kind == 'AND' else (kind, row['predicate'], row['arity'])
            mapping[element.get('id')] = key
            counts[key] += 1
            ground[key] += row.get('is_ground', '').lower() == 'true'
            attrs[key] = row
            graph_element.clear()
        elif tag == 'edge':
            dependencies[(mapping[element.get('source')], mapping[element.get('target')])] += 1
            graph_element.clear()
        stack.pop()
    result = nx.DiGraph()
    for key, count in counts.items():
        row = attrs[key]
        label = (f"R{row['rule_number']}: {row['rule_description']}" if key[0] == 'AND'
                 else f"{key[0]} {row['predicate']}/{row['arity']}")
        label = '\n'.join(textwrap.wrap(label, width=32))
        label += f'\n{count:,} original nodes'
        if key[0] == 'OR':
            label += f'\n{ground[key]:,} ground'
        result.add_node('|'.join(key), node_type=key[0], label=label, original_count=count)
    for (src, dst), count in dependencies.items():
        result.add_edge('|'.join(src), '|'.join(dst), original_count=count)
    result.graph['original_nodes'] = sum(counts.values())
    result.graph['original_edges'] = sum(dependencies.values())
    expected = json.loads(meta['derived_fact_counts_json'])
    for predicate, values in expected.items():
        actual = sum(ground[k] for k in ground if k[0] == 'OR' and k[1] == predicate)
        if actual != values['derived_ground_facts']:
            raise ValueError('GraphML counts disagree with actual nodes: ' + predicate)
    return result, meta


def render_overview(source: Path, destination: Path) -> dict:
    """目标：绘制带真实数量的聚合逻辑概览；输入完整GraphML/SVG Path；输出原图计数dict，不改推理图。"""
    graph, meta = summarize_graphml(source)
    counts = json.loads(meta['derived_fact_counts_json'])
    lines = [f"AIT topology {meta['topology_interval_id']} | {meta['interval_start']} to {meta['interval_end']}",
             f"DISPLAY OVERVIEW: grouped by fact signature and rule. Complete GraphML: {graph.graph['original_nodes']:,} nodes / {graph.graph['original_edges']:,} edges.",
             'Counts: unique fully ground OR facts; aggregate paths are not grounded attack paths.']
    lines += [' | '.join(f"{p} = {v['derived_ground_facts']:,}" for p, v in list(counts.items())[i:i + 3]) for i in range(0, len(counts), 3)]
    lines += [f"Target: {meta['min_per_type']} per type; met: {meta['minimum_met']}. Edge labels count original dependency edges."]
    quote = lambda value: json.dumps(str(value))
    dot = ['digraph G {', 'graph [rankdir=TB,ranksep=0.6,nodesep=0.3,labelloc=t,bgcolor="white",fontname="DejaVu Sans",label=' + quote('\n'.join(lines)) + '];',
           'node [fontname="DejaVu Sans",fontsize=11,style=filled];', 'edge [fontname="DejaVu Sans",fontsize=9,color="#738397"];']
    for nid, node in graph.nodes(data=True):
        shape, color = {'AND': ('diamond', '#e1f3df'), 'OR': ('ellipse', '#ffe4df'), 'LEAF': ('box', '#e8f2ff')}[node['node_type']]
        dot.append(f'{quote(nid)} [label={quote(node["label"])},shape={shape},fillcolor="{color}"];')
    for src, dst, edge in graph.edges(data=True):
        dot.append(f'{quote(src)} -> {quote(dst)} [label={quote(format(edge["original_count"], ","))}];')
    dot.append('}')
    with tempfile.TemporaryDirectory(prefix='ait-overview-') as folder:
        target = Path(folder) / 'overview.svg'
        subprocess.run([str(PROJECT / '.tools/graphviz/bin/dot'), '-Tsvg', '-o', str(target)],
                       input='\n'.join(dot), text=True, check=True, timeout=120, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        groups = ET.parse(target).findall('.//{http://www.w3.org/2000/svg}g')
        if sum(g.get('class') == 'node' for g in groups) != graph.number_of_nodes():
            raise ValueError('Overview SVG lost an aggregate node')
        if sum(g.get('class') == 'edge' for g in groups) != graph.number_of_edges():
            raise ValueError('Overview SVG lost an aggregate dependency')
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(target, destination)
    return {'original_nodes': graph.graph['original_nodes'], 'original_edges': graph.graph['original_edges'],
            'display_groups': graph.number_of_nodes(), 'display_dependencies': graph.number_of_edges(),
            'derived_counts': {p: v['derived_ground_facts'] for p, v in counts.items()}}


def verify_sources(meta: dict, *, check_generation_code: bool = True) -> None:
    """目标：验收生成时引用的输入；输入图属性dict；输出None，内容变化时报错。"""
    expected = json.loads(meta['source_sha256_json'])
    flow = json.loads(meta['flow_audit_json'])
    expected.update({p: r['sha256'] for p, r in flow['sources'].items()})
    expected.update(flow['network_configuration_sha256'])
    expected.update(json.loads(meta['network_log_audit_json'])['source_sha256'])
    for source, digest in expected.items():
        if not check_generation_code and Path(source).suffix == '.py':
            continue  # Re-rendering retains the historical generation-code hashes.
        if sha256(PROJECT / source) != digest:
            raise ValueError('Generation input changed: ' + source)
    if collect_ait_evidence(PROJECT)['sha256'] != meta['raw_evidence_sha256']:
        raise ValueError('Original evidence changed')


def append_graph_metadata(path: Path, additions: dict) -> None:
    """目标：流式补充正式导出属性；输入GraphML Path及新属性dict；输出None，不重建或改动节点/边。"""
    with path.open('r', encoding='utf-8') as source:
        header = ''
        while '<graph ' not in header:
            block = source.read(65536)
            if not block:
                raise ValueError('Missing GraphML graph element')
            header += block
        existing = dict(re.findall(r'<key\s+id="([^"]+)"[^>]*attr.name="([^"]+)"', header))
        if any(name in existing.values() for name in additions):
            raise ValueError('Refusing to append a duplicate graph metadata name')
        keys, data = [], []
        index = 0
        for name, value in additions.items():
            while 'export_meta_' + str(index) in existing:
                index += 1
            key = 'export_meta_' + str(index)
            index += 1
            keys.append(f'<key id="{key}" for="graph" attr.name="{name}" attr.type="string"/>')
            data.append(f'<data key="{key}">{escape(str(value))}</data>')
        header = header.replace('<graph ', '\n'.join(keys) + '\n<graph ', 1)
        temporary = path.with_name(path.name + '.writing')
        with temporary.open('w', encoding='utf-8') as target:
            tail = header
            while block := source.read(1048576):
                target.write(tail[:-128] if len(tail) > 128 else '')
                tail = (tail[-128:] if len(tail) > 128 else tail) + block
            if '</graph>' not in tail:
                raise ValueError('Missing GraphML closing graph element')
            target.write(tail.replace('</graph>', '\n'.join(data) + '\n</graph>', 1))
    temporary.replace(path)


def main() -> None:
    """目标：重绘已完成GraphML或恢复中断导出；输入CLI；输出同名SVG及统计，不重新推理。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('graphml', type=Path)
    parser.add_argument('--recover-export', action='store_true', help='Save a completed temporary GraphML to the formal project output before rendering')
    parser.add_argument('--allow-code-update', action='store_true', help='Verify unchanged data/rules while retaining historical generator-code hashes')
    args = parser.parse_args()
    source = args.graphml.resolve()
    if args.recover_export:
        target = PROJECT / 'data/derived_facts_check/graphml' / source.name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        source = target
        print('Completed GraphML saved: ' + str(source), flush=True)
    graph, meta = summarize_graphml(source)
    del graph
    verify_sources(meta, check_generation_code=not args.allow_code_update)
    destination = PROJECT / 'data/derived_facts_check/svg' / (source.stem + '.svg')
    print(json.dumps(render_overview(source, destination), indent=2), flush=True)
    print('SVG: ' + str(destination), flush=True)


if __name__ == '__main__':
    main()
