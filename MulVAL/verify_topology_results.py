"""Requery execCode from an already generated graph's original primitive evidence.

Useful for verifying or finishing existing exports without repeating the full
NetFlow scan or the large netAccess trace. Only the same GraphML/SVG are replaced.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import shutil

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

import networkx as nx

from data_preprocessing.common import sha256
from MulVAL.generate_groundtruth import infer
from MulVAL.generate_topology_graphs import retain_proven_conclusions
from MulVAL.render_topology_overview import render_overview, verify_sources


def verify_graph(path: Path) -> dict:
    """目标：直接查询并清理额外execCode trace结论；输入GraphML Path；输出审计dict，同名图原子替换。"""
    print('Read complete graph: ' + path.name, flush=True)
    graph = nx.read_graphml(path)
    verify_sources(graph.graph, check_generation_code=False)
    primitive = {d['engine_term'] for _, d in graph.nodes(data=True) if d['node_type'] == 'LEAF'}
    expected = {d['engine_term'] for _, d in graph.nodes(data=True) if d['node_type'] == 'OR' and d['predicate'] == 'execCode'}
    queries = 'gt_query(execCode(_,_)).\n' + '\n'.join('gt_query(' + t + ').' for t in sorted(expected))
    print('Direct original-rule checks: ' + str(len(expected)) + ' execCode conclusions', flush=True)
    result = infer('\n'.join(t + '.' for t in sorted(primitive)), queries, timeout=120)
    actual = set(result['answers'])
    if actual - expected:
        raise ValueError('Requery found execCode conclusions absent from the graph')
    previous_validation = graph.graph.get('ground_answer_validation_json')
    audit = retain_proven_conclusions(graph, result['answers'], predicates={'execCode'})
    if previous_validation and 'initial_ground_answer_validation_json' not in graph.graph:
        graph.graph['initial_ground_answer_validation_json'] = previous_validation
    counts = json.loads(graph.graph['derived_fact_counts_json'])
    counts['execCode']['derived_ground_facts'] = len(actual)
    counts['execCode']['ground_answers'] = len(actual)
    graph.graph['derived_fact_counts_json'] = json.dumps(counts)
    values = {p: r['derived_ground_facts'] for p, r in counts.items()}
    graph.graph['dataset_union_counts_json'] = json.dumps(values)
    graph.graph['export_original_nodes'] = str(graph.number_of_nodes())
    graph.graph['export_original_edges'] = str(graph.number_of_edges())
    graph.graph['render_title'] = (f"AIT topology {graph.graph['topology_interval_id']} | "
        f"{graph.graph['interval_start']} to {graph.graph['interval_end']}\n"
        + ' | '.join(f'{p}: {n}' for p, n in values.items()) + '\n'
        + f'{graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges; original-rule answer validation applied.')
    graph.graph['post_export_verifier'] = 'MulVAL/verify_topology_results.py'
    graph.graph['post_export_verifier_sha256'] = sha256(Path(__file__))
    graph.graph['post_export_verification_scope'] = 'explicit original-rule execCode requery from graph primitive evidence; other classes retain original query counts and native conversion checks'
    print(json.dumps({'verification': audit, 'derived_counts': values, 'nodes': graph.number_of_nodes(),
                      'edges': graph.number_of_edges()}, ensure_ascii=False), flush=True)
    with tempfile.TemporaryDirectory(prefix='ait-verified-export-') as folder:
        temporary = Path(folder) / path.name
        nx.write_graphml(graph, temporary, infer_numeric_types=True)
        del graph
        svg = Path(folder) / (path.stem + '.svg')
        render_overview(temporary, svg)  # Stream-checks every displayed count against the full graph.
        shutil.copyfile(temporary, path)
        shutil.copyfile(svg, PROJECT / 'data/derived_facts_check/svg' / svg.name)
    return audit


def main() -> None:
    """目标：验证本目录已有拓扑图；输入CLI无参数；输出终端审计，仅替换原两类图文件。"""
    for path in sorted((PROJECT / 'data/derived_facts_check/graphml').glob('topology_*.graphml')):
        verify_graph(path)


if __name__ == '__main__':
    main()
