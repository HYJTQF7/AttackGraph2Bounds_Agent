"""B：共享基础事实，只把审核或声明候选漏洞作为增量；逐阶段核对官方冷启动。"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

import networkx as nx
from threat_weaver import analyze, graph
from tqdm import tqdm

from ait.engine import export_graph
from ait.facts import atom, utc
from ait.inventory import save_csv, save_json
from tw_common import canonical_graph, literal, trace_key
from .common import RULES, compare_sets, digest, load_facts, read_json, run_engine
from .contracts import Fact
from .validation import graph_support


def replay_condition(database: Path, overlay: list[Fact], output: Path, config: dict) -> dict:
    """目标：按真实新增事实更新并逐阶段比对；输入共享库/增量/输出/配置；输出摘要 dict。"""
    output.mkdir(parents=True, exist_ok=False)
    checksum, rows = digest(database), load_facts(database)
    mapping = read_json(database.parent / 'atom_mapping.json')
    inputs = {r[0]: (r[3], (r[1], tuple(json.loads(r[2]))), json.loads(r[4])) for r in rows}
    base_literals = set(inputs)
    for fact in overlay:
        fact.validate()
        value = fact.predicate, tuple(atom(a, mapping) for a in fact.arguments)
        if literal(value) in inputs:
            raise ValueError('CVE 增量与基础事实重复，停止配对实验')
        inputs[literal(value)] = (fact.timestamp_us, value, fact.evidence)
    ordered = sorted(inputs.items(), key=lambda item: (item[1][0], item[0]))
    width = config['window_hours'] * 3_600_000_000
    origin, maximum = ordered[0][1][0], ordered[-1][1][0]
    windows = (maximum - origin) // width + 1
    engine, viewer, seen = analyze.LogicalAGAnalyzer(yaml_path=str(RULES)), graph.MulVALGraph(), set()
    prefix, metrics, prior_nodes, prior_edges = [], [], set(), set()
    (output / 'facts').mkdir()
    with (output / 'traces.jsonl').open('w', encoding='utf-8') as trace_file:
        with tqdm(total=windows, desc=f'B {output.name} 阶段', unit='phase', file=sys.stdout) as outer:
            for index in range(windows):
                phase = f'P{index + 1}'
                start, end = origin + index * width, origin + (index + 1) * width
                batch = [(text, record) for text, record in ordered if start <= record[0] < end]
                core, graph_seconds = 0.0, 0.0
                for text, (ts, fact, evidence) in tqdm(batch, desc=f'{phase} 新事实', unit='fact', leave=False, file=sys.stdout):
                    prefix.append(fact)
                    began = perf_counter()
                    emitted = engine.update(*fact)
                    core += perf_counter() - began
                    began = perf_counter()
                    for trace in emitted:
                        key = trace_key(trace)
                        if key not in seen:
                            seen.add(key)
                            viewer.insert(trace)
                            trace_file.write(json.dumps({'phase': phase, 'conditions': trace[0], 'rule': trace[1], 'conclusions': trace[2]}, ensure_ascii=False) + '\n')
                    graph_seconds += perf_counter() - began
                # 每个累计前缀冷启动；两种工作负载的耗时不作公平算法速度比。
                began = perf_counter()
                cold, cold_view, cold_traces = run_engine(prefix, cold=True)
                cold_seconds = perf_counter() - began
                semantic = canonical_graph(viewer.graph)
                cold_semantic = canonical_graph(cold_view.graph)
                known = set(engine.id2prop.values())
                comparison = {'facts': compare_sets(known, set(cold.id2prop.values())), 'traces': compare_sets(seen, cold_traces),
                              'nodes': compare_sets(set(semantic['nodes']), set(cold_semantic['nodes'])),
                              'edges': compare_sets({tuple(e) for e in semantic['edges']}, {tuple(e) for e in cold_semantic['edges']}),
                              'graph_support': graph_support(viewer.graph, seen)}
                passed = all(comparison[k]['match'] for k in ('facts','traces','nodes','edges')) and comparison['graph_support']['passed']
                save_json(output / 'checks' / f'{phase}.json', comparison)
                nodes, edges = set(semantic['nodes']), {tuple(e) for e in semantic['edges']}
                derived = known - set(prefix)
                stats = Counter(p for p, _ in derived)
                row = {'phase': phase, 'begin_utc': utc(start), 'end_utc_exclusive': utc(end),
                       'new_input_facts': len(batch), 'cumulative_input_facts': len(prefix), 'derived_facts': len(derived),
                       'nodes': len(nodes), 'edges': len(edges), 'new_nodes': len(nodes - prior_nodes), 'new_edges': len(edges - prior_edges),
                       'update_seconds': core, 'graph_seconds': graph_seconds, 'cold_wall_seconds': cold_seconds, 'passed': passed,
                       **{p: stats[p] for p in ('netAccess','execCode','accessFile','dos','maliciousInput')}}
                metrics.append(row)
                save_csv(output / 'phase_metrics.csv', metrics, list(row))
                (output / 'facts' / f'{phase}_delta.P').write_text('\n'.join(text + '.' for text, _ in batch) + '\n', encoding='utf-8')
                export_graph(viewer, engine, set(prefix), output / 'graphs' / phase, config['render_max_nodes'],
                             detailed_output=bool(config.get('detailed_output')), save_known=False)
                trace_file.flush()
                prior_nodes, prior_edges = nodes, edges
                outer.update()
                tqdm.write(f'{output.name} {phase}: 输入 {len(prefix)}；图 {len(nodes)}/{len(edges)}；校验 {passed}', file=sys.stdout)
    (output / 'facts/all_input.P').write_text('\n'.join(sorted(text + '.' for text in inputs)) + '\n', encoding='utf-8')
    save_json(output / 'known_facts.json', sorted(known))
    if config.get('detailed_output'):
        save_json(output / 'canonical_graph.json', canonical_graph(viewer.graph))
    exported = []
    for path in sorted((output / 'facts').glob('P*_delta.P')):
        exported.extend(s.strip() for s in path.read_text().splitlines() if s.strip())
    union_ok = len(exported) == len(set(exported)) == len(inputs) and set(exported) == {text + '.' for text in inputs}
    last_graph = output / 'graphs' / f'P{windows}' / 'attack_graph.graphml'
    readback_ok = canonical_graph(nx.read_graphml(last_graph)) == canonical_graph(viewer.graph)
    summary = {'status': 'passed' if all(m['passed'] for m in metrics) and union_ok and readback_ok and checksum == digest(database) else 'failed',
               'input_facts': len(inputs), 'base_facts': len(base_literals), 'overlay_facts': len(overlay),
               'database_sha256': checksum, 'database_unchanged': checksum == digest(database),
               'delta_union_equals_total': union_ok, 'graphml_readback': readback_ok,
               'known_facts': len(known), 'derived_by_type': dict(Counter(p for p, _ in known - set(prefix))),
               'graph_nodes': len(viewer.graph), 'graph_edges': viewer.graph.number_of_edges(), 'phases': windows,
               'timing_scope': 'A/B 正确性检查中的单次观测，不是阶段D重复性能实验。',
               'last_graph': str(last_graph.relative_to(output)), 'all_input_literals': len(inputs)}
    save_json(output / 'summary.json', summary)
    return summary


def compare_conditions(no_cve: Path, candidate: Path, overlay: list[Fact], output: Path, config: dict, database: Path) -> dict:
    """目标：核对两条件只差漏洞输入；输入两结果目录/增量/输出/配置；输出比较 dict。"""
    output.mkdir(parents=True, exist_ok=True)
    mapping = read_json(database.parent / 'atom_mapping.json')
    left_input = set((no_cve / 'facts/all_input.P').read_text().splitlines()) - {''}
    right_input = set((candidate / 'facts/all_input.P').read_text().splitlines()) - {''}
    left_known = {(p, tuple(args)) for p, args in read_json(no_cve / 'known_facts.json')}
    right_known = {(p, tuple(args)) for p, args in read_json(candidate / 'known_facts.json')}
    new_inputs = right_input - left_input
    only_cve = len(new_inputs) == len(overlay) and all(s.startswith('vulExists(') for s in new_inputs) and not left_input - right_input
    added = right_known - left_known
    save_json(output / 'condition_difference.json', {'only_vulExists_input_changed': only_cve,
              'input_only_without_cve': sorted(left_input - right_input), 'input_only_candidate': sorted(new_inputs),
              'new_known_facts': sorted(added), 'lost_known_facts': sorted(left_known - right_known),
              'new_derived_by_type': dict(Counter(p for p, _ in added if p != 'vulExists')),
              'meaning': '条件差异是声明版本/审核候选建模效果，不是攻击成功或漏洞确证。'})
    right_summary = read_json(candidate / 'summary.json')
    network = nx.read_graphml(candidate / right_summary['last_graph'])
    new_literals = {literal(f) for f in added}
    # 为人工查看只截取最多80个节点；规则节点必须连同全部条件/结论加入。
    selected = set()
    for node, data in network.nodes(data=True):
        if data.get('dtype') != 'AND':
            continue
        neighbors = {node, *network.predecessors(node), *network.successors(node)}
        if any(network.nodes[n].get('fact') in new_literals for n in neighbors) and len(selected | neighbors) <= 80:
            selected.update(neighbors)
    focus = network.subgraph(selected).copy()
    for node, data in focus.nodes(data=True):
        data['new_fact'] = data.get('fact') in new_literals
    nx.write_graphml(focus, output / 'cve_effect_subgraph.graphml')
    if len(focus):
        import graphviz
        drawing = graphviz.Digraph(graph_attr={'rankdir':'LR','label':'CVE candidate effect | cropped view; orange = new fact','labelloc':'t'})
        for node, data in focus.nodes(data=True):
            display = data['fact']
            if data['dtype'] != 'AND' and '(' in display:
                pred, tail = display.split('(', 1)
                display = pred + '(' + ', '.join(mapping.get(a, a) for a in tail[:-1].split(',')) + ')'
            drawing.node(str(node), graphviz.escape(display), shape={'LEAF':'box','OR':'diamond','AND':'ellipse'}[data['dtype']],
                         style='filled', fillcolor='#FFF0D8' if data['new_fact'] else '#F1F3F5')
        for a, b in focus.edges():
            drawing.edge(str(a), str(b))
        if config.get('detailed_output'):
            (output / 'cve_effect_subgraph.dot').write_text(drawing.source, encoding='utf-8')
        import os, shutil
        dot = Path(__file__).resolve().parents[2] / '.tools/graphviz/bin/dot'
        if dot.is_file():
            os.environ['PATH'] = str(dot.parent) + os.pathsep + os.environ.get('PATH', '')
        if shutil.which('dot'):
            try:
                (output / 'cve_effect_subgraph.png').write_bytes(drawing.pipe(format='png'))
                if config.get('detailed_output'):
                    (output / 'cve_effect_subgraph.svg').write_bytes(drawing.pipe(format='svg'))
            except (OSError, graphviz.CalledProcessError) as error:
                save_json(output / 'drawing_error.json', {'error': str(error)})
    return {'paired_inputs_valid': only_cve, 'monotone_known_facts': not left_known - right_known,
            'new_derived_by_type': dict(Counter(p for p, _ in added if p != 'vulExists')),
            'focus_nodes': len(focus), 'focus_is_complete_graph': len(focus) == len(network),
            'no_new_execCode_is_valid_possible_result': True}
