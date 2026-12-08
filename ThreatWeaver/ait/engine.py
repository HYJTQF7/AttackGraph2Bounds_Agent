"""调用未修改的官方 ThreatWeaver：固定时间窗增量更新，对照相同前缀冷启动。"""
from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import json
import os
import resource
import shutil
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

import networkx as nx
from threat_weaver import analyze, graph
from tqdm import tqdm

from tw_common import canonical_graph, trace_key
from .facts import ROOT, utc
from .inventory import save_csv, save_json
from .outputs import RESULT_ROOT, resolve_output

RULE_SHA256 = '5f06be0c8c731bcbdbf5796065b927947c90670bf822ed1ab3022ed51658e4d0'


def percentile(values: list[float], q: float) -> float | None:
    """目标：线性插值计算延迟分位数；输入 list[float]、0..1 float；输出 float 或 None。"""
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def make_view(traces: list) -> tuple:
    """目标：去重推导并构造官方图；输入 list[trace]；输出 (MulVALGraph,set[trace_key])。"""
    viewer, seen = graph.MulVALGraph(name='AIT'), set()
    for trace in traces:
        key = trace_key(trace)
        if key not in seen:
            seen.add(key)
            viewer.insert(trace)
    return viewer, seen


def full_rebuild(records: list[tuple], rules: Path) -> tuple:
    """目标：对同一累计输入冷启动；输入 (predicate,args) 列表、规则 Path；输出引擎/图/推导集合/分项秒数。"""
    started = perf_counter()
    analyzer = analyze.LogicalAGAnalyzer(yaml_path=str(rules))
    for predicate, arguments in records:
        analyzer.add_fact(predicate, arguments)
    traces = analyzer.generate(initial_predicate='attackerLocated')
    core = perf_counter() - started
    started = perf_counter()
    viewer, seen = make_view(traces)
    return analyzer, viewer, seen, core, perf_counter() - started


def difference(left: set, right: set) -> dict:
    """目标：生成集合差异；输入两个 set；输出含左右独有项与一致性 bool 的 dict。"""
    return {'match': left == right, 'only_incremental': sorted(left - right, key=str),
            'only_cold': sorted(right - left, key=str)}


def fingerprint(value: object) -> str:
    """目标：生成稳定语义摘要；输入 JSON 兼容对象；输出 SHA256 str。"""
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def export_graph(viewer, analyzer, primitive: set, directory: Path, render_limit: int = 0,
                 detailed_output: bool = False, save_known: bool = True) -> dict:
    """目标：导出必要图文件；输入图/引擎/set/Path/int/bool；输出导出状态 dict。"""
    directory.mkdir(parents=True, exist_ok=True)
    network = viewer.graph
    nx.write_graphml(network, directory / 'attack_graph.graphml')
    if save_known:
        known = set(analyzer.id2prop.values())
        save_csv(directory / 'known_facts.csv', [{'predicate': p, 'arguments': json.dumps(a), 'is_input': (p, a) in primitive}
                 for p, a in sorted(known)], ['predicate', 'arguments', 'is_input'])
    if detailed_output:
        nx.write_gml(network, directory / 'attack_graph.gml')
        save_csv(directory / 'nodes.csv', [{'node_id': n, 'type': d['dtype'], 'fact_or_rule': d['fact']}
                 for n, d in network.nodes(data=True)], ['node_id', 'type', 'fact_or_rule'])
        save_csv(directory / 'edges.csv', [{'source': a, 'target': b} for a, b in network.edges()], ['source', 'target'])
        save_json(directory / 'canonical_graph.json', canonical_graph(network))
    status = 'skipped_node_limit_or_disabled'
    if render_limit > 0 and 0 < len(network) <= render_limit:
        import graphviz
        dot = ROOT.parent / '.tools/graphviz/bin/dot'
        if dot.is_file():
            os.environ['PATH'] = str(dot.parent) + os.pathsep + os.environ.get('PATH', '')
        drawing = graphviz.Digraph(graph_attr={'label': 'AIT / ThreatWeaver logical attack graph'})
        for node, data in network.nodes(data=True):
            drawing.node(str(node), graphviz.escape(data['fact']),
                         shape={'LEAF': 'box', 'OR': 'diamond', 'AND': 'ellipse'}[data['dtype']])
        for a, b in network.edges():
            drawing.edge(str(a), str(b))
        if detailed_output:
            (directory / 'attack_graph.dot').write_text(drawing.source, encoding='utf-8')
        if shutil.which('dot'):
            try:
                (directory / 'attack_graph.png').write_bytes(drawing.pipe(format='png'))
                if detailed_output:
                    (directory / 'attack_graph.svg').write_bytes(drawing.pipe(format='svg'))
                status = 'rendered'
            except (OSError, graphviz.CalledProcessError) as error:
                status = 'render_failed: ' + str(error)
        else:
            status = 'dot_missing'
    result = {'nodes': len(network), 'edges': network.number_of_edges(), 'image_status': status,
              'empty_graph': not bool(network), 'detailed_output': detailed_output,
              'graph_note': '图只包含参与推导的事实；全部输入和证据保存在SQLite及增量.P中。'}
    save_json(directory / 'export.json', result)
    return result


def plot_metrics(rows: list[dict], directory: Path) -> None:
    """目标：绘制累计图规模和逐窗耗时；输入 list[dict]、Path；输出 None/PNG。"""
    os.environ.setdefault('MPLCONFIGDIR', str(RESULT_ROOT / '.cache/matplotlib'))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    figure, axes = plt.subplots(3, 1, figsize=(10, 9), sharex=True, layout='constrained')
    windows = [r['window'] for r in rows]
    for key in ['graph_nodes', 'graph_edges', 'derived_facts']:
        axes[0].plot(windows, [r[key] for r in rows], label=key)
    axes[1].plot(windows, [r['incremental_core_seconds'] for r in rows], label='incremental delta core')
    axes[1].plot(windows, [r['cold_core_seconds'] for r in rows], label='cold cumulative core')
    axes[1].set_ylabel('Seconds / different workloads')
    for key in ['netAccess', 'execCode', 'accessFile', 'dos', 'maliciousInput']:
        axes[2].plot(windows, [r[key] for r in rows], label=key)
    for axis in axes:
        axis.grid(alpha=.25)
        axis.legend(fontsize=8)
    axes[0].set_ylabel('Cumulative count')
    axes[2].set_xlabel('Completed time window')
    axes[2].set_ylabel('Derived fact count')
    figure.savefig(directory / 'incremental_curves.png', dpi=150)
    plt.close(figure)


def replay(database: Path, output: Path, config: dict) -> dict:
    """目标：逐窗重放冻结事实并比较冷启动；输入 SQLite Path、输出 Path、配置 dict；输出实验摘要 dict。"""
    rules = ROOT / 'rules/interaction.yaml'
    output = resolve_output(output)
    detailed_output = bool(config.get('detailed_output'))
    actual = hashlib.sha256(rules.read_bytes()).hexdigest()
    if actual != RULE_SHA256 or importlib.metadata.version('threat-weaver') != '1.0.0':
        raise RuntimeError('规则或 threat-weaver 版本与冻结基线不同，停止实验。')
    output.mkdir(parents=True, exist_ok=False)
    save_json(output / 'run_config.json', config)
    db = sqlite3.connect(database)
    minimum, maximum, count = db.execute('SELECT MIN(ts),MAX(ts),COUNT(*) FROM facts').fetchone()
    if count == 0:
        raise ValueError('事实库为空')
    origin = minimum
    width = config['window_minutes'] * 60 * 1_000_000
    windows = (maximum - origin) // width + 1
    started = perf_counter()
    analyzer = analyze.LogicalAGAnalyzer(yaml_path=str(rules))
    init_seconds = perf_counter() - started
    viewer, seen = graph.MulVALGraph(name='AIT incremental'), set()
    prefix, primitives, rows, comparisons = [], set(), [], []
    previous_nodes, previous_edges = set(), set()
    facts_dir = output / 'facts'
    facts_dir.mkdir()
    metrics_stream = (output / 'metrics.csv').open('w', encoding='utf-8-sig', newline='')
    latency_stream = ((output / 'fact_latency.csv').open('w', encoding='utf-8-sig', newline='')
                      if detailed_output else open(os.devnull, 'w'))
    latency_writer = csv.DictWriter(latency_stream, fieldnames=['window', 'fact', 'update_seconds'])
    latency_writer.writeheader()
    trace_stream = (output / 'traces.jsonl').open('w', encoding='utf-8')
    evidence_stream = ((facts_dir / 'fact_evidence.jsonl').open('w', encoding='utf-8')
                       if detailed_output else open(os.devnull, 'w'))
    writer = None
    wall_started = perf_counter()
    with tqdm(total=windows, desc='AIT windows', unit='window', file=sys.stdout, dynamic_ncols=True) as bar:
        for window in range(windows):
            begin, end = origin + window * width, origin + (window + 1) * width
            batch = db.execute('SELECT literal,predicate,args,ts,evidence,observations FROM facts WHERE ts>=? AND ts<? ORDER BY ts,literal',
                               (begin, end)).fetchall()
            latencies, graph_seconds = [], 0.0
            delta = []
            with tqdm(total=len(batch), desc=f'Window {window} facts', unit='fact', file=sys.stdout,
                      leave=False, dynamic_ncols=True) as inner:
                for literal, predicate, arguments, timestamp, evidence, observations in batch:
                    fact = (predicate, tuple(json.loads(arguments)))
                    prefix.append(fact)
                    primitives.add(fact)
                    delta.append(literal + '.')
                    evidence_stream.write(json.dumps({'literal': literal, 'timestamp': utc(timestamp),
                                           'evidence': json.loads(evidence), 'observations': observations}, ensure_ascii=False) + '\n')
                    started = perf_counter()
                    traces = analyzer.update(*fact)
                    elapsed = perf_counter() - started
                    latencies.append(elapsed)
                    latency_writer.writerow({'window': window, 'fact': literal, 'update_seconds': elapsed})
                    started = perf_counter()
                    for trace in traces:
                        key = trace_key(trace)
                        if key not in seen:
                            seen.add(key)
                            viewer.insert(trace)
                            trace_stream.write(json.dumps({'window': window, 'conditions': trace[0],
                                               'rule': trace[1], 'conclusions': trace[2]}, ensure_ascii=False) + '\n')
                    graph_seconds += perf_counter() - started
                    inner.update()
            file = 'initial.P' if window == 0 else f'delta_{window:04d}.P'
            (facts_dir / file).write_text('\n'.join(delta) + '\n', encoding='utf-8')
            cumulative = sorted(p + '(' + ','.join(a) + ').' for p, a in primitives)
            if detailed_output:
                (facts_dir / f'cumulative_{window:04d}.P').write_text('\n'.join(cumulative) + '\n', encoding='utf-8')
            known = set(analyzer.id2prop.values())
            derived = known - primitives
            rebuilt, cold_graph, cold_seen, cold_core, cold_graph_time = full_rebuild(prefix, rules)
            known_diff = difference(known, set(rebuilt.id2prop.values()))
            trace_diff = difference(seen, cold_seen)
            semantic = canonical_graph(viewer.graph)
            cold_semantic = canonical_graph(cold_graph.graph)
            graph_match = semantic == cold_semantic
            check = {'window': window, 'facts_match': known_diff['match'],
                     'derivations_match': trace_diff['match'], 'graph_match': graph_match,
                     'known_fact_difference': known_diff, 'derivation_difference': trace_diff,
                     'graph_nodes': difference(set(semantic['nodes']), set(cold_semantic['nodes'])),
                     'graph_edges': difference({tuple(e) for e in semantic['edges']}, {tuple(e) for e in cold_semantic['edges']})}
            if detailed_output or not (check['facts_match'] and check['derivations_match'] and graph_match):
                save_json(output / 'differences' / f'{window:04d}.json', check)
            comparisons.append(check['facts_match'] and check['derivations_match'] and graph_match)
            node_set = set(semantic['nodes'])
            edge_set = {tuple(e) for e in semantic['edges']}
            if detailed_output or node_set != previous_nodes or edge_set != previous_edges:
                save_json(output / 'deltas' / f'graph_delta_{window:04d}.json',
                          {'new_nodes': sorted(node_set - previous_nodes), 'new_edges': sorted(edge_set - previous_edges)})
            counter = Counter(p for p, _ in derived)
            row = {'window': window, 'begin_utc': utc(begin), 'end_utc_exclusive': utc(end),
                   'new_input_facts': len(batch), 'cumulative_input_facts': len(prefix),
                   'known_facts': len(known), 'derived_facts': len(derived),
                   'graph_nodes': len(node_set), 'graph_edges': len(edge_set),
                   'new_graph_nodes': len(node_set - previous_nodes), 'new_graph_edges': len(edge_set - previous_edges),
                   'incremental_core_seconds': sum(latencies), 'incremental_graph_seconds': graph_seconds,
                   'cold_core_seconds': cold_core, 'cold_graph_seconds': cold_graph_time,
                   'p50_update_seconds': percentile(latencies, .5), 'p95_update_seconds': percentile(latencies, .95),
                   'p99_update_seconds': percentile(latencies, .99),
                   'process_peak_rss_mib_including_cold': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024,
                   'facts_match': check['facts_match'], 'derivations_match': check['derivations_match'], 'graph_match': graph_match,
                   **{k: counter[k] for k in ['netAccess', 'execCode', 'accessFile', 'dos', 'maliciousInput']}}
            if writer is None:
                writer = csv.DictWriter(metrics_stream, fieldnames=list(row))
                writer.writeheader()
            writer.writerow(row)
            rows.append(row)
            for stream in (metrics_stream, latency_stream, trace_stream, evidence_stream):
                stream.flush()
            if config.get('snapshot_every', 0) > 0 and window < windows - 1 and window % config['snapshot_every'] == 0:
                export_graph(viewer, analyzer, primitives, output / 'snapshots' / f'{window:04d}',
                             detailed_output=detailed_output, save_known=False)
            previous_nodes, previous_edges = node_set, edge_set
            del rebuilt, cold_graph, cold_seen
            bar.update()
            tqdm.write(f"窗口 {window + 1}/{windows} | 新事实 {len(batch)} | 图 {len(node_set)}节点/{len(edge_set)}边 | "
                       f"增量 {sum(latencies):.4f}s | 冷重算 {cold_core:.4f}s | 一致性 {comparisons[-1]}", file=sys.stdout)
    replay_wall = perf_counter() - wall_started
    for stream in (metrics_stream, latency_stream, trace_stream, evidence_stream):
        stream.close()
    final_export = export_graph(viewer, analyzer, primitives, output / 'final', config['render_max_nodes'],
                                detailed_output=detailed_output)
    plot_metrics(rows, output)
    # 读回所有增量文件，确认无遗漏/重复；不只比较内存中的变量。
    exported = []
    for path in [facts_dir / 'initial.P', *sorted(facts_dir.glob('delta_*.P'))]:
        exported.extend(line for line in path.read_text().splitlines() if line)
    union_ok = len(exported) == len(set(exported)) == count and set(exported) == set(cumulative)
    with database.open('rb') as stream:
        database_sha256 = hashlib.file_digest(stream, 'sha256').hexdigest()
    summary = {'status': 'completed' if all(comparisons) and union_ok else 'comparison_failed',
               'same_engine_consistency': all(comparisons), 'delta_union_equals_total': union_ok,
               'input_facts': count, 'windows': windows, 'graph': final_export,
               'rules_sha256': actual, 'threat_weaver_version': importlib.metadata.version('threat-weaver'),
               'python': sys.version, 'database': str(database),
               'database_sha256': database_sha256,
               'initialization_seconds': init_seconds,
               'window_loop_wall_seconds_including_snapshot_exports_and_checks': replay_wall,
               'incremental_core_seconds': init_seconds + sum(r['incremental_core_seconds'] for r in rows),
               'cold_core_seconds_sum': sum(r['cold_core_seconds'] for r in rows),
               'final_fact_fingerprint': fingerprint(sorted(known)),
               'final_graph_fingerprint': fingerprint(canonical_graph(viewer.graph)),
               'independent_mulval_comparison': False,
               'memory_note': 'RSS 是同一进程累计峰值，包含冷启动对照；不能作为两算法独立峰值内存对比。',
               'scope': 'S1/S2 单调新增；非训练、不支持撤销，不声称完整论文复现。'}
    save_json(output / 'summary.json', summary)
    db.close()
    return summary
