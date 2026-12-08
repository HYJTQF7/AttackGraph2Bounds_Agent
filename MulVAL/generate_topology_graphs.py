"""Generate AIT attack graphs per evidenced topology interval using ALL existing CVE candidates.

Only GraphML/SVG are retained under data/derived_facts_check/. Counts and original
NetFlow partition indices are embedded in those artifacts; no CSV/log copies are made.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import copy
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

import networkx as nx

from data_preprocessing.ait_evidence import collect_ait_evidence
from data_preprocessing.common import read_jsonl, reference, sha256, stable_hash, utc
from data_preprocessing.cns_graph import open_readonly
from data_preprocessing.derived_binding import load_binding_schema
from data_preprocessing.derived_fact import parse_literal
from data_preprocessing.topology_partitions import audit_network_logs, scan_partitioned_flows, topology_intervals, model_for_state
from data_preprocessing.cns_state import accessibility, identifier
from data_preprocessing.network import NetworkModel
from MulVAL.generate_groundtruth import canonical_fact, decode_trace, infer, literal, prepare_window, render_svg, self_test
from MulVAL.validate_ait_coverage import use_vulnerabilities, verify_evidence_export, vulnerability_key
from MulVAL.render_topology_overview import append_graph_metadata, render_overview, summarize_graphml, verify_sources


def derive_vulnerability_inputs(prepared: dict) -> dict:
    """目标：无损改用/3+属性来真正推导/5；输入适配dict；输出新dict，先拒绝会产生额外组合的投影。"""
    expected, bases, properties = set(), set(), set()
    other, origins = [], copy.deepcopy(prepared['origins'])
    for term in prepared['facts']:
        parsed = parse_literal(term)
        if parsed['predicate'] != 'vulExists':
            other.append(term)
            continue
        args = tuple(a['value'] for a in parsed['arguments'])
        expected.add(canonical_fact(term))
        bases.add(args[:3])
        properties.add((args[1], args[3], args[4]))
        for p, a in (('vulExists', args[:3]), ('vulProperty', (args[1], args[3], args[4]))):
            origins.setdefault(literal(p, a), []).extend(prepared['origins'].get(term, []))
    effects = defaultdict(set)
    for cve, exploit, impact in properties:
        effects[cve].add((exploit, impact))
    joined = {canonical_fact(literal('vulExists', [h, c, p, e, i]))
              for h, c, p in bases for e, i in effects[c]}
    if joined != expected:
        raise ValueError('CVE property projection changes the candidate facts; refusing to manufacture cross-product effects')
    facts = sorted(set(other) | {literal('vulExists', a) for a in bases}
                   | {literal('vulProperty', a) for a in properties})
    return {**prepared, 'facts': facts, 'input': '\n'.join(f + '.' for f in facts) + '\n',
            'origins': origins, 'expected_vulnerabilities': expected}


def make_snapshot(epoch: dict, state: dict, part: dict, static_access: list[dict], rows: list[dict], source: Path) -> dict:
    """目标：构造当前拓扑区间的独立输入；输入区间/状态/观测dict及列表；输出新CNS dict，不混合其他区间。"""
    snapshot = copy.deepcopy(state)
    snapshot['hosts'].extend(part['endpoints'][k] for k in sorted(part['endpoints']))
    snapshot['observed_flows'] = part['flows']
    snapshot['accessibility'] = static_access + list(part['accesses'].values())
    snapshot['window'] = {'window_id': epoch['partition_id'], 'start_us': epoch['start_us'],
                          'end_us': epoch['end_us'], 'start_time': utc(epoch['start_us']),
                          'end_time': utc(epoch['end_us']), 'state_version': epoch['topology_signature']}
    # VPN membership metadata does not create additional hacl permissions.
    snapshot['topology']['active_vpn_bindings'] = epoch['active_vpn_bindings']
    return use_vulnerabilities(snapshot, rows, source)


def count_results(graph: nx.DiGraph, answers: list[str], schema: dict, prepared: dict) -> tuple[dict, dict]:
    """目标：统计完整且去重的推理结果；输入图/答案/schema/输入；输出计数dict和按谓词分组的事实set，排除未绑定支持节点。"""
    inferred, nonground, leaves, supplied, result_answers = defaultdict(set), Counter(), Counter(), Counter(), Counter()
    for term in prepared['facts']:
        p = parse_literal(term)
        supplied[(p['predicate'], len(p['arguments']))] += 1
    for term in answers:
        result_answers[parse_literal(term)['predicate']] += 1
    for _, node in graph.nodes(data=True):
        if node['node_type'] == 'OR':
            if node['is_ground']:
                inferred[node['predicate']].add(node['engine_term'])
            else:
                nonground[node['predicate']] += 1
        elif node['node_type'] == 'LEAF':
            leaves[(node['predicate'], node['arity'])] += 1
    counts = {d['derived_fact']: {'derived_ground_facts': len(inferred[d['derived_fact']]),
                'nonground_support_nodes': nonground[d['derived_fact']],
                'input_facts_of_same_signature': supplied[(d['derived_fact'], d['arity'])],
                'leaf_facts_of_same_signature': leaves[(d['derived_fact'], d['arity'])],
                'ground_answers': result_answers[d['derived_fact']]}
              for d in schema['derived_facts']}
    if inferred['vulExists'] != prepared['expected_vulnerabilities']:
        raise ValueError('Original-rule vulExists/5 reconstruction differs from the full candidate set')
    return counts, inferred


def retain_proven_conclusions(graph: nx.DiGraph, answers: list[str], *, predicates: set[str] | None = None) -> dict:
    """目标：排除未被原始规则查询证实的trace结论；输入图/答案list/可选谓词set；输出过滤审计dict，原地删除依赖证明。"""
    proven = set(answers)
    unsupported = {nid for nid, row in graph.nodes(data=True) if row['node_type'] == 'OR'
                   and row['is_ground'] and (predicates is None or row['predicate'] in predicates)
                   and row['engine_term'] not in proven}
    proofs = {other for nid in unsupported for other in set(graph.predecessors(nid)) | set(graph.successors(nid))
              if graph.nodes[other]['node_type'] == 'AND'}
    audit = {'unsupported_conclusions': sorted(graph.nodes[n]['engine_term'] for n in unsupported),
             'removed_conclusions': len(unsupported), 'removed_rule_instances': len(proofs),
             'native_nodes_before_filter': graph.number_of_nodes(), 'native_edges_before_filter': graph.number_of_edges(),
             'scope': 'all target predicates' if predicates is None else sorted(predicates)}
    graph.remove_nodes_from(unsupported | proofs)
    orphans = [row['engine_term'] for nid, row in graph.nodes(data=True) if row['node_type'] == 'OR'
               and not any(graph.nodes[p]['node_type'] == 'AND' for p in graph.predecessors(nid))]
    if orphans:
        raise ValueError('Answer filtering left conclusions without a proof: ' + repr(orphans[:3]))
    graph.graph['native_trace_conversion_verified_before_filter'] = graph.graph.pop('native_conversion_verified', True)
    graph.graph['ground_answer_validation_json'] = json.dumps(audit)
    return audit


def attach_sources(graph: nx.DiGraph, prepared: dict, flows: list[dict]) -> None:
    """目标：保留图中事实的原始出处与观测索引；输入图/适配dict/流list；输出None，原地标注，不把尝试改成成功。"""
    observed = defaultdict(list)
    for flow in flows:
        observed[(flow['src_host_id'], flow['dst_host_id'], flow['protocol'], flow['dst_port'])].append(flow)
    for _, node in graph.nodes(data=True):
        if node['node_type'] == 'AND':
            continue
        term = node['engine_term']
        node['input_sources_json'] = json.dumps(prepared['origins'].get(term, []))
        matched = {}
        for access in prepared['allowed'].get(term, []):
            key = (access['src_host_id'], access.get('observed_dst_host_id', access['dst_host_id']),
                   access['protocol'], access['dst_port'])
            matched.update((f['flow_id'], f) for f in observed.get(key, []))
        node['observed'] = bool(matched)
        node['observed_record_count'] = sum(f['record_count'] for f in matched.values())
        node['flow_source_ranges_json'] = json.dumps([{'flow_id': f['flow_id'], 'connection_class': f['connection_class'],
                              'source_line_ranges': f['source_line_ranges']} for f in matched.values()])


def main() -> int:
    """目标：完整扫描、按拓扑推理并保存两种图；输入CLI；输出退出码int，统计在终端/SVG/GraphML中，不保留中间文件。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, default=PROJECT / 'data/ait_gnn/cns.sqlite')
    parser.add_argument('--topology', choices=['physical', 'vpn'], default='physical',
                        help='physical: evidenced configuration states; vpn additionally splits at actual VPN ownership changes')
    parser.add_argument('--min-per-type', type=int, default=10)
    parser.add_argument('--require-min', action='store_true', help='Exit 2 if the final graph has a class below the target; still save the diagnostic')
    parser.add_argument('--replace', action='store_true')
    parser.add_argument('--layout', choices=['auto', 'dot', 'sfdp'], default='auto')
    parser.add_argument('--svg-timeout', type=int, default=600)
    parser.add_argument('--svg-view', choices=['auto', 'full', 'overview'], default='auto',
                        help='auto uses an explicitly aggregated SVG above 20,000 nodes; GraphML always retains the complete graph')
    parser.add_argument('--resume-render', action='store_true', help='Verify existing GraphML data sources and finish SVG/coverage metadata without repeating inference')
    args = parser.parse_args()
    if args.min_per_type < 1:
        parser.error('--min-per-type must be positive')
    out = PROJECT / 'data/derived_facts_check'
    if args.resume_render:
        paths = sorted((out / 'graphml').glob('topology_*.graphml'))
        if not paths:
            parser.error('No completed GraphML to resume')
        for path in paths:
            summary, meta = summarize_graphml(path)
            if int(meta['min_per_type']) != args.min_per_type:
                parser.error('--resume-render keeps the original target; specify --min-per-type ' + meta['min_per_type'])
            verify_sources(meta, check_generation_code=False)
            print(json.dumps(render_overview(path, out / 'svg' / (path.stem + '.svg')), ensure_ascii=False), flush=True)
            if 'export_svg_view' not in meta:
                additions = {'export_svg_view': 'predicate/rule aggregation; full grounded attack graph retained in GraphML',
                             'export_renderer_sha256': sha256(PROJECT / 'MulVAL/render_topology_overview.py'),
                             'export_source_integrity': 'data, rules, raw NetFlow and original evidence reverified; historical generation-code hashes retained',
                             'export_original_nodes': summary.graph['original_nodes'],
                             'export_original_edges': summary.graph['original_edges']}
                if len(paths) == 1:
                    additions['dataset_union_counts_json'] = json.dumps({p: r['derived_ground_facts']
                           for p, r in json.loads(meta['derived_fact_counts_json']).items()})
                append_graph_metadata(path, additions)
            elif 'export_final_renderer_sha256' not in meta:
                append_graph_metadata(path, {'export_final_renderer_sha256': sha256(PROJECT / 'MulVAL/render_topology_overview.py')})
        return 2 if args.require_min and str(meta['minimum_met']).lower() != 'true' else 0
    if not args.replace and any(out.glob('*/*')):
        parser.error('Output exists; use --replace to replace only this generator\'s GraphML/SVG')
    schema = load_binding_schema(PROJECT / 'data/derived_fact_schema.yaml')
    self_test(schema)
    candidate_path = PROJECT / 'data/ait/vulnerabilities/candidates/vulnerability_facts.jsonl'
    protected = [args.database, candidate_path, PROJECT / 'data/vulnerability_facts.jsonl',
                 PROJECT / 'MulVAL/upstream/kb/interaction_rules.P', Path(__file__),
                 PROJECT / 'MulVAL/generate_groundtruth.py', PROJECT / 'data_preprocessing/topology_partitions.py',
                 PROJECT / 'data_preprocessing/ait_evidence.py', PROJECT / 'data_preprocessing/derived_binding.py',
                 PROJECT / 'data/derived_fact_schema.yaml', PROJECT / 'MulVAL/render_topology_overview.py']
    hashes = {reference(p, PROJECT): sha256(p) for p in protected}
    print('[1/4] Check topology history, packaged logs and all CVE candidates', flush=True)
    intervals, states, bindings, topology_audit = topology_intervals(PROJECT, args.database, args.topology)
    first_state = states[intervals[0]['base_state_version']]
    network_audit = audit_network_logs(PROJECT, first_state, intervals[0]['start_us'], intervals[-1]['end_us'])
    if network_audit['unresolved_physical_address_changes']:
        raise ValueError('Raw logs contradict physical snapshot; resolve address changes before inference: '
                         + repr(network_audit['unresolved_physical_address_changes'][:3]))
    rows = list(read_jsonl(candidate_path))
    keys = [vulnerability_key(row) for row in rows]
    if len(set(keys)) != len(keys):
        raise ValueError('Duplicate full-candidate facts')
    evidence = collect_ait_evidence(PROJECT)
    print(json.dumps({'topology': topology_audit, 'candidate_facts': len(rows),
                      'distinct_CVEs': len({k[1] for k in keys}), 'minimum_per_type': args.min_per_type}, ensure_ascii=False), flush=True)
    print('[2/4] Scan and partition ALL TCP-complete, TCP-incomplete and UDP rows', flush=True)
    parts, flow_audit = scan_partitioned_flows(PROJECT, intervals, states, bindings)
    with open_readonly(args.database) as db:
        static_access = [json.loads(r[0]) for r in db.execute('SELECT payload FROM accessibility WHERE window_id=-1 ORDER BY accessibility_id')]
    static_by_version = {intervals[0]['base_state_version']: static_access}
    # A changed recorded state gets its OWN configured service permissions;
    # permissions from the first topology are never copied across that change.
    for version in {p['base_state_version'] for p in intervals} - static_by_version.keys():
        state = states[version]
        model = model_for_state(NetworkModel(PROJECT / 'data/ait/raw', PROJECT), state)
        services = [{'host': h['name'], **s} for h in state['hosts'] for s in h['services']]
        static_by_version[version] = [accessibility(row, identifier('host', row['src_host']),
                      identifier('host', row['dst_host']), 'configured_service_exists_address_path')
                      for row in model.configured_edges(services)]
    for folder in ('graphml', 'svg'):
        (out / folder).mkdir(parents=True, exist_ok=True)
    print('[3/4] Infer one attack graph per actual topology interval', flush=True)
    print('vulExists/5 is DERIVED from /3 + vulProperty; lossless projection and exact output equality are checked.', flush=True)
    union, completed, expected_names = defaultdict(set), [], set()
    dot = PROJECT / '.tools/graphviz/bin/dot'
    for epoch, part in zip(intervals, parts):
        started = time.perf_counter()
        snapshot = make_snapshot(epoch, states[epoch['base_state_version']], part,
                                 static_by_version[epoch['base_state_version']], rows, candidate_path)
        prepared = prepare_window(snapshot, schema, 'configured', 'attacker_0', evidence=evidence)
        export_audit = verify_evidence_export(snapshot, evidence, prepared)
        prepared = derive_vulnerability_inputs(prepared)
        print(f"Topology {epoch['partition_id']:03d}: infer {utc(epoch['start_us'])} to {utc(epoch['end_us'])}", flush=True)
        result = infer(prepared['input'], prepared['queries'], timeout=600)
        graph = decode_trace(result, schema['active_rules'], prepared['values'], prepared['hosts'])
        retain_proven_conclusions(graph, result['answers'])
        counts, inferred = count_results(graph, result['answers'], schema, prepared)
        for predicate, terms in inferred.items():
            union[predicate].update(terms)
        attach_sources(graph, prepared, part['flows'])
        numbers = {p: d['derived_ground_facts'] for p, d in counts.items()}
        deficits = {p: max(0, args.min_per_type - n) for p, n in numbers.items()}
        stamp = lambda us: re.sub(r'[-:]', '', utc(us))
        name = f"topology_{epoch['partition_id']:03d}_{stamp(epoch['start_us'])}_{stamp(epoch['end_us'])}"
        expected_names.add(name)
        graph.graph.update(engine='original MulVAL / XSB 5.0', attacker='attacker_0',
            source_database=reference(args.database, PROJECT), source_sha256_json=json.dumps(hashes),
            generator='MulVAL/generate_topology_graphs.py', topology_mode=args.topology,
            topology_signature=epoch['topology_signature'], topology_interval_id=epoch['partition_id'],
            interval_start=utc(epoch['start_us']), interval_end=utc(epoch['end_us']),
            window_id=epoch['partition_id'], window_start=utc(epoch['start_us']), window_end=utc(epoch['end_us']),
            time_partition_semantics='independent topology interval [start,end); assign each flow by its first timestamp',
            topology_audit_json=json.dumps(topology_audit), network_log_audit_json=json.dumps(network_audit),
            temporal_vpn_bindings_json=json.dumps([b for b in bindings if b['start_us'] < epoch['end_us'] and b['end_us'] > epoch['start_us']]),
            topology_json=json.dumps(snapshot['topology']),
            flow_audit_json=json.dumps(flow_audit), flow_partition_json=json.dumps(part['partition']),
            interval_flow_counts_json=json.dumps(dict(part['counts'])),
            candidate_vulnerability_count=len(rows), vulnerability_assignment='all existing matching candidates; no 10% sampling',
            vulnerability_derivation='original vulExists/3 + vulProperty/3 -> vulExists/5; exact full-set equality verified',
            raw_evidence_sha256=evidence['sha256'], evidence_export_audit_json=json.dumps(export_audit),
            derived_fact_counts_json=json.dumps(counts), min_per_type=args.min_per_type,
            minimum_deficits_json=json.dumps(deficits), minimum_met=not any(deficits.values()),
            counting_semantics='unique ground OR conclusions; exclude inputs, repeated proof paths and nonground support nodes',
            edge_direction='premise -> AND rule instance -> conclusion',
            observation_semantics='traffic or attempts; independent configuration-allow required for hacl',
            label_semantics='reference inference under packaged evidence; not observed exploitation',
            svg_view=('overview' if graph.number_of_nodes() > 20000 else 'full') if args.svg_view == 'auto' else args.svg_view,
            layout_engine=('sfdp' if graph.number_of_nodes() > 3000 else 'dot') if args.layout == 'auto' else args.layout,
            svg_timeout=args.svg_timeout)
        graph.graph['render_title'] = (f"AIT topology {epoch['partition_id']:03d} | {utc(epoch['start_us'])} to {utc(epoch['end_us'])}\n"
            f"ALL CVE candidates | {part['counts']['retained_rows']} retained flows/attempts | target: {args.min_per_type} per type\n"
            + ' | '.join(f'{p}: {n}' for p, n in numbers.items()) + '\n'
            + f"Unique ground derived facts; {sum(n > 0 for n in numbers.values())}/9 types covered. Target met: {not any(deficits.values())}\n"
            + f"{graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges. LEAF blue / OR red / AND green / observed hacl orange.")
        print(json.dumps({'topology': epoch['partition_id'], 'derived_counts': numbers,
                          'deficits_to_target': deficits, 'nodes': graph.number_of_nodes(), 'edges': graph.number_of_edges(),
                          'layout': graph.graph['layout_engine']}, ensure_ascii=False), flush=True)
        with tempfile.TemporaryDirectory(prefix='ait-topology-export-') as folder:
            xml, svg = Path(folder) / (name + '.graphml'), Path(folder) / (name + '.svg')
            nx.write_graphml(graph, xml, infer_numeric_types=True)
            loaded = nx.read_graphml(xml)
            if set(loaded.nodes) != set(graph.nodes) or set(loaded.edges) != set(graph.edges):
                raise ValueError('GraphML round trip changed nodes or dependencies')
            if json.loads(loaded.graph['derived_fact_counts_json']) != counts:
                raise ValueError('GraphML lost result counts')
            view = graph.graph['svg_view']
            if view == 'overview':
                print('Rendering SVG overview; complete attack graph retained in GraphML...', flush=True)
                render_overview(xml, svg)
            else:
                print(f"Rendering complete SVG with {graph.graph['layout_engine']}...", flush=True)
                render_svg(graph, svg, dot)
            shutil.copyfile(xml, out / 'graphml' / xml.name)
            shutil.copyfile(svg, out / 'svg' / svg.name)
        completed.append({'topology': epoch['partition_id'], 'derived_counts': numbers,
                          'target_met': not any(deficits.values()), 'seconds': round(time.perf_counter() - started, 2)})
        print(json.dumps(completed[-1], ensure_ascii=False), flush=True)
    print('[4/4] Verify unchanged inputs and record dataset-wide distinct counts', flush=True)
    for source, digest in hashes.items():
        if sha256(PROJECT / source) != digest:
            raise ValueError('Input changed during generation: ' + source)
    for source, spec in flow_audit['sources'].items():
        if sha256(PROJECT / source) != spec['sha256']:
            raise ValueError('Raw NetFlow changed during generation: ' + source)
    for source, digest in {**network_audit['source_sha256'], **evidence['sources'], **flow_audit['network_configuration_sha256']}.items():
        if sha256(PROJECT / source) != digest:
            raise ValueError('Original evidence changed during generation: ' + source)
    aggregate = {d['derived_fact']: len(union[d['derived_fact']]) for d in schema['derived_facts']}
    for path in sorted((out / 'graphml').glob('topology_*.graphml')):
        if path.stem not in expected_names:
            if args.replace:
                path.unlink()
                (out / 'svg' / (path.stem + '.svg')).unlink(missing_ok=True)
            continue
        append_graph_metadata(path, {'dataset_union_counts_json': json.dumps(aggregate),
                  'dataset_union_semantics': 'distinct conclusions across interval graphs; NOT a new graph formed by mixing incompatible topology states'})
    print(json.dumps({'completed': completed, 'whole_period_unique_results': aggregate,
          'final_graph_target_met': completed[-1]['target_met'], 'flow_scan': flow_audit['counts'],
          'graphml': str(out / 'graphml'), 'svg': str(out / 'svg')}, ensure_ascii=False, indent=2), flush=True)
    return 2 if args.require_min and not completed[-1]['target_met'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
