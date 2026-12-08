"""A：从原始输入重新审计旧事实、旧图和三阶段结果；所有旧文件只读。"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

import networkx as nx
import yaml
from tqdm import tqdm

from ait.facts import ARITIES, iso_us
from ait.inventory import ROOT, save_csv, save_json
from tw_common import canonical_graph, literal, trace_key
from .common import compare_sets, digest, load_facts, parse_fact, read_json, readonly, run_engine


def encoded(value: str) -> str:
    """目标：独立复核安全编码；输入原文 str；输出与现有契约一致的 str。"""
    return value if re.fullmatch(r'[a-z][A-Za-z0-9_]*|[0-9]+', value) else 'id_' + hashlib.sha256(value.encode()).hexdigest()


def audit_input_coverage(source: Path, database: Path, config: dict, output: Path) -> dict:
    """目标：逐条核对网络原始记录与冻结库；输入原始目录/库/配置/输出 Path；输出覆盖报告 dict。"""
    output.mkdir(parents=True, exist_ok=True)
    before = digest(database)
    topology = yaml.safe_load((source / 'logs/processing/config/servers.yaml').read_text())
    addresses = defaultdict(set)
    for host, info in topology.items():
        for address in info.get('ipv4_addresses', []):
            addresses[address].add(host)
    def resolve(role: str, address: str) -> str:
        """目标：独立核对主机映射；输入角色/IP str；输出逻辑主机 str。"""
        if role in topology:
            return role
        candidates = addresses.get(address, set())
        return next(iter(candidates)) if len(candidates) == 1 else 'ip_' + address.replace('.', '_').replace(':', '_')
    counts, errors, expected = Counter(), [], {}
    sources = [source / 'netflows/tcp_complete.csv', source / 'netflows/udp_complete.csv']
    if config.get('include_incomplete'):
        sources.append(source / 'netflows/tcp_nocomplete.csv')
    source_hashes = {}
    fields = ['source', 'line', 'disposition', 'fact', 'event_matches', 'reason']
    with readonly(database) as db, (output / 'flow_audit.csv').open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for path in sources:
            relative = str(path.relative_to(ROOT))
            source_hashes[relative] = digest(path)
            stored = iter(db.execute("SELECT line,ts,payload FROM events WHERE kind='flow' AND source=? ORDER BY line", (relative,)))
            current = next(stored, None)
            with path.open(encoding='utf-8', newline='') as handle:
                reader = csv.DictReader(handle)
                reader.fieldnames = [re.sub(r':\d+$', '', re.sub(r'^#(?:\d+#)?', '', name)) for name in reader.fieldnames or []]
                for number, row in enumerate(tqdm(reader, desc=f'A 审计 {path.name}', unit='row'), 2):
                    if config.get('max_flows', 0) and counts['read_rows'] >= config['max_flows']:
                        counts['limit_reached'] = 1
                        break
                    counts['read_rows'] += 1
                    protocol = 'udp' if path.name.startswith('udp') else 'tcp'
                    text, status, reason, ts, payload = '', 'accepted_new', '', None, None
                    try:
                        ts = int(Decimal(row['c_first_abs' if protocol == 'udp' else 'first']) * 1000)
                        sport, dport = int(row['c_port']), int(row['s_port'])
                        if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
                            raise ValueError('port_out_of_range')
                        src, dst = resolve(row['role_cli'], row['c_ip']), resolve(row['role_serv'], row['s_ip'])
                        if (config.get('start_us') is not None and ts < config['start_us']) or (config.get('end_us') is not None and ts >= config['end_us']):
                            status = 'filtered_time'
                        elif config.get('hosts') and any(h in topology and h not in config['hosts'] for h in (src, dst)):
                            status = 'filtered_host'
                        else:
                            text = literal(('hacl', tuple(encoded(v) for v in (src, dst, protocol, str(dport)))))
                            status = 'accepted_duplicate' if text in expected else 'accepted_new'
                            previous = expected.get(text, {'ts': ts, 'observations': 0})
                            expected[text] = {'ts': min(ts, previous['ts']), 'observations': previous['observations'] + 1}
                            payload = {'raw_src': row['c_ip'], 'raw_dst': row['s_ip'], 'src_port': sport, 'dst_port': dport,
                                       'protocol': protocol, 'logical_src': src, 'logical_dst': dst, 'line': number, 'raw_ref': relative}
                    except (ValueError, KeyError, ArithmeticError) as error:
                        status, reason = 'malformed', str(error)
                    while current is not None and current[0] < number:
                        counts['unexpected_stored_events'] += 1
                        current = next(stored, None)
                    matches = current is not None and current[0] == number
                    accepted = status.startswith('accepted_')
                    if matches:
                        actual = json.loads(current[2])
                        matches = accepted and current[1] == ts and all(actual.get(k) == v for k, v in payload.items())
                        current = next(stored, None)
                    else:
                        matches = not accepted
                    if not matches:
                        counts['event_mismatches'] += 1
                        if len(errors) < 100:
                            errors.append({'source': relative, 'line': number, 'status': status})
                    counts[status] += 1
                    if config.get('detailed_output') or not matches or status == 'malformed':
                        writer.writerow(dict(zip(fields, [relative, number, status, text, matches, reason])))
            counts['unexpected_stored_events'] += int(current is not None) + sum(1 for _ in stored)
            if counts['limit_reached']:
                break
        actual_facts = {row[0]: {'ts': row[1], 'observations': row[2]} for row in db.execute("SELECT literal,ts,observations FROM facts WHERE predicate='hacl'")}
        fact_diff = compare_sets(set(expected), set(actual_facts))
        value_mismatches = [{'fact': f, 'expected': expected[f], 'actual': actual_facts[f]}
                            for f in expected.keys() & actual_facts.keys() if expected[f] != actual_facts[f]]
        stored_count = db.execute("SELECT COUNT(*) FROM events WHERE kind='flow'").fetchone()[0]
    if not config.get('detailed_output') and not counts['event_mismatches'] and not counts['malformed']:
        (output / 'flow_audit.csv').unlink()
    classified = sum(counts[s] for s in ('accepted_new', 'accepted_duplicate', 'filtered_time', 'filtered_host', 'malformed'))
    result = {'counts': dict(counts), 'stored_flow_events': stored_count, 'source_sha256': source_hashes,
              'every_read_row_classified': classified == counts['read_rows'], 'hacl_set_difference': fact_diff,
              'hacl_timestamp_observations_mismatches': value_mismatches, 'event_mismatch_examples': errors,
              'database_unchanged': before == digest(database), 'labels_used': False,
              'csv_scope': 'all_rows' if config.get('detailed_output') else 'anomalies_only_when_present',
              'scope': '检查读取范围内全部网络记录；读取上限不等于整个数据集覆盖。'}
    result['passed'] = (result['every_read_row_classified'] and fact_diff['match'] and not value_mismatches
                        and not counts['event_mismatches'] and not counts['unexpected_stored_events']
                        and stored_count == counts['accepted_new'] + counts['accepted_duplicate'] and result['database_unchanged'])
    save_json(output / 'coverage.json', result)
    return result


def check_fact_provenance(database: Path, config: dict, output: Path) -> dict:
    """目标：逐事实检查参数、映射、来源和快照证据；输入 SQLite/配置/输出；输出 dict。"""
    mapping = read_json(database.parent / 'atom_mapping.json')
    counts, rows, cache, file_lines = Counter(), [], {}, {}
    all_rows = load_facts(database)
    origin = min(row[3] for row in all_rows)
    for text, predicate, arguments, ts, evidence, observations in tqdm(all_rows, desc='A 事实来源', unit='fact'):
        args, ev, issues = tuple(json.loads(arguments)), json.loads(evidence), []
        if predicate not in ARITIES or len(args) != ARITIES.get(predicate) or parse_fact(text) != (predicate, args):
            issues.append('arity_or_literal')
        if any(a not in mapping or encoded(mapping[a]) != a for a in args):
            issues.append('atom_mapping')
        source = Path(ev.get('raw_ref', ''))
        path = source if source.is_absolute() else ROOT / source
        if predicate == 'attackerLocated':
            if [mapping.get(a) for a in args] != [config['attacker_host']] or not ev.get('not_inferred_from_attack_labels'):
                issues.append('seed_hypothesis')
        elif not ev.get('raw_ref') or not path.is_file():
            issues.append('missing_source')
        elif predicate == 'hasAccount' and path.name == 'passwd':
            if path not in file_lines:
                file_lines[path] = path.read_text(errors='replace').splitlines()
            index = int(ev.get('line', 0)) - 1
            lines = file_lines[path]
            if not 0 <= index < len(lines) or lines[index].split(':')[0] != mapping.get(args[1]):
                issues.append('passwd_line')
        elif predicate == 'hostServiceInfo':
            if path not in cache:
                document = read_json(path)
                cache[path] = {'services': document.get('ansible_facts', {}).get('services', {}), 'snapshot': document.get('ansible_facts', {}).get('date_time', {}).get('iso8601')}
            info = cache[path]
            ports, user_file = ROOT / ev.get('ports_config', ''), ROOT / ev.get('user_config', '')
            if not any(v.get('state') in ('running', 'active') for n, v in info['services'].items() if n in ('apache2', 'apache2.service')):
                issues.append('apache_not_running')
            if not ports.is_file() or not user_file.is_file():
                issues.append('service_configuration_missing')
            else:
                # 同时核对运行用户和带 IfModule 条件的端口，不单凭流量猜服务。
                principal = re.search(r'^\s*export\s+APACHE_RUN_USER=([a-zA-Z0-9_-]+)\s*$', user_file.read_text(), re.M)
                enabled = {p.stem for p in (ports.parent / 'mods-enabled').glob('*.load')}
                stack, listening = [], set()
                for line in ports.read_text().splitlines():
                    conditional = re.match(r'\s*<IfModule\s+(\S+)>', line)
                    if conditional:
                        stack.append(conditional[1].replace('_module', '').replace('mod_', '').replace('.c', '') in enabled)
                    elif re.match(r'\s*</IfModule>', line):
                        if stack:
                            stack.pop()
                    else:
                        match = re.match(r'\s*Listen\s+(?:[0-9.]+:)?(\d+)\s*$', line)
                        if match and all(stack):
                            listening.add(match[1])
                if not principal or principal[1] != mapping.get(args[4]) or mapping.get(args[3]) not in listening:
                    issues.append('service_binding')
        if ev.get('snapshot_time'):
            expected = origin if config.get('configuration_time') == 'initial' else max(origin, iso_us(ev['snapshot_time']))
            if ts != expected:
                issues.append('snapshot_visibility_time')
        if observations < 1:
            issues.append('observations')
        counts[predicate] += 1
        rows.append({'fact': text, 'source': ev.get('raw_ref', ''), 'passed': not issues, 'issues': ';'.join(issues)})
    exported = rows if config.get('detailed_output') else [r for r in rows if not r['passed']]
    if exported:
        save_csv(output / 'fact_provenance.csv', exported, ['fact', 'source', 'passed', 'issues'])
    result = {'facts': len(rows), 'by_type': dict(counts), 'passed': all(r['passed'] for r in rows),
              'missing_types': sorted(set(ARITIES) - set(counts)),
              'scope': '来源及契约核验；缺少的真实证据不自动补齐，不等于证明所有安全语义。'}
    save_json(output / 'provenance_summary.json', result)
    return result


def graph_support(network: nx.DiGraph, traces: set) -> dict:
    """目标：独立检查图的全部 AND 支持边；输入 DiGraph/trace_key set；输出 dict。"""
    actual, invalid = set(), []
    for node, data in network.nodes(data=True):
        if data.get('dtype') == 'AND':
            if any(network.nodes[n].get('dtype') == 'AND' for n in (*network.predecessors(node), *network.successors(node))):
                invalid.append(str(node))
            actual.add((tuple(sorted(network.nodes[n]['fact'] for n in network.predecessors(node))),
                        data['fact'], tuple(sorted(network.nodes[n]['fact'] for n in network.successors(node)))))
    expected_facts = {s for body, _, head in traces for s in (*body, *head)}
    expected_heads = {s for _, _, head in traces for s in head}
    actual_facts = {d.get('fact') for _, d in network.nodes(data=True) if d.get('dtype') != 'AND'}
    incorrect_types = [str(n) for n, d in network.nodes(data=True) if d.get('dtype') != 'AND'
                       and d.get('dtype') != ('OR' if d.get('fact') in expected_heads else 'LEAF')]
    expected_edges = sum(len(body) + len(head) for body, _, head in traces)
    comparison = compare_sets(actual, traces)
    return {'passed': comparison['match'] and actual_facts == expected_facts and not invalid and not incorrect_types and network.number_of_edges() == expected_edges,
            'application_difference': comparison, 'fact_difference': compare_sets(actual_facts, expected_facts),
            'expected_edges': expected_edges, 'actual_edges': network.number_of_edges(), 'invalid_rule_links': invalid, 'incorrect_fact_types': incorrect_types}


def verify_previous_run(run: Path, output: Path) -> dict:
    """目标：重算旧 S1 最终结果并核对导出；输入旧运行/新报告目录；输出 dict。"""
    database = run / 'prepared/evidence.sqlite'
    checksum = digest(database)
    summary = read_json(run / 'replay/summary.json')
    config = read_json(run / 'prepared/preparation_config.json')
    rows = load_facts(database)
    records = [(row[1], tuple(json.loads(row[2]))) for row in rows]
    print('A 重新计算旧输入最终闭包；不覆盖旧结果。', flush=True)
    incremental, view, traces = run_engine(records)
    cold, cold_view, cold_traces = run_engine(records, cold=True)
    old = run / 'replay/final'
    with (old / 'known_facts.csv').open(encoding='utf-8-sig', newline='') as stream:
        old_known = {(r['predicate'], tuple(json.loads(r['arguments']))) for r in csv.DictReader(stream)}
    with (run / 'replay/traces.jsonl').open(encoding='utf-8') as stream:
        old_traces = set()
        for line in stream:
            if line.strip():
                record = json.loads(line)
                old_traces.add(trace_key([record['conditions'], record['rule'], record['conclusions']]))
    checks = {'recorded_database_sha256': checksum == summary['database_sha256'],
              'fresh_incremental_vs_old_facts': compare_sets(set(incremental.id2prop.values()), old_known),
              'fresh_cold_vs_incremental_facts': compare_sets(set(cold.id2prop.values()), set(incremental.id2prop.values())),
              'fresh_traces_vs_old': compare_sets(traces, old_traces), 'fresh_cold_vs_incremental_traces': compare_sets(traces, cold_traces),
              'fresh_vs_old_canonical_graph': canonical_graph(view.graph) == (read_json(old / 'canonical_graph.json')
                  if (old / 'canonical_graph.json').is_file() else canonical_graph(nx.read_graphml(old / 'attack_graph.graphml'))),
              'cold_vs_incremental_graph': canonical_graph(view.graph) == canonical_graph(cold_view.graph),
              'graphml_readback': canonical_graph(nx.read_graphml(old / 'attack_graph.graphml')) == canonical_graph(view.graph),
              'graph_support': graph_support(view.graph, traces)}
    # 精简模式不保存GML；存在时仍校验，缺省时依靠GraphML读回检查。
    if (old / 'attack_graph.gml').is_file():
        checks['gml_readback'] = canonical_graph(nx.read_gml(old / 'attack_graph.gml')) == canonical_graph(view.graph)
    facts_dir = run / 'replay/facts'
    parts = [facts_dir / 'initial.P', *sorted(facts_dir.glob('delta_*.P'))]
    union, duplicate, cumulative_checks = set(), 0, []
    with (run / 'replay/metrics.csv').open(encoding='utf-8-sig', newline='') as stream:
        old_metrics = list(csv.DictReader(stream))
    width, origin = config['window_minutes'] * 60_000_000, min(r[3] for r in rows)
    for index, part in enumerate(parts):
        items = [parse_fact(line) for line in part.read_text().splitlines() if line.strip()]
        duplicate += len(items) - len(set(items)) + len(union & set(items))
        union.update(items)
        cumulative_file = facts_dir / f'cumulative_{index:04d}.P'
        stored = ({parse_fact(s) for s in cumulative_file.read_text().splitlines() if s.strip()}
                  if cumulative_file.is_file() else None)
        expected = {(r[1], tuple(json.loads(r[2]))) for r in rows if r[3] < origin + (index + 1) * width}
        metric = old_metrics[index] if index < len(old_metrics) else {}
        metric_matches = (metric.get('window') == str(index) and metric.get('new_input_facts') == str(len(items))
                          and metric.get('cumulative_input_facts') == str(len(expected)))
        snapshot_file = run / 'replay/snapshots' / f'{index:04d}' / 'attack_graph.graphml'
        if snapshot_file.is_file():
            snapshot = nx.read_graphml(snapshot_file)
            metric_matches = metric_matches and metric.get('graph_nodes') == str(len(snapshot)) and metric.get('graph_edges') == str(snapshot.number_of_edges())
        cumulative_checks.append({'window': index, 'passed': union == expected and (stored is None or stored == expected) and metric_matches,
                                  'stored_cumulative_export_checked': stored is not None})
    checks['all_delta_union'] = union == set(records) and duplicate == 0
    checks['metrics_window_count'] = len(old_metrics) == len(parts) == int(summary['windows'])
    checks['cumulative_prefixes'] = cumulative_checks
    checks['database_unchanged'] = checksum == digest(database)
    booleans = [v if isinstance(v, bool) else v.get('match', v.get('passed', False)) for k, v in checks.items() if k != 'cumulative_prefixes']
    result = {'passed': all(booleans) and all(c['passed'] for c in cumulative_checks), 'checks': checks,
              'input_facts': len(records), 'known_facts': len(old_known), 'graph_nodes': len(view.graph), 'graph_edges': view.graph.number_of_edges()}
    save_json(output / 'previous_s1_verification.json', result)
    return result


def verify_three_phases(previous: Path, database: Path, output: Path) -> dict:
    """目标：复核 P1/P2/P3 和十条原始日志；输入旧增量目录/数据库/报告目录；输出 dict。"""
    design = read_json(previous / 'design.json')
    rows, checks, graphs, expected_traces = load_facts(database), [], {}, {}
    width = int(design['window_hours']) * 3_600_000_000
    origin = min(r[3] for r in rows)
    prior_nodes, prior_edges = set(), set()
    for index in range(3):
        name = f'P{index + 1}'
        prefix = [(r[1], tuple(json.loads(r[2]))) for r in rows if r[3] < origin + (index + 1) * width]
        rebuilt, view, traces = run_engine(prefix, cold=True)
        graphs[name], expected_traces[name] = view.graph, traces
        actual = canonical_graph(view.graph)
        nodes, edges = set(actual['nodes']), {tuple(e) for e in actual['edges']}
        saved = read_json(previous / 'phases' / f'{name}.json')
        stored_facts = {parse_fact(s) for s in (previous / 'facts' / f'{name}_cumulative.P').read_text().splitlines() if s.strip()}
        stored_delta = {parse_fact(s) for s in (previous / 'facts' / f'{name}_delta.P').read_text().splitlines() if s.strip()}
        delta_expected = {(r[1], tuple(json.loads(r[2]))) for r in rows if origin + index * width <= r[3] < origin + (index + 1) * width}
        check = {'phase': name, 'graph_matches_rebuild': actual == canonical_graph(nx.read_graphml(previous / 'graphs' / f'{name}.graphml')),
                 'cumulative_facts_match': stored_facts == set(prefix), 'delta_facts_match': stored_delta == delta_expected,
                 'new_nodes_match': nodes - prior_nodes == set(saved['new_semantic_nodes']),
                 'new_edges_match': edges - prior_edges == {tuple(e) for e in saved['new_semantic_edges']},
                 'recorded_counts_match': saved['graph_nodes'] == len(nodes) and saved['graph_edges'] == len(edges)
                     and saved['cumulative_input_facts'] == len(prefix) and saved['new_input_facts'] == len(delta_expected)
                     and saved['derived_facts'] == len(set(rebuilt.id2prop.values()) - set(prefix)),
                 'nodes': len(nodes), 'edges': len(edges)}
        check['passed'] = all(check[k] for k in ('graph_matches_rebuild', 'cumulative_facts_match', 'delta_facts_match', 'new_nodes_match', 'new_edges_match', 'recorded_counts_match'))
        checks.append(check)
        prior_nodes, prior_edges = nodes, edges
    samples = [json.loads(s) for s in (previous / 'logs10/records.jsonl').read_text().splitlines() if s.strip()]
    requests = defaultdict(dict)
    for sample in samples:
        requests[ROOT / sample['evidence']['raw_ref']][int(sample['evidence']['line'])] = sample
    raw_checks = {}
    for path, requested in requests.items():
        with path.open(encoding='utf-8', newline='') as stream:
            header = stream.readline().rstrip('\r\n')
            keys = [re.sub(r':\d+$', '', re.sub(r'^#(?:\d+#)?', '', n)) for n in next(csv.reader([header]))]
            for number, line in enumerate(stream, 2):
                if number not in requested:
                    continue
                sample = requested[number]
                row = dict(zip(keys, next(csv.reader([line]))))
                evidence = sample['evidence']
                ts = int(Decimal(row['c_first_abs' if evidence['protocol'] == 'udp' else 'first']) * 1000)
                raw_checks[sample['log_id']] = (line.rstrip('\r\n') == sample['raw_record']['raw_line']
                    and row['c_ip'] == evidence['raw_src'] and row['s_ip'] == evidence['raw_dst']
                    and int(row['c_port']) == evidence['src_port'] and int(row['s_port']) == evidence['dst_port']
                    and ts == sample['first_ts_us'])
    log_rows = []
    with readonly(database) as db:
        stored_hacl = {r[0]: (r[1], json.loads(r[2]), r[3]) for r in db.execute("SELECT literal,ts,evidence,observations FROM facts WHERE predicate='hacl'")}
    for sample in samples:
        phase = sample['phase']
        trace = sample['trace']
        key = trace_key([trace['conditions'], trace['rule'], trace['conclusions']])
        stored = stored_hacl.get(sample['fact'])
        first_source_matches = bool(stored and stored[0] == sample['first_ts_us'] and stored[1].get('raw_ref') == sample['evidence']['raw_ref']
                                    and stored[1].get('line') == sample['evidence']['line'] and stored[2] == sample['observations'])
        supported = key in expected_traces[phase] and sample['fact'] in trace['conditions']
        index = int(phase[1:]) - 1
        first_in_phase = origin + index * width <= sample['first_ts_us'] < origin + (index + 1) * width
        before_facts = {d['fact'] for _, d in graphs.get(f'P{index}', nx.DiGraph()).nodes(data=True) if d['dtype'] != 'AND'}
        after_facts = {d['fact'] for _, d in graphs[phase].nodes(data=True) if d['dtype'] != 'AND'}
        new_head = all(head not in before_facts and head in after_facts for head in trace['conclusions'])
        passed = raw_checks.get(sample['log_id'], False) and first_source_matches and supported and first_in_phase and new_head and sample['fact'] not in before_facts and sample['fact'] in after_facts
        log_rows.append({'log_id': sample['log_id'], 'phase': phase, 'raw_matches': raw_checks.get(sample['log_id'], False),
                         'first_source_matches': first_source_matches, 'official_trace_matches': supported, 'first_in_phase': first_in_phase, 'new_conclusion': new_head, 'passed': passed})
    save_csv(output / 'previous_logs10_recheck.csv', log_rows, ['log_id', 'phase', 'raw_matches', 'first_source_matches', 'official_trace_matches', 'first_in_phase', 'new_conclusion', 'passed'])
    result = {'passed': all(c['passed'] for c in checks) and len(samples) == 10 and all(r['passed'] for r in log_rows)
              and len({s['fact'] for s in samples}) == 10 and len({(s['evidence']['raw_ref'], s['evidence']['line']) for s in samples}) == 10
              and digest(database) == design['source_database_sha256'], 'phases': checks, 'sample_checks': log_rows,
              'timing_note': '只重新核对逻辑与导出，不要求本次耗时等于历史耗时。'}
    save_json(output / 'previous_three_phases_verification.json', result)
    return result
