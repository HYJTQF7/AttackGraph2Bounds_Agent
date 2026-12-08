"""Compare original-evidence coverage and audit vulExists without resampling.

Run this file in the VS Code terminal. It retains only an evidence JSONL, one
JSON report and a short README in data/ait/inference_coverage/. No training,
downloads, per-window graph batch or modification of the frozen assignment occurs.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from data_preprocessing.ait_evidence import collect_ait_evidence
from data_preprocessing.common import read_jsonl, reference, sha256, source_path, stable_hash, write_json, write_jsonl
from data_preprocessing.cns_graph import load_canonical_window, open_readonly
from data_preprocessing.derived_binding import load_binding_schema
from data_preprocessing.derived_fact import parse_literal
from data_preprocessing.services import program_name
from MulVAL.generate_groundtruth import canonical_fact, decode_trace, infer, literal, prepare_window


def vulnerability_key(row: dict) -> tuple[str, ...]:
    """目标：规范并检查漏洞五元组；输入JSONL记录dict；输出五个str组成的tuple，异常输入报错。"""
    args = row.get('arguments', [])
    if row.get('predicate') != 'vulExists' or len(args) != 5 or not all(isinstance(v, str) and v for v in args):
        raise ValueError('Expected a ground vulExists/5 record')
    host, cve, program, exploit, impact = args
    if not re.fullmatch(r'CVE-\d{4}-\d{4,}', cve.upper()):
        raise ValueError('Invalid CVE identifier: ' + cve)
    return host, cve.upper(), program_name(program.strip().lower()), exploit, impact


def recheck_support(project: Path, document: dict, key: tuple, support: dict, cache: dict) -> tuple[bool | None, str]:
    """目标：重放已选漏洞的本地OVAL/CPE依据；输入项目Path、快照/证据/缓存dict、五元组；输出三值结果及原因str。"""
    from data_preprocessing.cpe import cpe_matches, has_extra_cpe_conditions
    from data_preprocessing.oval import HostEvaluator, OvalDocument

    basis = support.get('basis')
    if basis == 'ubuntu_oval_criteria':
        path = source_path(support['xml'], project)
        ref = reference(path, project)
        if ref not in cache.setdefault('sources', {}):
            cache['sources'][ref] = sha256(path)
        documents = cache.setdefault('oval_documents', {})
        if ref not in documents:
            documents[ref] = OvalDocument(path)
        oval = documents[ref]
        definition = support.get('definition')
        if definition not in oval.definitions or key[1] not in oval.metadata(oval.definitions[definition])['cves']:
            return False, 'OVAL definition does not reference this CVE'
        evaluators = cache.setdefault('evaluators', {})
        identity = key[0], ref
        if identity not in evaluators:
            facts = document.get('ansible_facts', {})
            asset = {'distribution': facts.get('distribution', ''), 'release': facts.get('distribution_release', ''),
                     'os_version': facts.get('distribution_version', ''), 'kernel': facts.get('kernel', ''),
                     'packages': facts.get('packages', {})}
            evaluators[identity] = HostEvaluator(oval, asset)
        verdict = evaluators[identity].definition(definition)
        if verdict.value is not True:
            return verdict.value, 'OVAL result is ' + str(verdict.value)
        witness = support.get('oval_test_evidence', {})
        pairs = {(e.get('name'), e.get('evr')) for e in verdict.evidence}
        return (witness.get('name'), witness.get('evr')) in pairs, 'OVAL criteria and package/kernel witness replay'
    if basis == 'declared_application_NVD_CPE':
        path = source_path(support['cve_record'], project)
        ref = reference(path, project)
        records = cache.setdefault('nvd_records', {})
        if ref not in records:
            records[ref] = json.loads(path.read_text())
            cache.setdefault('sources', {})[ref] = sha256(path)
        record = records[ref]
        if cache['sources'][ref] != support.get('cve_sha256') or record.get('id') != key[1] or record.get('vulnStatus') == 'Rejected':
            return False, 'NVD record identifier/hash/status mismatch'
        product = support.get('package')
        vendor = {'wpdiscuz': 'gvectors', 'owncloud': 'owncloud'}.get(product)
        if vendor is None or has_extra_cpe_conditions(record):
            return None, 'Unsupported application or unresolved extra CPE conditions'
        state, _ = cpe_matches(record, {'cpe_vendor': vendor, 'cpe_product': product,
                                      'upstream_version': str(support['installed_version'])})
        return state == 'upstream_version_candidate', 'Declared application CPE/version replay'
    return None, 'Unsupported recorded matching basis: ' + str(basis)


def inspect_vulnerabilities(project: Path, path: Path, candidates: Path) -> tuple[dict, list[dict]]:
    """目标：核对原始来源/版本并重放已选OVAL/CPE依据；输入三个Path；输出审计dict及记录list，不遍历匹配新CVE。"""
    rows, full = list(read_jsonl(path)), list(read_jsonl(candidates))
    candidate_keys = {vulnerability_key(row) for row in full}
    keys = [vulnerability_key(row) for row in rows]
    documents, problems, checked, cache, applicability = {}, [], 0, {}, Counter()
    for number, (row, key) in enumerate(zip(rows, keys), 1):
        host, cve, _, _, _ = key
        if key not in candidate_keys:
            problems.append({'line': number, 'problem': 'not_in_original_candidate_pool'})
        if host not in documents:
            source = project / 'data/ait/raw/logs/gather' / host / 'facts.json'
            if not source.is_file():
                raise FileNotFoundError('Missing original host evidence: ' + host)
            documents[host] = json.loads(source.read_text()), sha256(source)
        document, asset_hash = documents[host]
        supports = row.get('evidence', [])
        if not supports:
            problems.append({'line': number, 'problem': 'missing_version_evidence'})
        for support in supports:
            checked += 1
            if support.get('asset_sha256') != asset_hash:
                problems.append({'line': number, 'problem': 'asset_hash_mismatch'})
            package, version = support.get('package'), str(support.get('installed_version', ''))
            installed = document.get('ansible_facts', {}).get('packages', {}).get(package, [])
            versions = {str(p.get('version', '')) for p in installed}
            if support.get('oval_test_evidence', {}).get('basis') == 'observed_running_kernel':
                versions.add(str(document.get('ansible_facts', {}).get('kernel', '')))
            if package == 'owncloud' and document.get('owncloud_version'):
                versions.add(str(document['owncloud_version']))
            versions.update(str(p.get('version', '')) for p in document.get('wp_plugins', [])
                            if p.get('name') == package and p.get('activate'))
            if version not in versions:
                problems.append({'line': number, 'problem': 'installed_version_mismatch', 'package': package})
            valid, reason = recheck_support(project, document, key, support, cache)
            applicability[str(valid)] += 1
            if valid is not True:
                problems.append({'line': number, 'problem': 'applicability_not_proven', 'reason': reason})
    kinds = Counter((key[3], key[4]) for key in keys)
    result = {'status': 'passed' if not problems else 'failed',
              'input_path': reference(path, project), 'input_sha256': sha256(path),
              'fact_count': len(rows), 'unique_fact_count': len(set(keys)),
              'duplicate_count': len(keys) - len(set(keys)),
              'host_count': len({k[0] for k in keys}), 'unique_CVE_count': len({k[1] for k in keys}),
              'signature': 'vulExists(Host,CVE,Program,ExploitMethod,ImpactType)/5',
              'signature_count': 1, 'semantic_kind_count': len(kinds),
              'semantic_kinds': [{'exploit_method': k[0], 'impact_type': k[1], 'facts': n}
                                 for k, n in sorted(kinds.items())],
              'support_records_checked': checked, 'problem_count': len(problems), 'problems': problems[:30],
              'applicability_replay': dict(applicability), 'applicability_sources': cache.get('sources', {}),
              'verification_scope': 'candidate membership, raw host hash, version and replay of selected local OVAL/CPE evidence; not exploit confirmation or independent scanner validation'}
    return result, rows


def union_snapshot(database: Path, requested: list[int] | None) -> tuple[dict, list[int]]:
    """目标：合并指定窗口以减少覆盖检查次数；输入数据库Path及窗口list|None；输出快照dict/窗口list，不生成窗口标签。"""
    with open_readonly(database) as db:
        available = [r[0] for r in db.execute('SELECT window_id FROM windows ORDER BY window_id')]
        chosen = sorted(set(requested)) if requested is not None else available
        if not chosen or not set(chosen).issubset(available):
            raise ValueError('Unknown or empty window selection')
        snapshot = load_canonical_window(database, chosen[0])
        slots = ','.join('?' for _ in chosen)
        snapshot['observed_flows'] = [json.loads(r[0]) for r in db.execute(
            f'SELECT payload FROM observed_flows WHERE window_id IN ({slots}) ORDER BY window_id,flow_id', chosen)]
        snapshot['accessibility'] = [json.loads(r[0]) for r in db.execute(
            f'SELECT payload FROM accessibility WHERE window_id=-1 OR window_id IN ({slots}) ORDER BY window_id,accessibility_id', chosen)]
        hosts = {h['host_id']: h for h in snapshot['hosts']}
        required = {r[k] for r in snapshot['accessibility'] for k in ('src_host_id', 'dst_host_id')}
        required |= {r[k] for r in snapshot['observed_flows'] for k in ('src_host_id', 'dst_host_id')}
        for hid in sorted(required - hosts.keys()):
            row = db.execute('SELECT payload FROM endpoints WHERE host_id=?', (hid,)).fetchone()
            if row is None:
                raise ValueError('Missing CNS endpoint: ' + hid)
            hosts[hid] = json.loads(row[0])
        snapshot['hosts'] = [hosts[k] for k in sorted(hosts)]
    return snapshot, chosen


def use_vulnerabilities(snapshot: dict, rows: list[dict], path: Path) -> dict:
    """目标：将同一份已冻结/全候选配置绑定到CNS；输入快照dict、记录list、来源Path；输出新dict，不抽样。"""
    hosts = {h['name']: h for h in snapshot['hosts'] if h.get('known_host')}
    vulnerabilities = {}
    for number, row in enumerate(rows, 1):
        host, cve, program, exploit, impact = vulnerability_key(row)
        if host not in hosts:
            raise ValueError('Vulnerability host not in CNS: ' + host)
        item = hosts[host]
        key = (host, cve, program, exploit, impact)
        services = [s['service_id'] for s in item['services'] if s['program'] == program]
        vulnerabilities[key] = {'vuln_id': 'vulnerability:' + stable_hash(key), 'host_id': item['host_id'],
            'cve_id': cve, 'program': program, 'exploit_method': exploit, 'impact_type': impact,
            'matched_service': services[0] if services else None, 'source_refs': [{'source': reference(path, PROJECT), 'line': number}]}
    return {**snapshot, 'vulnerabilities': [vulnerabilities[k] for k in sorted(vulnerabilities)]}


def coverage(prepared: dict, schema: dict) -> dict:
    """目标：调用原始规则并区分输入事实与推导结论；输入适配结果/schema dict；输出九类计数及证明摘要dict。"""
    result = infer(prepared['input'], prepared['queries'], timeout=300)
    graph = decode_trace(result, schema['active_rules'], prepared['values'], prepared['hosts'])
    answers, inferred, used_rules, examples = Counter(), Counter(), defaultdict(set), defaultdict(list)
    for answer in result['answers']:
        answers[parse_literal(answer)['predicate']] += 1
    for _, node in graph.nodes(data=True):
        if node['node_type'] == 'OR':
            inferred[node['predicate']] += 1
            if len(examples[node['predicate']]) < 2:
                examples[node['predicate']].append(node['label'])
        elif node['node_type'] == 'AND':
            used_rules[parse_literal(node['conclusion'])['predicate']].add(node['rule_number'])
    counts = {d['derived_fact']: {'ground_answers': answers[d['derived_fact']],
              'inferred_conclusions': inferred[d['derived_fact']],
              'rule_numbers': sorted(used_rules[d['derived_fact']]),
              'examples': examples[d['derived_fact']]} for d in schema['derived_facts']}
    return {'predicates': counts, 'inferred_predicate_type_count': sum(n > 0 for n in inferred.values()),
            'input_predicate_counts': dict(Counter(parse_literal(t)['predicate'] for t in prepared['facts'])),
            'native_graph_conversion_verified': graph.graph['native_conversion_verified'],
            'native_duplicate_rule_instances': graph.graph['native_duplicate_rule_instances'],
            'nodes': graph.number_of_nodes(), 'edges': graph.number_of_edges()}


def verify_evidence_export(snapshot: dict, bundle: dict, prepared: dict) -> dict:
    """目标：逐条确认原始证据已进入推理输入；输入三个dict；输出各类核对计数dict，漏项时报错。"""
    names = {h['name']: prepared['names'][h['host_id']] for h in snapshot['hosts'] if h.get('known_host')}
    actual, checks = set(prepared['facts']), {}
    for category in ('accounts', 'network_services', 'file_permissions', 'client_applications'):
        expected = set()
        for row in bundle[category]:
            if row['host'] not in names:
                raise ValueError('Evidence host missing from CNS: ' + row['host'])
            host = names[row['host']]
            if category == 'accounts':
                term = literal('hasAccount', [row['principal_id'], host, row['account']])
            elif category == 'network_services':
                term = literal('networkServiceInfo', [host, row['program'], row['protocol'], row['port'], row['account']])
            elif category == 'file_permissions':
                term = literal('localFileProtection', [host, row['account'], row['access'], row['path']])
            else:
                term = literal('clientProgram', [host, row['program']])
            expected.add(term)
        missing = expected - actual
        checks[category] = {'source_records': len(bundle[category]), 'unique_expected_facts': len(expected),
                            'exported_facts': len(expected & actual), 'missing_count': len(missing)}
        if missing:
            raise ValueError('Evidence not exported: ' + category + ': ' + repr(sorted(missing)[:3]))
    return {'status': 'passed', 'categories': checks}


def verify_vulnerability_derivation(prepared: dict, schema: dict) -> dict:
    """目标：独立重建vulExists/3+vulProperty并核对原规则的/5结果；输入适配结果/schema dict；输出等价性及三条生成路径dict。"""
    expected, bases, properties = set(), set(), set()
    for term in prepared['facts']:
        parsed = parse_literal(term)
        if parsed['predicate'] != 'vulExists':
            continue
        args = tuple(a['value'] for a in parsed['arguments'])
        expected.add(canonical_fact(term))
        bases.add(args[:3])
        properties.add((args[1], args[3], args[4]))
    # A CVE can have multiple effects. Verify the projection is lossless BEFORE
    # invoking rules; never silently invent a cross-host/product effect combination.
    by_cve = defaultdict(set)
    for cve, exploit, impact in properties:
        by_cve[cve].add((exploit, impact))
    joined = {canonical_fact(literal('vulExists', [h, c, p, e, i]))
              for h, c, p in bases for e, i in by_cve[c]}
    routes = [{'rule_number': n, 'description': rule['description'],
               'premise_predicates': [p['predicate'] for p in rule['body']], 'fired_instances': 0}
              for n, rule in enumerate(schema['active_rules']) if rule['head']['predicate'] == 'vulExists']
    if joined != expected:
        return {'status': 'projection_not_lossless', 'expected_facts': len(expected),
                'extra_from_global_CVE_properties': len(joined - expected), 'routes': routes,
                'note': 'No inferred configuration was published; the original five-tuples remain unchanged.'}
    inputs = sorted({literal('vulExists', list(a)) + '.' for a in bases}
                    | {literal('vulProperty', list(a)) + '.' for a in properties})
    result = infer('\n'.join(inputs) + '\n', 'gt_query(vulExists(_,_,_,_,_)).\n', timeout=300)
    graph = decode_trace(result, schema['active_rules'], prepared['values'], prepared['hosts'])
    actual = set(result['answers'])
    fired = Counter(n['rule_number'] for _, n in graph.nodes(data=True) if n['node_type'] == 'AND')
    for route in routes:
        route['fired_instances'] = fired[route['rule_number']]
    return {'status': 'passed' if actual == expected else 'failed', 'expected_facts': len(expected),
            'derived_facts': len(actual), 'missing_count': len(expected - actual),
            'extra_count': len(actual - expected), 'missing_examples': sorted(expected - actual)[:3],
            'extra_examples': sorted(actual - expected)[:3], 'routes': routes,
            'supported_derivation_route_count': sum(r['fired_instances'] > 0 for r in routes),
            'note': 'Only actual CVE triples and properties are used. No bugHyp or guessed dependsOn facts are added.'}


def main() -> int:
    """目标：在用户终端执行证据补全、覆盖对比及漏洞检查；输入CLI；输出退出码int和三个正式结果文件。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, default=PROJECT / 'data/ait_gnn/cns.sqlite')
    parser.add_argument('--vulnerabilities', choices=['assigned', 'candidates'], default='assigned')
    parser.add_argument('--reachability', choices=['configured', 'observed-allowed'], default='configured')
    parser.add_argument('--attacker', default='attacker_0')
    parser.add_argument('--windows', type=int, nargs='+', help='Default: one union over all existing windows, not 192 graph runs')
    parser.add_argument('--replace', action='store_true', help='Replace only the three results of this audit, without backups')
    args = parser.parse_args()
    out = PROJECT / 'data/ait/inference_coverage'
    filenames = ('evidence_facts.jsonl', 'report.json', 'README.txt')
    if not args.replace and any((out / name).exists() for name in filenames):
        parser.error('Audit output exists; add --replace to replace these three generated files')
    candidates = PROJECT / 'data/ait/vulnerabilities/candidates/vulnerability_facts.jsonl'
    assigned = PROJECT / 'data/vulnerability_facts.jsonl'
    hashes = {reference(p, PROJECT): sha256(p) for p in (args.database, assigned, candidates,
              PROJECT / 'MulVAL/upstream/kb/interaction_rules.P', PROJECT / 'data/derived_fact_schema.yaml',
              Path(__file__), PROJECT / 'MulVAL/generate_groundtruth.py',
              PROJECT / 'data_preprocessing/ait_evidence.py', PROJECT / 'data_preprocessing/derived_binding.py')}
    schema = load_binding_schema(PROJECT / 'data/derived_fact_schema.yaml')
    source = assigned if args.vulnerabilities == 'assigned' else candidates
    print('[1/5] Check recorded vulnerability sources and installed versions', flush=True)
    audit, rows = inspect_vulnerabilities(PROJECT, source, candidates)
    if audit['status'] != 'passed' or audit['duplicate_count']:
        raise ValueError('Vulnerability source audit failed: ' + json.dumps(audit, ensure_ascii=False))
    snapshot, selected = union_snapshot(args.database, args.windows)
    if args.vulnerabilities == 'assigned':
        names = {h['host_id']: h.get('name') for h in snapshot['hosts']}
        from_cns = {(names[v['host_id']], v['cve_id'], v['program'], v['exploit_method'], v['impact_type'])
                    for v in snapshot['vulnerabilities']}
        if from_cns != {vulnerability_key(r) for r in rows}:
            raise ValueError('Existing CNS and frozen vulnerability assignment disagree')
    snapshot = use_vulnerabilities(snapshot, rows, source)
    bundle = collect_ait_evidence(PROJECT)
    baseline = prepare_window(snapshot, schema, args.reachability, args.attacker)
    supplemented = prepare_window(snapshot, schema, args.reachability, args.attacker, evidence=bundle)
    export_audit = verify_evidence_export(snapshot, bundle, supplemented)
    base_vul = {f for f in baseline['facts'] if f.startswith('vulExists(')}
    new_vul = {f for f in supplemented['facts'] if f.startswith('vulExists(')}
    if base_vul != new_vul:
        raise ValueError('Raw evidence supplementation must not change vulnerability allocation')
    print('[2/5] Infer baseline with the original MulVAL rules', flush=True)
    before = coverage(baseline, schema)
    print('[3/5] Infer with original-evidence prerequisites', flush=True)
    after = coverage(supplemented, schema)
    print('[4/5] Independently derive and compare vulExists/5', flush=True)
    derivation = verify_vulnerability_derivation(supplemented, schema)
    for path, old in hashes.items():
        if sha256(PROJECT / path) != old:
            raise ValueError('An input changed during the audit: ' + path)
    for path, old in bundle['sources'].items():
        if sha256(PROJECT / path) != old:
            raise ValueError('Raw evidence changed during the audit: ' + path)
    for path, old in audit['applicability_sources'].items():
        if sha256(PROJECT / path) != old:
            raise ValueError('Vulnerability evidence changed during the audit: ' + path)
    print('[5/5] Save the final evidence and report', flush=True)
    before_counts = before['predicates']
    changes = {p: {'before': before_counts[p]['inferred_conclusions'], 'after': row['inferred_conclusions']}
               for p, row in after['predicates'].items()}
    report = {'status': 'passed' if derivation['status'] == 'passed' else 'completed_with_findings',
              'scope': 'period-union coverage diagnostic; not a temporal training ground truth',
              'window_ids': selected, 'vulnerability_mode': args.vulnerabilities,
              'reachability': args.reachability, 'attacker': args.attacker,
              'input_sha256': hashes, 'raw_evidence_sha256': bundle['sha256'], 'raw_sources': bundle['sources'],
              'raw_evidence_counts': {k: len(bundle[k]) for k in
                                     ('accounts', 'network_services', 'file_permissions', 'client_applications')},
              'unresolved': bundle['unresolved'], 'missing_evidence': bundle['missing_evidence'],
              'time_policy': bundle['time_policy'],
              'service_identity_semantics': 'Snapshot listener privilege in original MulVAL abstraction; Apache worker identity from configuration. No successful root login or exploitation is asserted.',
              'vulnerability_allocation_unchanged': True, 'vulnerability_audit': audit,
              'evidence_export_audit': export_audit,
              'vulExists_derivation': derivation, 'before': before, 'after': after,
              'coverage_change': changes, 'not_performed': ['CVE downloads', 'full candidate rematching', 'resampling',
              'synthetic rule-coverage augmentation', 'per-window GraphML/SVG regeneration', 'model training']}
    evidence_rows = []
    for category in ('accounts', 'network_services', 'file_permissions', 'client_applications'):
        evidence_rows.extend({'category': category, **row} for row in bundle[category])
    write_jsonl(out / 'evidence_facts.jsonl', evidence_rows)
    write_json(out / 'report.json', report)
    lines = ['AIT original-evidence inference coverage', '',
             'Scope: one union over the selected windows, not per-window temporal ground truth.',
             'No resampling. The frozen 10% assignment and existing GroundTruth graphs are unchanged.',
             'evidence_facts.jsonl: reusable source-backed prerequisites; no generated attack labels.',
             'report.json: before/after original-rule inference and vulExists validation.',
             'File permissions are deployment declarations, not a new runtime filesystem scan.', '',
             f"Evidence export audit: {export_audit['status']} (every extracted record checked against the actual input).",
             f"Vulnerability facts: {audit['fact_count']}; distinct CVEs: {audit['unique_CVE_count']}; hosts: {audit['host_count']}",
             f"Source/version support checks replayed: {audit['support_records_checked']}; problems: {audit['problem_count']}",
             'vulExists has one five-argument conclusion signature; its /3 form is a reconstruction input.',
             f"vulExists semantic combinations: {audit['semantic_kind_count']}",
             *[f"  {row['exploit_method']} + {row['impact_type']}: {row['facts']}"
               for row in audit['semantic_kinds']],
             f"vulExists independent derivation: {derivation['status']}",
             *[f"  Rule {row['rule_number']} ({'+'.join(row['premise_predicates'])}): {row['fired_instances']} instances"
               for row in derivation['routes']], '',
             f"Main comparison: {after['inferred_predicate_type_count']} inferred predicate types after supplementation.",
             'vulExists is supplied to that comparison, so its new-OR count is zero; its derivation is checked separately above.',
             'Counts below are unique inferred conclusions, not input counts or rule-instance counts.',
             'The original native converter and this converter match after identical semantic proof deduplication.', '',
             'Predicate: inferred conclusions before -> after']
    lines += [f"{p}: {r['before']} -> {r['after']}" for p, r in changes.items()]
    (out / 'README.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(json.dumps({'status': report['status'], 'semantic_kinds': audit['semantic_kinds'],
          'vulExists_derivation': derivation['status'], 'coverage_change': changes,
          'output': str(out)}, ensure_ascii=False, indent=2), flush=True)
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
