"""S1 第 7 步：补充检查（方案 5.4）——漏洞复核和格式检查。

漏洞复核：把网络族里出现过的（发行版, 包, 版本）去重，
  - Ubuntu：用现有的 OVAL 匹配代码（data_preprocessing.oval 的 OvalDocument、HostEvaluator）逐条求值有修复版本的测试；
  - Debian：独立重读 OSV 原始记录，按 introduced/fixed 区间重算；
  与生成器漏洞库的候选集逐一对照；再核对每个网络写入的 vulExists 都在候选集中、且 10% 纳入抽样可以复现。
格式检查：每条事实引用的主机、主体都存在；服务端点唯一；攻击场景的主机存在；两个场景都被 MulVAL 跑完（第 4 步之后才有）。
输出：generate_network/<族>/checks/vulnerability_recheck.json、format_check.jsonl、format_summary.json
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step7_check_vulns_format.py --family fitted
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import bz2
import json
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from tqdm import tqdm

from a2b.common import (PROJECT, debian_compare, debian_source, family_dir, is_debian, load_catalog, load_config,
                        read_json, read_jsonl, read_text, write_json)
from a2b.generation.vuln import VulnDB
from data_preprocessing.common import local_name
from data_preprocessing.oval import HostEvaluator, OvalDocument
from data_preprocessing.sampling import candidate_id, selected


def ubuntu_recheck(path: Path, codename: str, items: list[tuple[str, str]], drop: set[str]) -> dict:
    """目标：用现有 OVAL 匹配代码重算 Ubuntu 包版本的受影响 CVE；输入 OVAL 路径、代号、[(包, 版本)]、丢弃的优先级；输出 {(包, 版本): CVE 集合}。"""
    stream = bz2.open(path, 'rb') if path.suffix == '.bz2' else path.open('rb')
    with stream:
        document = OvalDocument(stream)
    wanted = {package for package, _ in items}
    tests_by_package = defaultdict(list)          # 包 → [(测试编号, CVE list, 优先级)]
    objects, variables = document.sections.get('objects', {}), document.sections.get('variables', {})
    for definition in document.definitions.values():
        if definition.get('class') != 'vulnerability':
            continue
        meta = document.metadata(definition)
        priority = next((e.get('priority') for e in definition.iter() if local_name(e.tag) == 'cve'), None)
        if priority in drop:
            continue
        for criterion in definition.iter():
            if local_name(criterion.tag) != 'criterion':
                continue
            test = document.sections.get('tests', {}).get(criterion.get('test_ref'))
            if test is None or local_name(test.tag) != 'dpkginfo_test':
                continue
            if not any(local_name(x.tag) == 'state' for x in test):
                continue                           # 没有修复版本的条目，生成器也不纳入
            obj = objects.get(next((x.get('object_ref') for x in test if local_name(x.tag) == 'object'), ''))
            if obj is None:
                continue
            field = next((x for x in obj if local_name(x.tag) == 'name'), None)
            if field is None:
                continue
            node = variables.get(field.get('var_ref')) if field.get('var_ref') else None
            names = {v.text for v in node if local_name(v.tag) == 'value'} if node is not None else {field.text}
            state = document.sections.get('states', {}).get(next(x.get('state_ref') for x in test if local_name(x.tag) == 'state'))
            fixed = ''.join(state.itertext()) if state is not None else ''
            for package in names & wanted:
                tests_by_package[package].append((criterion.get('test_ref'), meta['cves'], 'esm' in fixed))
    # 与生成器相同的口径：同一 CVE 有标准仓库的修复时，忽略 ESM 的修复条目
    for package, tests in tests_by_package.items():
        standard = {c for _, cves, esm in tests if not esm for c in cves}
        tests_by_package[package] = [(t, [c for c in cves if not esm or c not in standard], esm) for t, cves, esm in tests]
    result = {}
    for package, version in tqdm(items, desc=f'OVAL 复核 {codename}', unit='项', leave=False):
        evaluator = HostEvaluator(document, {'packages': {package: [{'version': version}]}, 'kernel': '', 'release': codename})
        found = set()
        for test_id, cves, _esm in tests_by_package.get(package, []):
            if evaluator.test(test_id).value is True:
                found.update(cves)
        result[(package, version)] = found
    return result


def debian_recheck(path: Path, number: str, items: list[tuple[str, str]], catalog: dict, tracker: dict, codename: str,
                   drop: set[str]) -> dict:
    """目标：独立重读 Debian OSV，重算包版本的受影响 CVE；输入 zip、版本号、[(包, 版本)]、目录、追踪器、代号、丢弃级别；输出 {(包, 版本): CVE 集合}。"""
    ecosystem = f'Debian:{number}'
    sources = {debian_source(catalog, p) for p, _ in items}
    ranges = defaultdict(list)                     # 源码包 → [(CVE, 引入, 修复)]，来自 CVE-*.json
    advisory = defaultdict(list)                   # 源码包 → [(CVE, 引入, 修复)]，来自 DSA/DLA（只在没有 CVE 记录时用）
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if not name.endswith('.json'):
                continue
            record = json.loads(archive.read(name))
            is_cve = bool(re.match(r'CVE-\d+-\d+$', record.get('id', '')))
            cves = [record['id']] if is_cve else [c for c in record.get('related', []) + record.get('aliases', []) if c.startswith('CVE-')]
            for affected in record.get('affected', []):
                package = affected.get('package', {})
                if package.get('ecosystem') != ecosystem or package.get('name') not in sources:
                    continue
                for block in affected.get('ranges', []):
                    if block.get('type') != 'ECOSYSTEM':
                        continue
                    start = None
                    for event in block.get('events', []):
                        if 'introduced' in event:
                            start = event['introduced']
                        elif 'fixed' in event:
                            for cve in cves:
                                urgency = ((affected.get('ecosystem_specific') or {}).get('urgency')
                                           or tracker.get(package['name'], {}).get(cve, {}).get('releases', {}).get(codename, {}).get('urgency'))
                                if urgency not in drop:
                                    (ranges if is_cve else advisory)[package['name']].append((cve, start, event['fixed']))
                            start = None
    for source, rows in advisory.items():
        own = {cve for cve, _s, _f in ranges.get(source, [])}
        ranges[source].extend(r for r in rows if r[0] not in own)
    result = {}
    for package, version in items:
        found = set()
        for cve, start, fixed in ranges.get(debian_source(catalog, package), []):
            if start not in (None, '0') and debian_compare(version, start) < 0:
                continue
            if debian_compare(version, fixed) < 0:
                found.add(cve)
        result[(package, version)] = found
    return result


def format_check(path: str, scenarios: list[str]) -> dict:
    """目标：检查一个网络的事实引用是否完整、MulVAL 是否跑完；输入网络目录、场景列表；输出结果 dict。"""
    folder = Path(path)
    network = read_json(folder / 'network.json.gz')
    hosts = {h['id'] for h in network['hosts']} | {network['internet']['id']}
    principals = {p['id'] for p in network['principals']}
    problems = []
    for line in read_text(folder / 'facts.P.gz').splitlines():
        match = re.fullmatch(r'(\w+)\((.*)\)\.', line)
        if not match:
            problems.append('无法解析：' + line[:80])
            continue
        predicate, arguments = match[1], match[2].split(',')
        host_positions = {'hacl': [0, 1], 'networkServiceInfo': [0], 'vulExists': [0], 'hasAccount': [1], 'isWebServer': [0],
                          'localFileProtection': [0], 'nfsExportInfo': [0, 3], 'nfsMounted': [0, 2]}.get(predicate, [])
        for position in host_positions:
            if arguments[position] not in hosts:
                problems.append(f'{predicate} 引用了不存在的主机 {arguments[position]}')
        if predicate in ('hasAccount', 'inCompetent', 'competent') and arguments[0] not in principals:
            problems.append(f'{predicate} 引用了不存在的主体 {arguments[0]}')
    endpoints = [tuple(e) for e in network['endpoints']]
    if len(endpoints) != len(set(endpoints)):
        problems.append('服务端点重复')
    for scenario, host in network['scenarios'].items():
        if host not in hosts:
            problems.append(f'场景 {scenario} 的攻击者位置 {host} 不存在')
    mulval = {}
    for scenario in scenarios:
        result_path = folder / f'mulval_{scenario}.json.gz'
        mulval[scenario] = read_json(result_path).get('status') if result_path.is_file() else 'not_run'
        if mulval[scenario] not in ('ok', 'not_run'):
            problems.append(f'MulVAL 场景 {scenario}: {mulval[scenario]}')
    return {'network': network['id'], 'problems': problems[:50], 'n_problems': len(problems), 'mulval': mulval}


def main() -> None:
    """目标：做漏洞复核和格式检查；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', choices=['fitted', 'random'], required=True)
    args = parser.parse_args()
    config, catalog = load_config(args.family), load_catalog()
    root = family_dir(config)
    rows = [r for r in read_jsonl(root / 'manifest.jsonl') if r['status'] in ('generated', 'exists')]
    drop = set(config['vulnerabilities']['drop_priorities'])
    probability = config['vulnerabilities']['candidate_inclusion_probability']
    seed = config['vulnerabilities']['candidate_inclusion_seed']
    vdb = VulnDB()
    items, inclusion = defaultdict(set), Counter()
    formats = []
    for row in tqdm(rows, desc='读取网络', unit='网络'):
        network = read_json(Path(row['path']) / 'network.json.gz')
        for host in network['hosts']:
            for package, version in host['packages'].items():
                items[host['os']].add((package, version))
        for host_id, cve, program, package, version in network['vulnerabilities']:
            host = next(h for h in network['hosts'] if h['id'] == host_id)
            candidates = {c for c, _ in vdb.matches(host['os'], package, version, tuple(sorted(drop)))}
            inclusion['in_candidates' if cve in candidates else 'not_in_candidates'] += 1
            ok = selected(candidate_id(f"{network['id']}/{host_id}", program, version, cve), probability, seed)
            inclusion['sampling_reproduced' if ok else 'sampling_not_reproduced'] += 1
        formats.append(format_check(row['path'], config['scenarios']))
    sources = config['vulnerability_sources']
    tracker_path = PROJECT / sources['debian_tracker']
    tracker = json.loads(tracker_path.read_text(encoding='utf-8')) if tracker_path.is_file() else {}
    recheck = {}
    for os_name, pairs in tqdm(sorted(items.items()), desc='漏洞复核', unit='发行版'):
        pairs = sorted(pairs)
        if os_name not in sources:
            recheck[os_name] = {'package_versions': len(pairs), 'identical': 0, 'different': 0, 'examples': [],
                                'note': '该发行版没有漏洞数据源，生成器也不会给它漏洞'}
            continue
        codename = os_name.split('-', 1)[1]
        if is_debian(os_name):
            expected = debian_recheck(PROJECT / sources[os_name], str(config['debian_versions'][os_name]), pairs, catalog,
                                      tracker, codename, drop)
        else:
            expected = ubuntu_recheck(PROJECT / sources[os_name], codename, pairs, drop)
        same, differ, examples = 0, 0, []
        for package, version in pairs:
            generator = {c for c, _ in vdb.matches(os_name, package, version, tuple(sorted(drop)))}
            if generator == expected[(package, version)]:
                same += 1
            else:
                differ += 1
                if len(examples) < 20:
                    examples.append({'package': package, 'version': version,
                                     'only_generator': sorted(generator - expected[(package, version)])[:10],
                                     'only_recheck': sorted(expected[(package, version)] - generator)[:10]})
        recheck[os_name] = {'package_versions': len(pairs), 'identical': same, 'different': differ, 'examples': examples}
    out = root / 'checks'
    write_json(out / 'vulnerability_recheck.json', {'by_os': recheck, 'inclusion': dict(inclusion)})
    with (out / 'format_check.jsonl').open('w', encoding='utf-8') as stream:
        for row in formats:
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
    summary = {'networks': len(formats), 'networks_with_problems': sum(1 for f in formats if f['n_problems']),
               'mulval_status': dict(Counter(s for f in formats for s in f['mulval'].values())),
               'vulnerability_recheck': {k: {x: v[x] for x in ('package_versions', 'identical', 'different')} for k, v in recheck.items()},
               'inclusion': dict(inclusion)}
    write_json(out / 'format_summary.json', summary)
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
