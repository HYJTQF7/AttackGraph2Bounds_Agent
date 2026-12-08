"""Partition original AIT NetFlow by evidenced configuration states, without writing copies.

Physical topology and VPN address ownership are separate. Ordinary traffic activity
does not create a topology change. Returned line indices allow exact data reuse.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
import copy
import csv
from datetime import datetime, timezone
from decimal import Decimal
import ipaddress
import json
from pathlib import Path
import re

from tqdm import tqdm

from .common import reference, sha256, stable_hash, utc
from .cns_graph import open_readonly
from .cns_state import accessibility, canonical_ip, endpoint, identifier, read_vpn_bindings
from .network import NetworkModel, normalized_header


def topology_signature(state: dict, active: list[dict] | None = None) -> str:
    """目标：识别结构/策略状态；输入状态dict及VPN列表；输出str，不把流量活跃度或漏洞当作拓扑变化。"""
    return stable_hash({'hosts': [(h['host_id'], sorted(h['ips'])) for h in state['hosts']],
                        'subnets': state['topology']['subnets'], 'links': state['topology']['links'],
                        'routes': state['topology']['routes'], 'firewall': state['firewall_rules'],
                        'vpn': sorted((b['host_id'], b['ip']) for b in active or [])})


def topology_intervals(project: Path, database: Path, mode: str = 'physical') -> tuple[list[dict], dict, list[dict], dict]:
    """目标：按有证据的状态边界划分时段；输入两个Path及模式str；输出区间list、状态dict、租约list、审计dict。"""
    with open_readonly(database) as db:
        windows = db.execute('SELECT start_us,end_us,base_state_version FROM windows ORDER BY start_us').fetchall()
        states = {key: json.loads(payload) for key, payload in db.execute('SELECT state_version,payload FROM states')}
        recorded = [json.loads(r[0]) for r in db.execute('SELECT payload FROM temporal_ip_bindings ORDER BY start_us,binding_id')]
    if not windows or any(a[1] != b[0] for a, b in zip(windows, windows[1:])):
        raise ValueError('CNS time coverage must be nonempty and contiguous')
    start, finish = windows[0][0], windows[-1][1]
    owners = {ip: h['host_id'] for h in states[windows[0][2]]['hosts'] for ip in h['ips']}
    replayed, _ = read_vpn_bindings(project, owners, finish)
    if sorted(recorded, key=lambda b: b['binding_id']) != sorted(replayed, key=lambda b: b['binding_id']):
        raise ValueError('Packaged VPN log and CNS temporal bindings disagree')
    physical, previous = [], None
    for begin, end, version in windows:
        signature = topology_signature(states[version])
        if signature == previous:
            physical[-1]['end_us'] = end
        else:
            physical.append({'start_us': begin, 'end_us': end, 'base_state_version': version,
                             'physical_signature': signature})
        previous = signature
    result = []
    for period in physical:
        cuts = {period['start_us'], period['end_us']}
        if mode == 'vpn':
            cuts.update(b[k] for b in recorded for k in ('start_us', 'end_us')
                        if period['start_us'] < b[k] < period['end_us'])
        points = sorted(cuts)
        for begin, end in zip(points, points[1:]):
            active = [b for b in recorded if b['start_us'] <= begin < b['end_us']]
            signature = topology_signature(states[period['base_state_version']], active if mode == 'vpn' else None)
            if result and result[-1]['topology_signature'] == signature and result[-1]['end_us'] == begin:
                result[-1]['end_us'] = end
                continue
            result.append({**period, 'start_us': begin, 'end_us': end, 'topology_signature': signature,
                           'active_vpn_bindings': active if mode == 'vpn' else []})
    for index, item in enumerate(result):
        item['partition_id'] = index
    audit = {'mode': mode, 'start_time': utc(start), 'end_time': utc(finish),
             'physical_state_count': len(physical), 'physical_change_count': len(physical) - 1,
             'vpn_binding_count': len(recorded), 'partition_count': len(result),
             'interpretation': 'Recorded physical snapshots are retrospective assumptions; no claim of complete historical topology.',
             'vpn_interpretation': 'Address ownership sessions, not permission to reach arbitrary LAN hosts.'}
    return result, states, recorded, audit


def audit_network_logs(project: Path, state: dict, start: int, finish: int) -> dict:
    """目标：核查原始系统日志中的网络变更线索；输入项目Path、状态dict及微秒int；输出有限证据审计dict。"""
    known = {h['name']: set(h['ips']) for h in state['hosts']}
    year = datetime.fromtimestamp(start / 1e6, timezone.utc).year
    candidates, contradictions, sources, count = [], [], {}, 0
    root = project / 'data/ait/raw/logs/gather'
    for path in sorted(root.glob('*/logs/*')):
        if not path.is_file() or not path.name.startswith(('syslog', 'messages', 'shorewall-init.log')):
            continue
        sources[reference(path, project)] = sha256(path)
        host = path.parent.parent.name
        for number, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
            count += 1
            try:
                t = datetime.strptime(line[:15], '%b %d %H:%M:%S').replace(year=year, tzinfo=timezone.utc)
            except ValueError:
                continue
            if not start <= int(t.timestamp() * 1e6) < finish:
                continue
            bound = re.search(r'\bdhclient\b.*\bbound to ([0-9.]+)', line)
            signal = re.search(r'(?i)(link is (?:up|down)|shorewall.*(?:start|stop|restart|compil))', line)
            if not bound and not signal:
                continue
            item = {'host': host, 'time': t.isoformat(), 'source': reference(path, project), 'line': number,
                    'kind': 'dhcp_bound' if bound else 'network_runtime_signal'}
            if bound:
                item['ip'] = bound[1]
                if bound[1] not in known.get(host, set()):
                    contradictions.append(item)
            if len(candidates) < 40:
                candidates.append(item)
    return {'files_scanned': len(sources), 'lines_scanned': count, 'source_sha256': sources,
            'signals': candidates, 'unresolved_physical_address_changes': contradictions,
            'meaning': 'A restart/link signal alone does not establish a changed topology or firewall ruleset.'}


def line_ranges(numbers: list[int]) -> list[list[int]]:
    """目标：压缩原始行号索引；输入递增int列表；输出闭区间列表，包含重复内容行的各个来源行。"""
    result = []
    for value in numbers:
        if result and result[-1][1] + 1 == value:
            result[-1][1] = value
        else:
            result.append([value, value])
    return result


def model_for_state(template: NetworkModel, state: dict) -> NetworkModel:
    """目标：绑定该状态的地址/接口/规则；输入模板实例与状态dict；输出独立NetworkModel，不增加许可。"""
    model = copy.deepcopy(template)
    names = {h['host_id']: h['name'] for h in state['hosts']}
    model.ip_hosts = {ip: h['name'] for h in state['hosts'] for ip in h['ips']}
    model.servers = {name: copy.deepcopy(model.servers.get(name, {})) for name in names.values()}
    for hid, name in names.items():
        model.servers[name]['interfaces'] = [
            {'interface': link['interface'], 'address': link['ip'],
             'network': next(s['cidr'] for s in state['topology']['subnets'] if s['subnet_id'] == link['subnet_id'])}
            for link in state['topology']['links'] if link['host_id'] == hid and link.get('interface')]
    for zone, cidr in list(model.zones.items()):
        interface = next((r['tokens'][1] for r in model.tables['interfaces'] if r['tokens'][0] == zone), None)
        current = next((i['network'] for i in model.servers[model.firewall]['interfaces'] if i['interface'] == interface), None)
        if current:
            model.zones[zone] = current
    for table in ('rules', 'policy', 'snat'):
        model.tables[table] = [{'tokens': r['raw_tokens'], 'source': r['source_ref']['source'],
                                'line': r['source_ref']['line']}
                               for r in state['firewall_rules'] if r['table'] == table]
    return model


def scan_partitioned_flows(project: Path, intervals: list[dict], states: dict, bindings: list[dict]) -> tuple[list[dict], dict]:
    """目标：完整扫描三类NetFlow并按状态分组；输入Path/list/dict；输出分区观测list和审计dict，不复制CSV。

    外层遍历源文件，内层按流的开始时间选择唯一左闭右开区间。
    未完成TCP也保留为访问尝试；只有独立配置判定allow的关系可成为hacl。
    """
    raw, template = project / 'data/ait/raw', NetworkModel(project / 'data/ait/raw', project)
    models = {v: model_for_state(template, states[v]) for v in {p['base_state_version'] for p in intervals}}
    owners = {v: {ip: h['host_id'] for h in states[v]['hosts'] for ip in h['ips']} for v in models}
    known_ids = {v: {h['host_id'] for h in states[v]['hosts']} for v in models}
    vpn_ips = {b['ip'] for b in bindings}
    source_port_constrained = {v: any(len(r['tokens']) > 5 and r['tokens'][5] != '-' for r in m.tables.get('rules', []))
                               for v, m in models.items()}
    starts = [p['start_us'] for p in intervals]
    parts = [{'groups': {}, 'accesses': {}, 'endpoints': {}, 'lines': defaultdict(list), 'counts': Counter()} for _ in intervals]
    summary, sources, decisions, endpoints = Counter(), {}, {}, {}
    files = ('tcp_complete.csv', 'tcp_nocomplete.csv', 'udp_complete.csv')
    for filename in files:
        path = raw / 'netflows' / filename
        ref, proto, seen, file_counts = reference(path, project), ('udp' if filename.startswith('udp') else 'tcp'), set(), Counter()
        with path.open(encoding='utf-8-sig', newline='') as stream:
            reader = csv.DictReader(stream)
            reader.fieldnames = [normalized_header(k) for k in reader.fieldnames or []]
            time_field = 'c_first_abs' if proto == 'udp' else 'first'
            if not {'c_ip', 's_ip', 'c_port', 's_port', time_field} <= set(reader.fieldnames):
                raise ValueError('Missing NetFlow fields: ' + ref)
            for number, row in enumerate(tqdm(reader, desc=filename, unit='flow'), 2):
                summary['rows_scanned'] += 1
                file_counts['rows'] += 1
                if None in row:
                    raise ValueError(f'Invalid CSV width: {ref}:{number}')
                try:
                    ts = int(Decimal(row[time_field]) * 1000)
                    src_ip, dst_ip = canonical_ip(row['c_ip']), canonical_ip(row['s_ip'])
                    sport, port = int(row['c_port']), int(row['s_port'])
                    if not 0 <= sport <= 65535 or not 0 <= port <= 65535:
                        raise ValueError('Port out of range')
                except (ValueError, ArithmeticError) as error:
                    raise ValueError(f'Invalid NetFlow {ref}:{number}: {error}') from error
                index = bisect_right(starts, ts) - 1
                if index < 0 or ts >= intervals[index]['end_us']:
                    summary['outside_time_range'] += 1
                    file_counts['outside_time_range'] += 1
                    continue
                summary['partitioned_rows'] += 1
                file_counts['partitioned_rows'] += 1
                part, epoch = parts[index], intervals[index]
                part['lines'][ref].append(number)
                part['counts'][filename] += 1
                content = stable_hash(row)
                if content in seen:
                    part['counts']['exact_duplicates'] += 1
                    summary['exact_duplicates'] += 1
                    continue
                seen.add(content)
                part['counts']['retained_rows'] += 1
                version = epoch['base_state_version']
                def resolve(ip: str) -> tuple:
                    """目标：按分区内的时间绑定端点；输入IP str；输出实体ID与可选dict。"""
                    key = (index, ip)
                    # Physical partitions may contain several VPN ownership periods.
                    if ip in vpn_ips:
                        return endpoint(ip, ts, owners[version], bindings)
                    if key not in endpoints:
                        endpoints[key] = endpoint(ip, ts, owners[version], [])
                    return endpoints[key]
                src, unknown_src = resolve(src_ip)
                dst, unknown_dst = resolve(dst_ip)
                for item in (unknown_src, unknown_dst):
                    if item:
                        part['endpoints'][item['host_id']] = item
                model = models[version]
                key = (version, src_ip, dst_ip, proto, port, sport if source_port_constrained[version] else None)
                if key not in decisions:
                    decisions[key] = model.decision(src_ip, dst_ip, proto, port, sport)
                decision = decisions[key]
                logical_dst = identifier('host', decision['logical_dst'])
                access = accessibility(decision, src, logical_dst if logical_dst in known_ids[version] else dst, 'flow_endpoint_configuration')
                access['observed_dst_host_id'] = dst
                if src_ip in vpn_ips or dst_ip in vpn_ips:
                    access.update(status='unknown', reason='temporal_vpn_route_not_modelled', route_status='unknown', matched_rule_ids=[])
                access['accessibility_id'] = identifier('accessibility', access)
                part['accesses'][access['accessibility_id']] = access
                part['counts']['policy_' + access['status']] += 1
                response = float(row.get('s_pkts_all') or 0) > 0
                part['counts']['response_observed' if response else 'no_response_observed'] += 1
                group_key = (src, dst, proto, port, filename)
                group = part['groups'].setdefault(group_key, {'flow_id': identifier('flow', [index, *group_key]),
                    'src_host_id': src, 'dst_host_id': dst, 'protocol': proto, 'dst_port': port,
                    'connection_class': path.stem, 'src_ports_seen': set(), 'record_count': 0,
                    'first_seen_us': ts, 'last_seen_us': ts, 'source_line_ranges': defaultdict(list), 'raw_refs': []})
                group['src_ports_seen'].add(sport)
                group['record_count'] += 1
                group['first_seen_us'] = min(group['first_seen_us'], ts)
                group['last_seen_us'] = max(group['last_seen_us'], ts)
                group['source_line_ranges'][ref].append(number)
        sources[ref] = {'sha256': sha256(path), **dict(file_counts), 'time_field': time_field,
                        'timestamp_unit': 'milliseconds', 'row_assignment': 'flow start time in [start,end)'}
    for part in parts:
        part['partition'] = {source: {'line_ranges': line_ranges(rows), 'rows': len(rows),
                                     'sha256': sources[source]['sha256'], 'source_total_rows': sources[source]['rows'],
                                     'time_field': sources[source]['time_field']}
                             for source, rows in part.pop('lines').items()}
        for entry in part['partition'].values():
            entry['rows'] = sum(end - begin + 1 for begin, end in entry['line_ranges'])
        part['flows'] = []
        for group in part.pop('groups').values():
            group['src_ports_seen'] = sorted(group['src_ports_seen'])
            group['source_line_ranges'] = {k: line_ranges(v) for k, v in group['source_line_ranges'].items()}
            group['first_seen'], group['last_seen'] = utc(group['first_seen_us']), utc(group['last_seen_us'])
            group['meaning'] = 'observed packets or access attempts, not policy permission or successful exploitation'
            part['flows'].append(group)
        if sum(r['rows'] for r in part['partition'].values()) != sum(part['counts'][f] for f in files):
            raise ValueError('Partition line index does not account for every source row')
    if summary['rows_scanned'] != summary['partitioned_rows'] + summary['outside_time_range']:
        raise ValueError('NetFlow partition is not exhaustive')
    configuration_sources = {reference(path, project): sha256(path) for path in template.source_files}
    return parts, {'counts': dict(summary), 'sources': sources, 'decision_cache_size': len(decisions),
                   'network_configuration_sha256': configuration_sources}


def iter_partition_rows(project: Path, partition: dict):
    """目标：重放GraphML中的原始数据分区；输入项目Path和flow_partition_json解码dict；输出(来源str,行号int,记录dict)生成器。"""
    for source, spec in sorted(partition.items()):
        path = project / source
        if sha256(path) != spec['sha256']:
            raise ValueError('Partition source changed: ' + source)
        ranges, current, found = iter(spec['line_ranges']), None, 0
        current = next(ranges, None)
        with path.open(encoding='utf-8-sig', newline='') as stream:
            for number, row in enumerate(csv.DictReader(stream), 2):
                while current and number > current[1]:
                    current = next(ranges, None)
                if current is None:
                    break
                if number >= current[0]:
                    found += 1
                    yield source, number, row
        if found != spec['rows']:
            raise ValueError('Partition row count changed: ' + source)
