"""CNS 持久状态：主机、服务、拓扑、防火墙、冻结漏洞与有时间证据的 IP 绑定。

本模块不调用推理引擎、不抽样。snapshot 是证据采集时间，并不自动等于生效时间。
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from .common import iso_us, read_jsonl, reference, stable_hash
from .services import program_name


def identifier(kind: str, value: object) -> str:
    """目标：生成稳定实体 ID；输入类型 str、JSON 对象；输出 str，与遍历顺序无关。"""
    return kind + ':' + stable_hash(value)


def canonical_ip(value: str) -> str:
    """目标：统一 IPv4/IPv6 文本；输入 IP str；输出标准 IP str，非法地址报错。"""
    return str(ipaddress.ip_address(value))


def read_vpn_bindings(project: Path, owners: dict[str, str], end_us: int) -> tuple[list[dict], set[Path]]:
    """目标：还原日志明确记录的 VPN 地址租用区间；输入项目 Path、静态 IP 映射、终点 int；输出区间 list 和来源 set。

    无起始证据的旧会话不补造；超时、同地址再分配和服务器重启关闭已有区间。
    未见关闭的区间标为右删失，表示日志范围内沿用的假设，不代表永久绑定。
    """
    path = project / 'data/ait/raw/logs/gather/vpn/logs/openvpn.log'
    if not path.is_file():
        return [], set()
    assigned = re.compile(r'MULTI: primary virtual IP for ([^/\s]+/[0-9.]+:\d+): ([0-9.]+)')
    stopped = re.compile(r'\s([^/\s]+/[0-9.]+:\d+) \[[^]]+\] Inactivity timeout')
    rows, active = [], {}

    def close(peer: str, timestamp: int, number: int, reason: str) -> None:
        """目标：关闭有起始记录的会话；输入 peer/reason str、时间/行号 int；输出 None。"""
        old = active.pop(peer, None)
        if old:
            old.update(end_us=timestamp, end_reason=reason, end_censored=False,
                       end_source_ref={'source': reference(path, project), 'line': number})

    for number, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
        try:
            timestamp = iso_us(line[:19])  # AIT 此日志按 UTC 解释，保留在 manifest 的时间假设中。
        except ValueError:
            continue
        if timestamp >= end_us:
            break
        match = assigned.search(line)
        if match:
            peer, address = match.groups()
            for other, old in list(active.items()):
                if other == peer or old['ip'] == canonical_ip(address):
                    close(other, timestamp, number, 'reassignment')
            outer_ip = peer.rsplit('/', 1)[1].rsplit(':', 1)[0]
            host = owners.get(canonical_ip(outer_ip))
            if host is None:
                continue  # 无法把外部端点映射到已知主机时，不猜主机身份。
            row = {'binding_id': identifier('binding', [reference(path, project), number]),
                   'host_id': host, 'ip': canonical_ip(address), 'start_us': timestamp,
                   'end_us': end_us, 'end_censored': True, 'end_reason': 'log_horizon',
                   'source_ref': {'source': reference(path, project), 'line': number},
                   'meaning': 'VPN IP ownership interval; not arbitrary LAN reachability'}
            rows.append(row)
            active[peer] = row
        match = stopped.search(line)
        if match:
            close(match[1], timestamp, number, 'inactivity_timeout')
        if 'Initialization Sequence Completed' in line or 'SIGTERM[hard' in line:
            for peer in list(active):
                close(peer, timestamp, number, 'server_restart_or_stop')
    return [r for r in rows if r['end_us'] > r['start_us']], {path}


def firewall_rules(document: dict, project: Path) -> list[dict]:
    """目标：核对索引与原配置、规范化规则优先级；输入索引 dict、项目 Path；输出 list[dict]，未知条件保留原文。"""
    result = []
    for device in document['firewalls']:
        parameters = {}
        params_table = device['tables'].get('params', {})
        if params_table:
            raw = project / params_table['evidence']['source']
            for line in raw.read_text().splitlines():
                match = re.fullmatch(r'\s*(\w+)\s*=\s*([^#\s]+)\s*', line)
                if match:
                    parameters[match[1]] = match[2]
        # 不只记录索引哈希，还逐行核对配置原文及参数展开。
        for table in device['tables'].values():
            lines = (project / table['evidence']['source']).read_text().splitlines()
            for row in table.get('rows', []):
                original = lines[row['line'] - 1].split('#', 1)[0].strip()
                resolved = re.sub(r'\$(\w+)', lambda m: parameters.get(m[1], m[0]), original)
                if original != row['statement'] or resolved != row['resolved_parameters']:
                    raise ValueError('防火墙索引与当前配置原文不一致')
        for table in ('rules', 'policy', 'snat'):
            source = device['tables'].get(table, {})
            for order, row in enumerate(source.get('rows', [])):
                if row.get('kind') != 'row':
                    continue
                tokens = row['tokens']
                if len(tokens) < 3:
                    continue
                action = tokens[0] if table != 'policy' else tokens[2]
                macro = action.split('/')[0] if '/' in action else None
                protocol = ('tcp' if macro == 'SSH' else 'icmp' if macro == 'Ping' else
                            'tcp_or_udp' if macro == 'DNS' else tokens[3] if table == 'rules' and len(tokens) > 3 else None)
                ports = ('22' if macro == 'SSH' else '53' if macro == 'DNS' else
                         tokens[4] if table == 'rules' and len(tokens) > 4 else None)
                ref = {**source.get('evidence', {}), 'line': row['line']}
                result.append({'rule_id': identifier('rule', [ref.get('source'), row['line']]),
                               'device': device['host'], 'table': table,
                               'src_scope': tokens[0] if table == 'policy' else tokens[1],
                               'dst_scope': tokens[1] if table == 'policy' else tokens[2],
                               'protocol': protocol, 'dst_ports': ports, 'action': action,
                               'priority': {'table': table, 'file_order': order, 'line': row['line']},
                               'validity': {'effective_from': None, 'effective_to': None,
                                            'basis': 'recorded_configuration_without_effective_timestamp'},
                               'raw_tokens': tokens, 'source_ref': ref})
    return result


def build_state(project: Path, prepared: Path, artifacts: dict[str, Path], end_us: int) -> tuple[dict, dict, list[dict], set[Path]]:
    """目标：组装一份公共持久状态；输入项目/prepared Path、冻结文件映射、终点 int；输出状态 dict、静态 IP 映射 dict、VPN 区间 list、来源 set。

    只接受已声明的 initial 离线快照假设；缺少配置生效时间时不伪造历史更新。
    """
    folder = project / 'data/ait/configuration'
    topology = json.loads((folder / 'topology.json').read_text())
    firewall = json.loads((folder / 'firewall.json').read_text())
    sources = {folder / name for name in ('topology.json', 'firewall.json', 'hosts.jsonl')}
    hosts, owners, conflicts, subnets, links, routes = {}, {}, set(), {}, {}, []
    unresolved = []
    for row in read_jsonl(folder / 'hosts.jsonl'):
        name = row['host']
        hid = identifier('host', name)
        source_refs = row['evidence']
        asset_path = project / source_refs[0]['source']
        sources.add(asset_path)
        asset = json.loads(asset_path.read_text())['ansible_facts']
        physical, snapshot_only = [], []
        # 接口名可能带连字符，而 Ansible JSON 的键用下划线，逐个按真实键核对。
        for interface in asset.get('interfaces', []):
            info = asset.get(interface, asset.get(interface.replace('-', '_'), {}))
            ip4 = info.get('ipv4', {})
            if interface == 'lo' or not ip4.get('address') or not ip4.get('netmask'):
                continue
            address = canonical_ip(ip4['address'])
            network = str(ipaddress.ip_network(address + '/' + ip4['netmask'], strict=False))
            evidence = {'source': reference(asset_path, project), 'field': f'ansible_facts.{interface}.ipv4'}
            if interface.startswith(('tun', 'tap')):
                snapshot_only.append({'ip': address, 'interface': interface, 'subnet': network,
                                      'snapshot': row['snapshot'], 'source_ref': evidence})
                continue  # 隧道快照 IP 不作为四天不变的 IP→Host 映射。
            physical.append(address)
            sid = identifier('subnet', network)
            subnets.setdefault(sid, {'subnet_id': sid, 'cidr': network, 'kind': 'interface_subnet', 'source_refs': []})
            subnets[sid]['source_refs'].append(evidence)
            link = {'host_id': hid, 'subnet_id': sid, 'interface': interface, 'ip': address,
                    'kind': 'interface_membership', 'source_refs': [evidence]}
            links[identifier('link', link)] = link
            routes.append({'host_id': hid, 'destination': network, 'gateway': None,
                           'interface': interface, 'kind': 'snapshot_connected_subnet',
                           'source_refs': [evidence], 'effective_from': None})
        default = asset.get('default_ipv4', {})
        if default.get('gateway'):
            routes.append({'host_id': hid, 'destination': '0.0.0.0/0',
                           'gateway': canonical_ip(default['gateway']), 'interface': default.get('interface'),
                           'kind': 'snapshot_default_route', 'effective_from': None,
                           'source_refs': [{'source': reference(asset_path, project), 'field': 'ansible_facts.default_ipv4'}]})
        for address in physical:
            if address in owners and owners[address] != hid:
                conflicts.add(address)
            owners[address] = hid
        hosts[hid] = {'host_id': hid, 'name': name, 'ips': sorted(set(physical)),
                      'snapshot_only_ips': snapshot_only, 'subnet_ids': [], 'subnet_id': None,
                      'role': None, 'groups': sorted(set(row['groups'])),
                      'services': [], 'known_host': True, 'entity_kind': 'configured_host',
                      'snapshot': row['snapshot'], 'source_refs': source_refs}
        # 分组中的 attacker 仅作原始部署元数据保存，绝不进入 GNN 数值特征或监督标签。
    for address in sorted(conflicts):
        del owners[address]
        unresolved.append({'kind': 'ambiguous_static_ip', 'ip': address})
    for link in links.values():
        hosts[link['host_id']]['subnet_ids'].append(link['subnet_id'])
    for host in hosts.values():
        host['subnet_ids'] = sorted(set(host['subnet_ids']))
        host['subnet_id'] = host['subnet_ids'][0] if len(host['subnet_ids']) == 1 else None
    expected_hosts = {row['host'] for row in topology['hosts']}
    if expected_hosts != {host['name'] for host in hosts.values()}:
        raise ValueError('topology.json与主机清单不一致')
    for name in sorted(expected_hosts):
        indexed = next(h for h in topology['hosts'] if h['host'] == name)
        recorded = next(h for h in hosts.values() if h['name'] == name)
        known = set(recorded['ips']) | {r['ip'] for r in recorded['snapshot_only_ips']}
        if {canonical_ip(ip) for ip in indexed['ipv4_addresses']} != known:
            unresolved.append({'kind': 'topology_snapshot_address_mismatch', 'host': name,
                               'indexed_ips': indexed['ipv4_addresses'], 'raw_interface_ips': sorted(known)})
    # 部署图用于校对角色，不从图中猜 IP、服务端口或路由。
    diagram = project / 'data/ait/raw/logs/environment/provisioning/terragrunt/hosts/module/network.svg'
    diagram_info = {'source': reference(diagram, project) if diagram.is_file() else None,
                    'usage': 'reference_only; no automatic role/IP/port labels inferred',
                    'host_roles_verified_against_diagram': False}
    if diagram.is_file():
        sources.add(diagram)
    services = {}
    for row in read_jsonl(prepared / 'service_bindings.jsonl'):
        hid = identifier('host', row['host'])
        if hid not in hosts:
            raise ValueError('服务引用未知主机：' + row['host'])
        address = canonical_ip(row['bind_address']) if row['bind_scope'] != 'unknown' else row['bind_address']
        program = program_name(row['program'].strip().lower())
        sid = identifier('service', [hid, program, row['protocol'], int(row['port']), address])
        entry = {'service_id': sid, 'program': program, 'protocol': row['protocol'],
                 'port': int(row['port']), 'bind_address': address, 'bind_scope': row['bind_scope'],
                 'run_as': row['execution_user'], 'run_as_basis': row['execution_user_basis'],
                 'verified': row['application_binding'] == 'native_process',
                 'verification_scope': 'snapshot_listener' if row['application_binding'] == 'native_process' else 'declared_application',
                 'snapshot': row['snapshot'], 'source_refs': [row['evidence']]}
        if not 0 <= entry['port'] <= 65535:
            raise ValueError('服务端口超界')
        services[(hid, program, sid)] = entry
    for (hid, _, _), entry in sorted(services.items()):
        hosts[hid]['services'].append(entry)
    pool_config = project / 'data/ait/raw/logs/gather/vpn/configs/openvpn/udp-1194.conf'
    if pool_config.is_file():
        sources.add(pool_config)
        for number, line in enumerate(pool_config.read_text().splitlines(), 1):
            match = re.fullmatch(r'\s*server\s+([0-9.]+)\s+([0-9.]+)\s*', line)
            if match:
                network = str(ipaddress.ip_network(match[1] + '/' + match[2], strict=False))
                sid = identifier('subnet', network)
                subnets[sid] = {'subnet_id': sid, 'cidr': network, 'kind': 'vpn_address_pool',
                                'source_refs': [{'source': reference(pool_config, project), 'line': number}]}
    bindings, vpn_sources = read_vpn_bindings(project, owners, end_us)
    sources |= vpn_sources
    vulnerabilities = {}
    for number, row in enumerate(read_jsonl(artifacts['facts']), 1):
        if row.get('predicate') != 'vulExists' or len(row.get('arguments', [])) != 5:
            raise ValueError('漏洞事实必须为 vulExists/5')
        name, cve, program, exploit, impact = map(str, row['arguments'])
        hid = identifier('host', name)
        cve, program = cve.strip().upper(), program_name(program.strip().lower())
        if hid not in hosts or not re.fullmatch(r'CVE-\d{4}-\d{4,}', cve):
            raise ValueError('非法 CVE 或漏洞主机：' + str(row['arguments']))
        vid = identifier('vulnerability', [hid, cve, program, exploit, impact])
        matched = [s['service_id'] for s in hosts[hid]['services'] if s['program'] == program]
        item = {'vuln_id': vid, 'host_id': hid, 'cve_id': cve, 'program': program,
                'exploit_method': exploit, 'impact_type': impact,
                'matched_service': sorted(matched) if matched else None,
                'service_binding_status': 'matched_host_program' if matched else 'unknown',
                'installed_versions': sorted({str(e['installed_version']) for e in row['evidence'] if e.get('installed_version')}),
                'assignment': row.get('assignment'), 'candidate_ids': sorted(row.get('candidate_ids', [])),
                'validity': {'snapshot': row.get('snapshot'), 'effective_from': None,
                             'basis': 'frozen_synthetic_assignment_initial_retrospective'},
                'source_refs': [{'source': reference(artifacts['facts'], project), 'line': number}],
                'supporting_evidence': row['evidence']}
        if vid in vulnerabilities:
            raise ValueError('冻结漏洞文件含语义重复项，拒绝静默改变分配')
        vulnerabilities[vid] = item
    app_routes = list(read_jsonl(prepared / 'application_routes.jsonl'))
    for route in app_routes:
        sources.add(project / route['evidence']['source'])
    state = {'hosts': sorted(hosts.values(), key=lambda r: r['host_id']),
             'topology': {'subnets': sorted(subnets.values(), key=lambda r: r['subnet_id']),
                          'links': sorted(links.values(), key=lambda r: (r['host_id'], r['subnet_id'], r['interface'])),
                          'routes': routes, 'application_routes': app_routes, 'deployment_diagram': diagram_info,
                          'validity': {'basis': 'initial_retrospective_snapshot_assumption',
                                       'historically_complete': False},
                          'source_refs': [{'source': reference(folder / 'topology.json', project)}]},
             'firewall_rules': firewall_rules(firewall, project),
             'vulnerabilities': sorted(vulnerabilities.values(), key=lambda r: r['vuln_id']),
             'validity': {'policy': 'initial', 'effective_from': None, 'effective_to': None,
                          'meaning': 'offline retrospective assumption; not verified historical ground truth'},
             'issues': unresolved}
    return state, owners, bindings, sources


def endpoint(address: str, timestamp: int, owners: dict, bindings: list[dict]) -> tuple[str, dict | None]:
    """目标：按事件时间解析端点；输入 IP str、微秒 int、映射 dict、租约 list；输出 ID str、未知实体 dict|None。"""
    address = canonical_ip(address)
    matches = {r['host_id'] for r in bindings if r['ip'] == address and r['start_us'] <= timestamp < r['end_us']}
    if len(matches) == 1:
        return next(iter(matches)), None
    if address in owners and not matches:
        return owners[address], None
    value = ipaddress.ip_address(address)
    kind = ('multicast_address' if value.is_multicast else 'unresolved_loopback' if value.is_loopback
            else 'unspecified_address' if value.is_unspecified else 'unresolved_address')
    hid = identifier('address', address)
    return hid, {'host_id': hid, 'name': None, 'ips': [address], 'subnet_ids': [],
                 'subnet_id': None, 'role': None, 'groups': [], 'services': [],
                 'known_host': False, 'entity_kind': kind, 'source_refs': [],
                 'meaning': 'address endpoint, not a confirmed deployed host'}


def accessibility(row: dict, src: str, dst: str, basis: str) -> dict:
    """目标：保存配置三值判定及命中证据；输入原判定 dict、端点 ID str、依据 str；输出规范 dict。"""
    status = row['status']
    if status not in ('allow', 'deny', 'unknown'):
        raise ValueError('可达性状态不属于三值集合')
    evidence = row.get('evidence', [])
    route = 'unknown' if row['reason'] in ('unresolved_route_or_zone', 'no_address') else 'static_model_candidate_path'
    result = {'src_host_id': src, 'dst_host_id': dst, 'protocol': row['protocol'],
              'dst_port': int(row.get('port', row.get('dst_port'))), 'status': status,
              'route_status': route, 'path': None, 'reason': row['reason'], 'basis': basis,
              'bind_address': row.get('bind_address'), 'ingress_ip': row.get('ingress_ip'),
              'backend_ip': row.get('backend_ip'),
              'matched_rule_ids': [identifier('rule', [e['source'], e['line']]) for e in evidence if e.get('source') and e.get('line')],
              'evidence': evidence, 'source_port_condition': row.get('source_port_condition'),
              'validity': 'static_configuration_model; effective timestamp unknown'}
    result['accessibility_id'] = identifier('accessibility', result)
    return result
