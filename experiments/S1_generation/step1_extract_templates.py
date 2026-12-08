"""S1 第 1 步：从 AIT（8 个测试床）和 CAM-LDS（34 次运行）提取两个模板。

读入原始压缩包中的 facts.json、Shorewall 配置、ufw 配置、NFS 导出，输出：
  generate_network/common/templates.json        两个模板：分区、区策略、角色级规则、角色、各参照主机的软件和服务
  generate_network/common/template_checklist.csv 手动核对清单（方案 5.4 第 1 项）
  generate_network/common/extraction_log.json    丢弃的规则、不一致之处、本机防火墙证据

不保存任何账户名、口令、密钥：AIT 的员工记录只统计人数、ssh_admin 人数和共享组个数。
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step1_extract_templates.py
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import csv
import ipaddress
import json
import re
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from tqdm import tqdm

from a2b.common import COMMON_DIR, PROJECT, catalog_packages, load_catalog, load_config, os_key, write_json

SHOREWALL_FILES = ('zones', 'interfaces', 'policy', 'rules', 'params')
SUPPORTED_ACTIONS = {'ACCEPT', 'DROP', 'REJECT', 'DNAT', 'SSH/ACCEPT', 'DNS/ACCEPT', 'Ping/ACCEPT'}
LOOPBACK = re.compile(r'^(127\.|::1$|localhost)')


# ------------------------------------------------------------------ 通用解析
def parse_params(text: str) -> dict[str, str]:
    """目标：读取 Shorewall params 变量；输入文件文本 str；输出 {变量名: 值}。"""
    params = {}
    for line in text.splitlines():
        match = re.fullmatch(r'\s*(\w+)\s*=\s*([^#\s]+)\s*', line)
        if match:
            params[match[1]] = match[2]
    return params


def parse_table(text: str, params: dict[str, str]) -> list[dict]:
    """目标：按 NetworkModel 相同的方式切分 Shorewall 表；输入文件文本、params；输出 [{'tokens', 'raw', 'line'}]。"""
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        body = line.split('#', 1)[0].strip()
        if not body or body.startswith('?'):
            continue
        substituted = re.sub(r'\$(\w+)', lambda m: params.get(m[1], m[0]), body)
        rows.append({'tokens': substituted.split(), 'raw': body, 'line': number})
    return rows


def listen_records(facts: dict) -> list[dict]:
    """目标：取出 AIT facts 里的监听记录；输入 ansible_facts dict；输出 [{'protocol','port','address','process','user'}]。"""
    result = []
    for protocol in ('tcp', 'udp'):
        for record in facts.get(protocol + '_listen', []) or []:
            try:
                port = int(record.get('port'))
            except (TypeError, ValueError):
                continue
            result.append({'protocol': protocol, 'port': port, 'address': str(record.get('address', '')),
                           'process': str(record.get('name', '')).rstrip(':'), 'user': str(record.get('user', ''))})
    return result


def installed_version(packages: dict, name: str) -> str | None:
    """目标：取一个包的已安装版本；输入 facts 的 packages dict、包名；输出版本 str 或 None。"""
    entries = packages.get(name) or []
    return str(entries[0].get('version')) if entries and entries[0].get('version') else None


def first_installed(packages: dict, names: list[str]) -> str | None:
    """目标：按顺序找第一个已安装的包；输入 packages dict、候选包名 list；输出包名或 None。"""
    return next((name for name in names if installed_version(packages, name)), None)


def services_from_listen(facts: dict, catalog: dict, role: str, vpn_roles: list[str]) -> list[dict]:
    """目标：把 AIT 的真实监听记录映射成服务目录里的网络服务；输入 facts、目录、角色、VPN 角色列表；输出服务 list。

    规则：按进程名匹配；进程名无法识别（java、node）时按目录里没有进程名的服务的默认端口匹配；
    跳过回环地址、目录 skip_processes、network: false 的服务；vpnService 只在 VPN 角色上保留。
    """
    packages = facts.get('packages', {}) or {}
    by_process = {p: s for s in catalog['services'] for p in s.get('process', [])}
    by_port = {(proto, port): s for s in catalog['services'] if not s.get('process')
               for proto, port in s.get('ports', [])}
    skip = set(catalog.get('skip_processes', []))
    found = {}
    for record in listen_records(facts):
        if LOOPBACK.match(record['address']) or record['process'] in skip:
            continue
        service = by_process.get(record['process'])
        if service is None and record['process'] in ('java', 'node'):
            service = by_port.get((record['protocol'], record['port']))
        if service is None or service.get('network') is False:
            continue
        if service['category'] == 'vpn' and role not in vpn_roles:
            continue
        program = service['program']
        if program in ('sshd', 'apache2', 'nginx', 'zoneminder') or not record['user'] or record['user'].isdigit():
            run_as = service['run_as']
        else:
            run_as = record['user']
        key = (program, record['protocol'], record['port'])
        found.setdefault(key, {'program': program, 'protocol': record['protocol'], 'port': record['port'],
                               'run_as': run_as, 'category': service['category'],
                               'package': first_installed(packages, service.get('packages', []))})
    return sorted(found.values(), key=lambda s: (s['program'], s['protocol'], s['port']))


def loopback_only_programs(configs: dict[str, str]) -> set[str]:
    """目标：从邮件服务配置判断哪些程序只监听本机；输入 {配置名: 文本}（exim 的 update-exim4.conf.conf、postfix 的 main.cf）；输出程序名集合。"""
    result = set()
    exim = configs.get('exim')
    if exim:
        match = re.search(r"^\s*dc_local_interfaces\s*=\s*'([^']*)'", exim, re.M)
        if match and all(a.strip() in ('127.0.0.1', '::1', '') for a in match[1].split(';')):
            result.add('exim')
    postfix = configs.get('postfix')
    if postfix:
        match = re.search(r'^\s*inet_interfaces\s*=\s*(.+)$', postfix, re.M)
        if match and match[1].strip() in ('loopback-only', 'localhost', '127.0.0.1'):
            result.add('postfix')
    return result


def services_from_units(facts: dict, catalog: dict, role: str, vpn_roles: list[str],
                        loopback: set[str] | None = None) -> list[dict]:
    """目标：没有监听记录时（CAM-LDS），用正在运行的 systemd 服务和目录默认端口得到网络服务；输入同上，外加只监听本机的程序集合；输出服务 list。

    邮件服务按配置判断：exim 的 dc_local_interfaces、postfix 的 inet_interfaces 只含本机时不算网络服务。
    """
    packages = facts.get('packages', {}) or {}
    running = {name.removesuffix('.service') for name, value in (facts.get('services', {}) or {}).items()
               if isinstance(value, dict) and value.get('state') == 'running'}
    found = {}
    for service in catalog['services']:
        if service.get('network') is False or not running.intersection(service.get('unit', [])):
            continue
        if service['category'] == 'vpn' and role not in vpn_roles:
            continue
        if service['program'] in (loopback or set()):
            continue
        for protocol, port in service.get('ports', []):
            key = (service['program'], protocol, int(port))
            found.setdefault(key, {'program': service['program'], 'protocol': protocol, 'port': int(port),
                                   'run_as': service['run_as'], 'category': service['category'],
                                   'package': first_installed(packages, service.get('packages', []))})
    return sorted(found.values(), key=lambda s: (s['program'], s['protocol'], s['port']))


def host_profile(document: dict, catalog: dict, role: str, vpn_roles: list[str], relevant: set[str],
                 use_listen: bool, loopback: set[str] | None = None) -> dict:
    """目标：把一台真实主机整理成模板里的参照主机；输入 facts 文档、目录、角色、VPN 角色、相关包集合、是否用监听记录；输出 dict。

    只保留与 MulVAL 程序有关的包（服务、客户端、本地提权），不保留账户信息。
    """
    facts = document.get('ansible_facts', {})
    packages = facts.get('packages', {}) or {}
    if use_listen:
        services = services_from_listen(facts, catalog, role, vpn_roles)
    else:
        services = services_from_units(facts, catalog, role, vpn_roles, loopback)
    clients = [{'program': program, 'package': package} for package, program in catalog['client_packages'].items()
               if installed_version(packages, package)]
    local = [{'program': program, 'package': package} for package, program in catalog['local_packages'].items()
             if installed_version(packages, package)]
    kept = {name: installed_version(packages, name) for name in sorted(relevant) if installed_version(packages, name)}
    mounts = [{'device': m.get('device'), 'mount': m.get('mount'), 'fstype': m.get('fstype'),
               'options': m.get('options', '')}
              for m in facts.get('mounts', []) or [] if str(m.get('fstype', '')).startswith(('nfs', 'cifs', 'smb'))]
    return {'os': os_key(facts.get('distribution', ''), facts.get('distribution_release', '')),
            'snapshot': (facts.get('date_time') or {}).get('iso8601', ''),
            'ipv4': [a for a in facts.get('all_ipv4_addresses', []) or [] if not LOOPBACK.match(a)],
            'packages': kept, 'services': services, 'clients': clients, 'local': local, 'mounts': mounts}


def zone_networks(firewall_facts: dict, interfaces: list[dict]) -> dict[str, str]:
    """目标：由防火墙网卡地址得到各区子网；输入防火墙 ansible_facts、interfaces 表；输出 {区: CIDR}。"""
    result = {}
    for row in interfaces:
        if len(row['tokens']) < 2:
            continue
        zone, interface = row['tokens'][0], row['tokens'][1]
        data = (firewall_facts.get(interface) or {}).get('ipv4') or {}
        if data.get('address') and data.get('netmask'):
            result[zone] = str(ipaddress.ip_network(f"{data['address']}/{data['netmask']}", strict=False))
    return result


def zone_of(address: str, networks: dict[str, str]) -> str | None:
    """目标：按子网判断地址所在区；输入 IP str、{区: CIDR}；输出区名或 None。"""
    try:
        value = ipaddress.ip_address(address)
    except ValueError:
        return None
    for zone, network in networks.items():
        if value in ipaddress.ip_network(network):
            return zone
    return None


def median_date(snapshots: list[str]) -> str:
    """目标：取一批主机快照时间的中位日期作为采集日；输入 ISO 时间 list；输出 'YYYY-MM-DD'。"""
    days = sorted(s[:10] for s in snapshots if s)
    if not days:
        raise ValueError('没有可用的快照时间')
    return days[len(days) // 2]


# ------------------------------------------------------------------ 规则抽象
def parse_selector(text: str) -> dict:
    """目标：拆分 Shorewall 地址选择器；输入如 'dmz:1.2.3.4,1.2.3.5' 或 'dmz:1.2.3.4:22'；输出 {'zone','addresses','port'}。"""
    zone, _, rest = text.partition(':')
    if not rest:
        return {'zone': zone, 'addresses': None, 'port': None}
    parts = rest.split(':')
    port = parts[1] if len(parts) > 1 else None
    return {'zone': zone, 'addresses': parts[0].split(','), 'port': port}


def abstract_rule(row: dict, ip_role: dict[str, str]) -> tuple[dict | None, str | None]:
    """目标：把一条实例级规则换成角色级规则；输入规则行、{IP: 角色}；输出 (角色级规则 dict 或 None, 丢弃原因或 None)。

    丢弃情形：动作或写法不在 NetworkModel 支持的子集内；带端口转换的 DNAT；地址解析不到模板角色（如 $KAFKA）。
    """
    tokens = row['tokens']
    if len(tokens) < 3:
        return None, 'too_few_columns'
    action, source, dest = tokens[:3]
    proto = tokens[3] if len(tokens) > 3 else '-'
    dport = tokens[4] if len(tokens) > 4 else '-'
    sport = tokens[5] if len(tokens) > 5 else '-'
    if action not in SUPPORTED_ACTIONS:
        return None, 'unsupported_action:' + action
    if '/' not in action:
        if proto not in ('tcp', 'udp', 'icmp', 'all', '-', '6', '17', '1'):
            return None, 'unsupported_proto:' + proto
        if dport not in ('-', 'all') and not re.fullmatch(r'\d+(:\d+)?(,\d+(:\d+)?)*', dport):
            return None, 'unsupported_port:' + dport
    if any(c in source + dest for c in '!+[]$'):
        return None, 'unsupported_selector'
    if sport != '-' or any(t != '-' for t in tokens[6:]):
        return None, 'extra_conditions'
    selectors = {}
    for side, text in (('src', source), ('dst', dest)):
        parsed = parse_selector(text)
        if parsed['port'] is not None:
            return None, 'port_translating_dnat'   # NetworkModel 无法解析 zone:IP:port，生成器不输出这种写法
        roles = None
        if parsed['addresses'] is not None:
            roles = set()
            for address in parsed['addresses']:
                if address not in ip_role:
                    return None, 'unresolved_address:' + address
                roles.add(ip_role[address])
            roles = sorted(roles)
        selectors[side] = {'zone': parsed['zone'], 'roles': roles}
    if action == 'DNAT' and (selectors['dst']['roles'] is None or len(selectors['dst']['roles']) != 1):
        return None, 'dnat_without_single_backend'
    for side in ('src', 'dst'):
        roles = selectors[side]['roles'] or []
        if 'fw' in roles and (selectors[side]['zone'] != 'fw' or action == 'DNAT' or len(roles) > 1):
            return None, 'selector_points_at_firewall_address'
    macro = action.split('/')[0] if '/' in action else None
    rule = {'action': action, 'src': selectors['src'], 'dst': selectors['dst'],
            'proto': '-' if macro else proto, 'dport': '-' if macro else dport}
    return rule, None


def rule_key(rule: dict) -> str:
    """目标：角色级规则的比较键；输入规则 dict；输出 JSON str。"""
    return json.dumps({k: rule[k] for k in ('action', 'src', 'dst', 'proto', 'dport')}, sort_keys=True)


def policy_rows(rows: list[dict]) -> list[list[str]]:
    """目标：取区策略三元组；输入 policy 表；输出 [[源区, 目的区, 动作]]（动作只允许 ACCEPT/DROP/REJECT）。"""
    result = []
    for row in rows:
        if len(row['tokens']) < 3:
            continue
        if row['tokens'][2] not in ('ACCEPT', 'DROP', 'REJECT'):
            raise ValueError(f"区策略动作不在支持范围内：{row['raw']}")
        result.append(row['tokens'][:3])
    return result


# ------------------------------------------------------------------ 读压缩包
def zip_members(archive: zipfile.ZipFile, pattern: str) -> dict[tuple, str]:
    """目标：按正则在压缩包里找文件；输入 ZipFile、正则 str（分组作为键）；输出 {分组 tuple: 成员名}。"""
    regex = re.compile(pattern)
    found = {}
    for name in archive.namelist():
        match = regex.search(name)
        if match:
            found[match.groups()] = name
    return found


def read_json_member(archive: zipfile.ZipFile, name: str) -> dict:
    """目标：读取压缩包里的 JSON；输入 ZipFile、成员名；输出 dict。"""
    return json.loads(archive.read(name).decode('utf-8', errors='replace'))


def read_text_member(archive: zipfile.ZipFile, name: str | None) -> str:
    """目标：读取压缩包里的文本，成员不存在时返回空串；输入 ZipFile、成员名或 None；输出 str。"""
    return archive.read(name).decode('utf-8', errors='replace') if name else ''


def ufw_state(text: str | None) -> str:
    """目标：读出 ufw 是否启用；输入 ufw.conf 文本或 None；输出 'disabled'/'enabled'/'missing'/'unknown'。"""
    if text is None:
        return 'missing'
    if re.search(r'^\s*ENABLED=no\s*$', text, re.M):
        return 'disabled'
    if re.search(r'^\s*ENABLED=yes\s*$', text, re.M):
        return 'enabled'
    return 'unknown'


def employee_summary(document: dict) -> dict:
    """目标：统计 AIT 员工记录，不保留任何身份或口令；输入 facts 文档；输出 {'n_employees','n_ssh_admin','samba_group_counts'}。"""
    employees = document.get('_employees') or {}
    records = list(employees.values()) if isinstance(employees, dict) else list(employees)
    return {'n_employees': len(records),
            'n_ssh_admin': sum(1 for r in records if str(r.get('ssh_admin', '')).lower() in ('yes', 'true')),
            'samba_group_counts': [len(r.get('samba_groups') or []) for r in records]}


def read_reference(archive: zipfile.ZipFile, facts_members: dict, firewall_host: str, shorewall_members: dict,
                   ufw_members: dict) -> dict:
    """目标：读一个测试床或一次运行的原始资料；输入 ZipFile、facts/Shorewall/ufw 成员表；输出 {'hosts', 'shorewall', 'ufw', 'firewall_facts'}。"""
    hosts = {host: read_json_member(archive, name) for host, name in facts_members.items()}
    if firewall_host not in hosts:
        raise ValueError(f'{archive.filename} 中没有防火墙主机 {firewall_host}')
    texts = {name: read_text_member(archive, shorewall_members.get(name)) for name in SHOREWALL_FILES}
    params = parse_params(texts['params'])
    shorewall = {name: parse_table(texts[name], params) for name in SHOREWALL_FILES if name != 'params'}
    shorewall['params'] = params
    ufw = {host: read_text_member(archive, ufw_members[host]) if host in ufw_members else None for host in hosts}
    return {'hosts': hosts, 'shorewall': shorewall, 'ufw': ufw,
            'firewall_facts': hosts[firewall_host].get('ansible_facts', {})}


# ------------------------------------------------------------------ 两个模板
def ait_role(host: str) -> str:
    """目标：AIT 主机目录名换成角色名；输入如 'internal_employee_3'；输出如 'internal_employee'。"""
    if host == 'inet-firewall':
        return 'inet_firewall'
    for pattern, role in ((r'internal_employee_\d+', 'internal_employee'), (r'remote_employee_\d+', 'remote_employee')):
        if re.fullmatch(pattern, host):
            return role
    return host


def build_template(name: str, spec: dict, references: list[dict], role_of, catalog: dict, relevant: set[str],
                   use_listen: bool, log: dict) -> dict:
    """目标：由若干参照（测试床或运行）合成一个模板；输入模板名、配置、参照资料 list、角色函数、目录、相关包、是否用监听；输出模板 dict。"""
    roles = set(spec['fixed_roles']) | set(spec['server_roles']) | set(spec['workstation_roles'])
    vpn_roles = spec.get('vpn_roles', [])
    role_refs, role_zone, rule_counts, rule_first, rule_raw = defaultdict(list), defaultdict(Counter), Counter(), {}, {}
    dropped, policies, zones_seen, unit_info = [], Counter(), Counter(), []
    firewall_zone = None
    # 模板 B 的地址在各次运行之间固定，但每次只部署一部分主机：先合并所有运行的 IP→角色表
    global_ip_role = {}
    for ref in references:
        networks = zone_networks(ref['firewall_facts'], ref['shorewall']['interfaces'])
        ref['networks'] = networks
        for host, document in ref['hosts'].items():
            role = role_of(host)
            for address in (document.get('ansible_facts', {}).get('all_ipv4_addresses') or []):
                zone = zone_of(address, networks)
                if role == spec['firewall_role']:
                    global_ip_role[address] = 'fw'
                elif role in roles and zone not in (None, 'inet'):
                    global_ip_role[address] = role
    for ref in tqdm(references, desc=f'{name}: 参照', unit='个'):
        networks = ref['networks']
        zone_rows = [row['tokens'][:2] for row in ref['shorewall']['zones'] if len(row['tokens']) >= 2]
        firewall_zone = next((z for z, kind in zone_rows if kind == 'firewall'), 'fw')
        zones_seen[json.dumps([z for z, kind in zone_rows if kind != 'firewall'])] += 1
        policies[json.dumps(policy_rows(ref['shorewall']['policy']))] += 1
        ip_role = dict(global_ip_role) if spec.get('use_global_addresses') else {}
        snapshots = []
        # 台数按角色名统计（与地址能否解析无关），用于工作站占比和远程员工比例
        inside_count = sum(1 for h in ref['hosts'] if role_of(h) in roles)
        workstation_count = sum(1 for h in ref['hosts'] if role_of(h) in spec['workstation_roles'])
        for host, document in sorted(ref['hosts'].items()):
            role = role_of(host)
            facts = document.get('ansible_facts', {})
            addresses = [a for a in facts.get('all_ipv4_addresses', []) or [] if not LOOPBACK.match(a)]
            zones = {zone_of(a, networks) for a in addresses} - {None}
            if role == spec['firewall_role']:
                for a in addresses:
                    ip_role[a] = 'fw'
            if role not in roles:
                if zones - {'inet'} and role != spec['firewall_role'] and role not in spec.get('outside_principal_roles', {}):
                    log['unmapped_inside_hosts'].append({'template': name, 'reference': ref['id'], 'host': host,
                                                         'zones': sorted(zones)})
                continue
            zone = next(iter(sorted(zones - {'inet'})), None) if role != spec['firewall_role'] else 'fw'
            if zone is None:
                log['unmapped_inside_hosts'].append({'template': name, 'reference': ref['id'], 'host': host,
                                                     'zones': sorted(zones), 'note': '模板角色不在任何内部区'})
                continue
            role_zone[role][zone] += 1
            for a in addresses:
                if role != spec['firewall_role']:
                    ip_role[a] = role
            profile = host_profile(document, catalog, role, vpn_roles, relevant, use_listen,
                                   loopback_only_programs(ref.get('mail_configs', {}).get(host, {})))
            profile.update({'reference': ref['id'], 'host': host, 'collection_date': ref['collection_date']})
            role_refs[role].append(profile)
            snapshots.append(profile['snapshot'])
        ref['n_inside'], ref['n_workstations'] = inside_count, workstation_count
        seen_in_ref = set()
        for row in ref['shorewall']['rules']:
            rule, reason = abstract_rule(row, ip_role)
            if rule is None:
                dropped.append({'template': name, 'reference': ref['id'], 'raw': row['raw'], 'reason': reason})
                continue
            key = rule_key(rule)
            if key in seen_in_ref:
                continue
            seen_in_ref.add(key)
            rule_counts[key] += 1
            rule_first.setdefault(key, (len(rule_first), rule))
            rule_raw.setdefault(key, row['raw'])
        for host, text in ref['ufw'].items():
            unit_info.append({'reference': ref['id'], 'host': host, 'role': role_of(host), 'ufw': ufw_state(text)})
    # 规则：模板 A 要求所有测试床相同；模板 B 取出现次数不少于 rule_min_runs 的规则（标准版）
    threshold = spec.get('rule_min_runs') or len(references)
    kept = [rule_first[k] for k, c in rule_counts.items() if c >= threshold]
    kept = [rule for _, rule in sorted(kept, key=lambda item: item[0])]
    for key, count in rule_counts.items():
        if count < threshold:
            dropped.append({'template': name, 'reference': f'{count}/{len(references)} 个参照', 'raw': rule_raw[key],
                            'reason': 'not_in_standard_rule_set'})
    for rule in kept:
        rule['raw'] = rule_raw[rule_key(rule)]
    policy_main, policy_count = policies.most_common(1)[0]
    if len(policies) > 1:
        log['inconsistencies'].append({'template': name, 'item': 'policy', 'variants': dict(policies)})
    zone_main = json.loads(zones_seen.most_common(1)[0][0])
    zone_assign = {}
    for role, counter in role_zone.items():
        zone_assign[role] = counter.most_common(1)[0][0]
        if len(counter) > 1:
            log['inconsistencies'].append({'template': name, 'item': 'role_zone', 'role': role, 'variants': dict(counter)})
    missing = sorted(roles - set(role_refs))
    if missing:
        raise ValueError(f'模板 {name} 缺少角色的参照主机：{missing}')
    role_os = {role: Counter(p['os'] for p in profiles).most_common(1)[0][0] for role, profiles in role_refs.items()}
    log['host_firewall_evidence'][name] = unit_info
    log['dropped_rules'].extend(d for d in dropped)
    return {'zones': zone_main, 'firewall_zone': firewall_zone, 'policies': json.loads(policy_main),
            'rules': kept, 'role_zone': zone_assign, 'role_os': role_os,
            'references': {role: profiles for role, profiles in sorted(role_refs.items())}}


def extract_ait(spec: dict, catalog: dict, relevant: set[str], log: dict) -> dict:
    """目标：提取模板 A（AIT 8 个测试床）；输入模板配置、目录、相关包、日志 dict；输出模板 dict（含 testbeds）。"""
    archives = sorted(PROJECT.glob(spec['dataset_glob']))
    if not archives:
        raise FileNotFoundError(spec['dataset_glob'])
    references = []
    for path in tqdm(archives, desc='AIT: 读压缩包', unit='个'):
        testbed = path.name.removesuffix('_no-pcaps.zip')
        with zipfile.ZipFile(path) as archive:
            facts = {g[1]: n for g, n in zip_members(archive, r'(^|/)gather/([^/]+)/facts\.json$').items()}
            shorewall = {g[2]: n for g, n in zip_members(
                archive, r'(^|/)gather/inet-firewall/configs/(etc/)?shorewall/(' + '|'.join(SHOREWALL_FILES) + r')$').items()}
            ufw = {g[1]: n for g, n in zip_members(archive, r'(^|/)gather/([^/]+)/configs/(?:etc/)?ufw/ufw\.conf$').items()}
            ref = read_reference(archive, facts, 'inet-firewall', shorewall, ufw)
        ref['id'] = testbed
        inside = [d.get('ansible_facts', {}).get('date_time', {}).get('iso8601', '') for h, d in ref['hosts'].items()
                  if ait_role(h) in set(spec['fixed_roles']) | set(spec['server_roles']) | set(spec['workstation_roles'])]
        ref['collection_date'] = median_date(inside)
        employees = employee_summary(ref['hosts']['inet-firewall'])
        ref['employees'] = employees
        ref['n_remote'] = sum(1 for h in ref['hosts'] if ait_role(h) == 'remote_employee')
        references.append(ref)
    template = build_template('ait', spec, references, ait_role, catalog, relevant, True, log)
    template['testbeds'] = [{'testbed': r['id'], 'collection_date': r['collection_date'], 'n_inside': r['n_inside'],
                             'n_workstations': r['n_workstations'], 'n_remote_employees': r['n_remote'],
                             **r['employees']} for r in references]
    template['exports'] = []   # AIT 的 Samba 共享按 NFS 语义在生成器里构造（假设 A5），这里没有可提取的导出表
    template['mounts'] = []
    return template


def extract_attackbed(spec: dict, catalog: dict, relevant: set[str], log: dict) -> dict:
    """目标：提取模板 B（CAM-LDS 的各次运行，标准版规则）；输入同上；输出模板 dict（含 runs、exports、mounts）。"""
    archives = sorted(PROJECT.glob(spec['dataset_glob']))
    if not archives:
        raise FileNotFoundError(spec['dataset_glob'])
    references, exports_raw = [], []
    for path in tqdm(archives, desc='CAM-LDS: 读压缩包', unit='个'):
        run = path.stem
        with zipfile.ZipFile(path) as archive:
            facts = {g[0]: n for g, n in zip_members(archive, r'^[^/]+/([^/]+)/facts\.json$').items()}
            shorewall = {g[0]: n for g, n in zip_members(
                archive, rf'^[^/]+/{spec["firewall_role"]}/configs/etc/shorewall/(' + '|'.join(SHOREWALL_FILES) + r')$').items()}
            ufw = {g[0]: n for g, n in zip_members(archive, r'^[^/]+/([^/]+)/configs/etc/ufw/ufw\.conf$').items()}
            exports = {g[0]: n for g, n in zip_members(archive, r'^[^/]+/([^/]+)/configs/etc/exports$').items()}
            ref = read_reference(archive, facts, spec['firewall_role'], shorewall, ufw)
            ref['mail_configs'] = mail_configs(archive)
            for host, member in exports.items():
                exports_raw.append({'run': run, 'host': host, 'text': read_text_member(archive, member)})
        ref['id'] = run
        roles = set(spec['fixed_roles']) | set(spec['server_roles']) | set(spec['workstation_roles'])
        inside = [d.get('ansible_facts', {}).get('date_time', {}).get('iso8601', '') for h, d in ref['hosts'].items() if h in roles]
        ref['collection_date'] = median_date(inside)
        references.append(ref)
    template = build_template('attackbed', spec, references, lambda h: h, catalog, relevant, False, log)
    template['runs'] = [{'run': r['id'], 'collection_date': r['collection_date'],
                         'roles': sorted(h for h in r['hosts'] if h in template['role_zone'])} for r in references]
    # NFS 导出与挂载（linuxshare → reposerver）
    ip_role = {}
    for r in references:
        for host, document in r['hosts'].items():
            for address in document.get('ansible_facts', {}).get('all_ipv4_addresses', []) or []:
                ip_role[address] = host
    exports = set()
    for item in exports_raw:
        for line in item['text'].splitlines():
            body = line.split('#', 1)[0].split()
            if len(body) < 2:
                continue
            for client in body[1:]:
                match = re.fullmatch(r'([^()]+)\(([^)]*)\)', client)
                if not match:
                    continue
                access = 'write' if 'rw' in match[2].split(',') else 'read'
                exports.add((item['host'], body[0], ip_role.get(match[1], 'unresolved:' + match[1]), access))
    template['exports'] = [{'server_role': s, 'path': p, 'client_role': c, 'access': a} for s, p, c, a in sorted(exports)]
    mounts, both = Counter(), Counter()
    for r in references:
        deployed = set(r['hosts'])
        for pair in {(e['client_role'], e['server_role']) for e in template['exports']}:
            if pair[0] in deployed and pair[1] in deployed:
                both[pair] += 1
        for host, document in r['hosts'].items():
            for m in document.get('ansible_facts', {}).get('mounts', []) or []:
                if not str(m.get('fstype', '')).startswith('nfs') or ':' not in str(m.get('device', '')):
                    continue
                server_ip, server_path = str(m['device']).split(':', 1)
                access = 'write' if 'rw' in str(m.get('options', '')).split(',') else 'read'
                mounts[(host, ip_role.get(server_ip, 'unresolved:' + server_ip), server_path, m.get('mount'), access)] += 1
    template['mounts'] = [{'client_role': c, 'server_role': s, 'server_path': sp, 'client_path': cp, 'access': a,
                           'runs_with_mount': n, 'runs_with_both_roles': both[(c, s)]}
                          for (c, s, sp, cp, a), n in sorted(mounts.items())]
    return template


def mail_configs(archive: zipfile.ZipFile) -> dict[str, dict[str, str]]:
    """目标：读各主机的邮件服务监听配置；输入 CAM-LDS 压缩包；输出 {主机: {'exim': 文本, 'postfix': 文本}}。"""
    result = defaultdict(dict)
    for (host,), member in zip_members(archive, r'^[^/]+/([^/]+)/configs/etc/exim4/update-exim4\.conf\.conf$').items():
        result[host]['exim'] = read_text_member(archive, member)
    for (host,), member in zip_members(archive, r'^[^/]+/([^/]+)/configs/etc/postfix/main\.cf$').items():
        result[host]['postfix'] = read_text_member(archive, member)
    return dict(result)


def write_checklist(path: Path, templates: dict, log: dict) -> None:
    """目标：写出模板手动核对清单（方案 5.4 第 1 项）；输入路径、模板 dict、日志；输出 None。"""
    rows = []
    for name, template in templates.items():
        rows.append({'template': name, 'item': 'zones', 'detail': ' '.join(template['zones']), 'status': '待核对'})
        for policy in template['policies']:
            rows.append({'template': name, 'item': 'policy', 'detail': ' '.join(policy), 'status': '待核对'})
        for rule in template['rules']:
            rows.append({'template': name, 'item': 'rule', 'detail': rule['raw'],
                         'role_level': json.dumps({k: rule[k] for k in ('action', 'src', 'dst', 'proto', 'dport')},
                                                  ensure_ascii=False), 'status': '待核对'})
        for role, zone in sorted(template['role_zone'].items()):
            services = Counter((s['program'], s['protocol'], s['port']) for p in template['references'][role] for s in p['services'])
            total = len(template['references'][role])
            detail = '; '.join(f'{prog} {proto}/{port} ({n}/{total})' for (prog, proto, port), n in sorted(services.items()))
            rows.append({'template': name, 'item': f'role {role} @ {zone} ({template["role_os"][role]})',
                         'detail': detail or '无网络服务', 'status': '待核对'})
    for item in log['dropped_rules']:
        rows.append({'template': item['template'], 'item': 'dropped_rule', 'detail': item['raw'],
                     'role_level': f"{item['reason']} [{item['reference']}]", 'status': '待核对：确认丢弃理由'})
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=['template', 'item', 'detail', 'role_level', 'status'])
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    """目标：提取两个模板并写出 templates.json、核对清单和日志；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', default='fitted', help='读哪份配置里的模板设置（两份配置的模板部分相同）')
    args = parser.parse_args()
    config, catalog = load_config(args.family), load_catalog()
    relevant = catalog_packages(catalog)
    log = {'unmapped_inside_hosts': [], 'inconsistencies': [], 'dropped_rules': [], 'host_firewall_evidence': {}}
    templates = {'ait': extract_ait(config['templates']['ait'], catalog, relevant, log),
                 'attackbed': extract_attackbed(config['templates']['attackbed'], catalog, relevant, log)}
    for name, template in templates.items():
        expected = config['templates'][name]
        for role, os_name in template['role_os'].items():
            wanted = expected.get('os_by_role', {}).get(role, expected['os_default'])
            if role in expected['fixed_roles'] + list(expected['server_roles']) + expected['workstation_roles'] and os_name != wanted:
                log['inconsistencies'].append({'template': name, 'item': 'os', 'role': role, 'data': os_name, 'config': wanted})
    COMMON_DIR.mkdir(parents=True, exist_ok=True)
    write_json(COMMON_DIR / 'templates.json', {
        'created': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'note': '只含角色级信息和与 MulVAL 程序有关的包；不含账户名、口令、密钥',
        'templates': templates})
    write_json(COMMON_DIR / 'extraction_log.json', log)
    write_checklist(COMMON_DIR / 'template_checklist.csv', templates, log)
    summary = {name: {'rules': len(t['rules']), 'policies': len(t['policies']), 'roles': len(t['role_zone']),
                      'references': sum(len(v) for v in t['references'].values())} for name, t in templates.items()}
    print(json.dumps({'templates': summary, 'dropped_rules': len(log['dropped_rules']),
                      'inconsistencies': len(log['inconsistencies']),
                      'unmapped_inside_hosts': len(log['unmapped_inside_hosts']),
                      'output': str(COMMON_DIR)}, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
