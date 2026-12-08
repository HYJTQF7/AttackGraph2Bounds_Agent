"""AIT 日志到有来源证据的原始 Facts；SQLite 控制内存，不读取攻击标签。"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
import sqlite3
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import yaml
from tqdm import tqdm

from .legacy_inventory import ROOT, save_json

ARITIES = {'attackerLocated': 1, 'hacl': 4, 'vulExists': 5, 'hostServiceInfo': 5,
           'filesWithAccess': 4, 'hasAccount': 2, 'illegalLogIn': 3}


def atom(value: str, mapping: dict[str, str]) -> str:
    """目标：编码特殊字符而不丢失身份；输入 str、反向字典；输出安全 str，原文留在字典。"""
    safe = value if re.fullmatch(r'(?:[a-z][A-Za-z0-9_]*|[0-9]+)', value) else 'id_' + hashlib.sha256(value.encode()).hexdigest()
    if safe in mapping and mapping[safe] != value:
        raise ValueError(f'实体编码冲突：{safe}')
    mapping[safe] = value
    return safe


def iso_us(value: str) -> int:
    """目标：把 UTC 时间变成整数微秒；输入 ISO str；输出 int；无时区按数据集 UTC。"""
    moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    origin = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = moment.astimezone(timezone.utc) - origin
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def utc(value: int) -> str:
    """目标：显示整数微秒时间；输入 int；输出带 UTC 时区的 ISO str。"""
    return datetime.fromtimestamp(value / 1_000_000, timezone.utc).isoformat()


def connect(path: Path) -> sqlite3.Connection:
    """目标：创建事实和规范化事件库；输入 Path；输出 sqlite3.Connection。"""
    db = sqlite3.connect(path)
    db.executescript('''
    CREATE TABLE facts(literal TEXT PRIMARY KEY,predicate TEXT,args TEXT,ts INTEGER,evidence TEXT,observations INTEGER);
    CREATE TABLE events(ts INTEGER,kind TEXT,source TEXT,line INTEGER,payload TEXT);
    CREATE INDEX event_time ON events(ts,source,line);
    CREATE INDEX fact_time ON facts(ts,literal);
    ''')
    return db


def add_fact(db: sqlite3.Connection, predicate: str, arguments: list[str], timestamp: int,
             evidence: dict, mapping: dict[str, str]) -> None:
    """目标：按语义去重并保留最早证据；输入 Connection、str、list[str]、int、dict、dict；输出 None。"""
    if predicate not in ARITIES or len(arguments) != ARITIES[predicate] or any(v == '' for v in arguments):
        raise ValueError(f'非法原始事实：{predicate}/{len(arguments)}')
    encoded = [atom(str(v), mapping) for v in arguments]
    literal = predicate + '(' + ','.join(encoded) + ')'
    db.execute('''INSERT INTO facts VALUES(?,?,?,?,?,1) ON CONFLICT(literal) DO UPDATE SET
       evidence=CASE WHEN excluded.ts<facts.ts THEN excluded.evidence ELSE facts.evidence END,
       ts=MIN(facts.ts,excluded.ts),observations=facts.observations+1''',
       (literal, predicate, json.dumps(encoded), timestamp, json.dumps(evidence, ensure_ascii=False)))


def normalize_header(name: str) -> str:
    """目标：去掉 Tstat 列号；输入原列名 str；输出统一 str。"""
    return re.sub(r':\d+$', '', re.sub(r'^#(?:\d+#)?', '', name))


def read_flows(raw: Path, db: sqlite3.Connection, config: dict, mapping: dict,
               topology: dict) -> dict:
    """目标：流式转换连接→hacl并记录五元组；输入路径/数据库/配置/映射/拓扑；输出计数 dict。"""
    counts = Counter()
    ip_hosts = {}
    ambiguous_ips = set()
    for host, entry in topology.items():
        for ip in entry.get('ipv4_addresses', []):
            if ip in ip_hosts and ip_hosts[ip] != host:
                ambiguous_ips.add(ip)
            ip_hosts[ip] = host
    def resolve(role: str, address: str) -> str:
        """目标：角色优先解析主机，外部 IP 保留独立身份；输入两个 str；输出 host str。"""
        if role in topology:
            return role
        if address in ip_hosts and address not in ambiguous_ips:
            return ip_hosts[address]
        counts['unmapped_endpoint_observations'] += 1
        return 'ip_' + address.replace('.', '_').replace(':', '_')
    paths = [raw / 'netflows/tcp_complete.csv', raw / 'netflows/udp_complete.csv']
    if config['include_incomplete']:
        paths.append(raw / 'netflows/tcp_nocomplete.csv')
    for path in paths:
        protocol = 'udp' if path.name.startswith('udp') else 'tcp'
        with path.open(encoding='utf-8', newline='') as stream:
            reader = csv.DictReader(stream)
            reader.fieldnames = [normalize_header(n) for n in reader.fieldnames or []]
            required = {'c_ip', 'c_port', 's_ip', 's_port', 'role_cli', 'role_serv'}
            if not required.issubset(reader.fieldnames):
                raise ValueError(f'{path}: 缺少列 {required - set(reader.fieldnames)}')
            for index, row in enumerate(tqdm(reader, desc=path.name, unit='flow', dynamic_ncols=True), 2):
                counts['flow_rows_seen'] += 1
                if config['max_flows'] and counts['flow_rows_seen'] > config['max_flows']:
                    counts['truncated_by_max_flows'] = 1
                    return dict(counts)
                try:
                    timestamp = int(Decimal(row['c_first_abs' if protocol == 'udp' else 'first']) * 1000)
                    sport, dport = int(row['c_port']), int(row['s_port'])
                    if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
                        raise ValueError('invalid port')
                except (ValueError, KeyError, ArithmeticError):
                    counts['malformed_flows'] += 1
                    continue
                if config.get('start_us') is not None and timestamp < config['start_us']:
                    counts['out_of_time_range'] += 1
                    continue
                if config.get('end_us') is not None and timestamp >= config['end_us']:
                    counts['out_of_time_range'] += 1
                    continue
                source = resolve(row['role_cli'], row['c_ip'])
                target = resolve(row['role_serv'], row['s_ip'])
                selected = config.get('hosts', [])
                if selected and any(h in topology and h not in selected for h in (source, target)):
                    counts['outside_host_subset'] += 1
                    continue
                payload = {'dataset_id': 'AIT-russellmitchell', 'event_id': f'{path.name}:{index}',
                           'timestamp': utc(timestamp), 'raw_src': row['c_ip'], 'raw_dst': row['s_ip'],
                           'src_port': sport, 'dst_port': dport, 'protocol': protocol,
                           'logical_src': source, 'logical_dst': target,
                           'role_cli': row['role_cli'], 'role_serv': row['role_serv'],
                           'raw_ref': str(path.relative_to(ROOT)), 'line': index,
                           'connection_class': path.stem,
                           'meaning': 'observed_flow_not_proof_of_attack_or_current_firewall_policy'}
                db.execute('INSERT INTO events VALUES(?,?,?,?,?)',
                           (timestamp, 'flow', payload['raw_ref'], index, json.dumps(payload)))
                add_fact(db, 'hacl', [source, target, protocol, str(dport)], timestamp, payload, mapping)
                counts['accepted_flows'] += 1
                if counts['accepted_flows'] % 10000 == 0:
                    db.commit()
    counts['ambiguous_ip_addresses'] = len(ambiguous_ips)
    return dict(counts)


def host_facts(raw: Path, db: sqlite3.Connection, config: dict, mapping: dict, origin: int) -> dict:
    """目标：从快照账户/运行服务/明确配置提取事实；输入 Path/Connection/配置/映射/起点；输出计数 dict。"""
    counts = Counter()
    for path in sorted((raw / 'logs/gather').glob('*/facts.json')):
        host = path.parent.name
        if config.get('hosts') and host not in config['hosts']:
            continue
        document = json.loads(path.read_text(encoding='utf-8'))
        facts = document['ansible_facts']
        snapshot = facts.get('date_time', {}).get('iso8601', '')
        if not snapshot:
            counts['hosts_without_snapshot_time'] += 1
            continue
        timestamp = origin if config['configuration_time'] == 'initial' else iso_us(snapshot)
        if timestamp < origin:
            timestamp = origin  # 已知前缀的最后快照，允许作为初始已知事实。
        if config.get('end_us') is not None and timestamp >= config['end_us']:
            counts['snapshots_after_end'] += 1
            continue
        evidence = {'raw_ref': str(path.relative_to(ROOT)), 'snapshot_time': snapshot,
                    'confidence': 'snapshot_configuration', 'configuration_time_policy': config['configuration_time']}
        passwd = path.parent / 'configs/passwd'
        if passwd.is_file():
            for number, line in enumerate(passwd.read_text(errors='replace').splitlines(), 1):
                fields = line.split(':')
                if len(fields) != 7:
                    continue
                add_fact(db, 'hasAccount', [host, fields[0]], timestamp,
                         {**evidence, 'raw_ref': str(passwd.relative_to(ROOT)), 'line': number,
                          'meaning': 'account_exists_not_unauthorized_login'}, mapping)
                counts['account_observations'] += 1
        services = facts.get('services', {})
        active_apache = any(s.get('state') in ('running', 'active') for n, s in services.items()
                            if n in ('apache2', 'apache2.service'))
        apache = path.parent / 'configs/apache2'
        env = apache / 'envvars'
        ports = apache / 'ports.conf'
        if not (active_apache and env.is_file() and ports.is_file()):
            continue
        principal = re.search(r'^\s*export\s+APACHE_RUN_USER=([a-zA-Z0-9_-]+)\s*$', env.read_text(), re.M)
        if not principal:
            counts['apache_unknown_runtime_user'] += 1
            continue
        # 读取配置明确列出的端口；IfModule 只有模块确实启用时才接受。
        stack, listening = [], set()
        enabled = {p.stem for p in (apache / 'mods-enabled').glob('*.load')}
        for line in ports.read_text().splitlines():
            condition = re.match(r'\s*<IfModule\s+(\S+)>', line)
            if condition:
                name = condition[1].replace('_module', '').replace('mod_', '').replace('.c', '')
                stack.append(name in enabled)
            elif re.match(r'\s*</IfModule>', line):
                if stack:
                    stack.pop()
            else:
                port = re.match(r'\s*Listen\s+(?:[0-9.]+:)?(\d+)\s*$', line)
                if port and all(stack):
                    listening.add(port[1])
        programs = ['apache']
        if config['declared_app_services']:
            if any(p.get('name') == 'wpdiscuz' and p.get('activate') for p in document.get('wp_plugins', [])):
                programs.append('wpdiscuz')
            if document.get('owncloud_version'):
                programs.append('owncloud')
        for program in programs:
            for port in sorted(listening):
                add_fact(db, 'hostServiceInfo', [host, program, 'tcp', port, principal[1]], timestamp,
                         {**evidence, 'ports_config': str(ports.relative_to(ROOT)),
                          'user_config': str(env.relative_to(ROOT)),
                          'meaning': 'running_apache_plus_configured_listen_and_user',
                          'application_binding': 'declared_configuration' if program != 'apache' else 'native_service'}, mapping)
                counts['service_observations'] += 1
    counts['ssh_service_omitted_unknown_session_principal'] = 1
    counts['illegalLogIn_not_inferred_from_failed_authentication'] = 1
    return dict(counts)


def audit_events(raw: Path, db: sqlite3.Connection, config: dict, mapping: dict) -> dict:
    """目标：关联 Audit 多行事件，可选生成历史读写能力事实；输入路径/数据库/配置/映射；输出计数 dict。"""
    counts = Counter()
    token = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
    for directory in sorted((raw / 'logs/gather').iterdir()):
        if not directory.is_dir() or (config.get('hosts') and directory.name not in config['hosts']):
            continue
        accounts = {}
        passwd = directory / 'configs/passwd'
        if passwd.exists():
            for line in passwd.read_text(errors='replace').splitlines():
                parts = line.split(':')
                if len(parts) == 7:
                    accounts[parts[2]] = parts[0]
        for path in sorted((directory / 'logs/audit').glob('audit.log*')):
            pending = OrderedDict()
            def emit(key: tuple, records: list) -> None:
                """目标：合并同 host/time/serial 的 Audit 字段；输入 tuple、list[dict]；输出 None/事件及可选事实。"""
                timestamp, serial = key
                if config.get('start_us') is not None and timestamp < config['start_us']:
                    return
                if config.get('end_us') is not None and timestamp >= config['end_us']:
                    return
                syscall = next((r for r in records if r['type'] == 'SYSCALL'), None)
                paths = [r for r in records if r['type'] == 'PATH']
                payload = {'host_id': directory.name, 'event_id': serial, 'timestamp': utc(timestamp),
                           'raw_ref': str(path.relative_to(ROOT)), 'records': records}
                db.execute('INSERT INTO events VALUES(?,?,?,?,?)',
                           (timestamp, 'audit', payload['raw_ref'], records[0]['line'], json.dumps(payload)))
                counts['normalized_audit_events'] += 1
                if not config['observed_file_access'] or not syscall or syscall.get('success') != 'yes':
                    return
                if syscall.get('arch') != 'c000003e' or syscall.get('syscall') not in ('2', '257'):
                    return  # 仅 x86-64 open/openat；不能套用其他架构编号。
                user = accounts.get(syscall.get('euid', ''))
                if not user:
                    counts['audit_unknown_euid'] += 1
                    return
                try:
                    flags = int(syscall['a1' if syscall['syscall'] == '2' else 'a2'], 16)
                except (KeyError, ValueError):
                    return
                if flags & 0o10000000:  # O_PATH 只打开路径句柄，不证明读写能力。
                    return
                access = {0: ['read'], 1: ['write'], 2: ['read', 'write']}.get(flags & 3, [])
                cwd = next((r.get('cwd') for r in records if r['type'] == 'CWD'), None)
                for entry in paths:
                    name = entry.get('name', '')
                    if not name or name == '(null)' or entry.get('nametype') == 'PARENT':
                        continue
                    if not entry.get('name_was_quoted'):
                        try:
                            name = bytes.fromhex(name).decode('utf-8')
                        except (ValueError, UnicodeError):
                            counts['undecodable_audit_paths'] += 1
                            continue
                    if not name.startswith('/'):
                        if not cwd:
                            counts['audit_relative_path_without_cwd'] += 1
                            continue
                        name = str(Path(cwd) / name)
                    for operation in access:
                        add_fact(db, 'filesWithAccess', [directory.name, user, operation, name], timestamp,
                                 {**payload, 'meaning': 'observed_successful_open_not_static_acl',
                                  'account_mapping': str(passwd.relative_to(ROOT))}, mapping)
            opener = gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rt', encoding='utf-8', errors='replace') as stream:
                for number, line in enumerate(stream, 1):
                    counts['audit_lines_seen'] += 1
                    match = re.search(r'type=(\w+).*?msg=audit\(([0-9.]+):(\d+)\)', line)
                    if not match:
                        counts['unparsed_audit_lines'] += 1
                        continue
                    timestamp = int(Decimal(match[2]) * 1_000_000)
                    key = (timestamp, match[3])
                    fields = {k: v.strip('"') for k, v in token.findall(line)}
                    fields.update(type=match[1], line=number,
                                  name_was_quoted=bool(re.search(r'\bname="', line)))
                    pending.setdefault(key, []).append(fields)
                    if match[1] == 'EOE':
                        emit(key, pending.pop(key))
                    # 事件通常相邻；保留 4096 组处理交错，边界不完整显式计数。
                    if len(pending) > 4096:
                        old_key, old_records = pending.popitem(last=False)
                        counts['audit_groups_flushed_at_buffer_limit'] += 1
                        emit(old_key, old_records)
                    if config['max_audit_lines'] and counts['audit_lines_seen'] >= config['max_audit_lines']:
                        for old_key, old_records in pending.items():
                            emit(old_key, old_records)
                        counts['audit_truncated'] = 1
                        return dict(counts)
                for key, records in pending.items():
                    emit(key, records)
            db.commit()
    return dict(counts)


def reviewed_cves(db: sqlite3.Connection, path: Path, mapping: dict, origin: int) -> dict:
    """目标：只加载人工启用且版本可追溯的漏洞；输入 Connection、CSV Path、dict、int；输出计数 dict。"""
    assets = list(csv.DictReader((ROOT / 'reports/ait/software_inventory.csv').open(encoding='utf-8-sig')))
    count = 0
    with path.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.DictReader(stream):
            if row.get('enabled', '').lower() != 'true':
                continue
            if row['range'] not in ('remoteExploit', 'localExploit') or row['impact'] not in ('privEscalation', 'denialOfService'):
                raise ValueError(f'请审核 range/impact：{row["cve_id"]}')
            asset = next((s for s in assets if s['host'] == row['host'] and s['product'] == row['program']
                          and s['package_version'] == row['package_version']), None)
            record_path = ROOT / 'data/cve/nvd_records' / (row['cve_id'] + '.json')
            if not asset or not record_path.exists() or not row.get('review_note') or not row.get('evidence'):
                raise ValueError(f'缺少资产、CVE 原记录或审核依据：{row}')
            record = json.loads(record_path.read_text())
            from .legacy_cves import cpe_matches
            if cpe_matches(record, asset)[0] != 'upstream_version_candidate':
                raise ValueError(f'软件版本不匹配 NVD 范围：{row["cve_id"]}')
            if not record.get('published') or record['published'][:10] > asset['snapshot_time'][:10]:
                raise ValueError(f'晚于主机快照或发布日期未知：{row["cve_id"]}')
            service = db.execute("SELECT MIN(ts) FROM facts WHERE predicate='hostServiceInfo' AND json_extract(args,'$[0]')=? AND json_extract(args,'$[1]')=?",
                                 (atom(row['host'], mapping), atom(row['program'], mapping))).fetchone()[0]
            if service is None:
                raise ValueError(f'漏洞没有同主机同程序的服务证据：{row["host"]}/{row["program"]}')
            add_fact(db, 'vulExists', [row['host'], row['cve_id'], row['program'], row['range'], row['impact']],
                     max(origin, service), {'raw_ref': str(path), **row,
                     'meaning': 'human_approved_version_candidate_not_scanner_confirmation'}, mapping)
            count += 1
    if count == 0:
        raise ValueError('CVE 审核表没有 enabled=true 的有效记录；请先审核，或使用 --cve-mode none。')
    return {'enabled_cve_facts': count}


def build(raw: Path, output: Path, config: dict) -> Path:
    """目标：生成可重放事实库；输入原数据 Path、输出 Path、配置 dict；输出 SQLite Path。"""
    output.mkdir(parents=True, exist_ok=False)
    db_path = output / 'evidence.sqlite'
    db = connect(db_path)
    mapping = {}
    topology = yaml.safe_load((raw / 'logs/processing/config/servers.yaml').read_text())
    if config['attacker_host'] not in topology:
        raise ValueError('起点必须是 servers.yaml 中明确的主机；不能从攻击标签自动推定。')
    if config.get('hosts') and config['attacker_host'] not in config['hosts']:
        raise ValueError('--hosts 必须包含攻击起点')
    counts = read_flows(raw, db, config, mapping, topology)
    minimum = db.execute('SELECT MIN(ts) FROM events').fetchone()[0]
    if minimum is None:
        raise ValueError('选定区间内没有可用网络流，请检查时间和主机过滤。')
    origin = config.get('start_us') if config.get('start_us') is not None else minimum
    add_fact(db, 'attackerLocated', [config['attacker_host']], origin,
             {'confidence': 'explicit_experiment_hypothesis', 'reason': config['seed_reason'],
              'not_inferred_from_attack_labels': True}, mapping)
    counts.update(host_facts(raw, db, config, mapping, origin))
    if config['include_audit']:
        counts.update(audit_events(raw, db, config, mapping))
    if config['cve_mode'] == 'reviewed':
        counts.update(reviewed_cves(db, Path(config['cve_review']), mapping, origin))
    db.commit()
    distribution = dict(db.execute('SELECT predicate,COUNT(*) FROM facts GROUP BY predicate'))
    dataset = yaml.safe_load((raw / 'logs/dataset.yaml').read_text())
    flow_range = db.execute("SELECT MIN(ts),MAX(ts) FROM events WHERE kind='flow'").fetchone()
    snapshot_range = db.execute("SELECT MIN(ts),MAX(ts) FROM facts WHERE predicate IN ('hasAccount','hostServiceInfo')").fetchone()
    save_json(output / 'atom_mapping.json', mapping)
    save_json(output / 'fact_coverage.json', {'counts': counts, 'facts': distribution,
              'missing_fact_types': sorted(set(ARITIES) - set(distribution)),
              'origin_us': origin, 'origin_utc': utc(origin), 'labels_used': False,
              'declared_log_interval': dataset, 'observed_flow_range_us': flow_range,
              'configuration_fact_range_us': snapshot_range,
              'configuration_after_last_flow': bool(snapshot_range[0] and flow_range[1] and snapshot_range[0] > flow_range[1]),
              'time_bounds': db.execute('SELECT MIN(ts),MAX(ts) FROM events').fetchone(),
              'limitations': ['hacl 是观测通信的累积模型，不证明当前防火墙许可',
                             '不从失败认证推断 illegalLogIn，不推定 ssh 用户权限',
                             '快照默认在采集时刻可见；initial 为显式回溯假设',
                             '审计权限为历史成功访问能力，不是静态 ACL 扫描']})
    db.close()
    return db_path
