"""B：只读本地 Audit、认证日志与快照；不扫描、不下载、不读取攻击标签。"""
from __future__ import annotations

import csv
import gzip
import ipaddress
import itertools
import json
import posixpath
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Iterable, Iterator

from tqdm import tqdm

from .common import iso_us, utc, reference
from .common import PROJECT as ROOT, write_json as save_json
from .common import sha256 as digest

def read_json(path: Path) -> dict:
    """目标：只读主机配置；输入Path；输出dict。"""
    return json.loads(path.read_text(encoding="utf-8"))

from .schema import Event, Fact

AUDIT_HEADER = re.compile(r'\btype=(\w+).*?\bmsg=audit\(([0-9.]+):(\d+)\)')
AUDIT_FIELD = re.compile(r'(?<![\w-])([A-Za-z_][\w-]*)=("[^"\n]*"|\x27[^\x27\n]*\x27|\S+)')
AUTH_SUCCESS = re.compile(r'sshd\[(\d+)\]: Accepted (\S+) for (\S+) from (\S+) port (\d+)')


def open_text(path: Path):
    """目标：流式读取普通或 gzip 日志；输入 Path；输出文本文件上下文。"""
    return gzip.open(path, 'rt', encoding='utf-8', errors='replace') if path.suffix == '.gz' else path.open(encoding='utf-8', errors='replace')


def selected_hosts(raw: Path, config: dict) -> list[Path]:
    """目标：列出实际选择的主机目录；输入 Path/配置；输出 list[Path]。"""
    return [p for p in sorted((raw / 'logs/gather').iterdir()) if p.is_dir() and (not config.get('hosts') or p.name in config['hosts'])]


def in_time(ts: int, config: dict) -> bool:
    """目标：检查左闭右开 UTC 范围；输入微秒 int/配置；输出 bool。"""
    return (config.get('start_us') is None or ts >= config['start_us']) and (config.get('end_us') is None or ts < config['end_us'])


def account_snapshot(directory: Path) -> dict:
    """目标：读取 UID 名称映射及采集时间；输入主机 Path；输出 dict，不打印其他配置。"""
    document = read_json(directory / 'facts.json')
    facts = document.get('ansible_facts', {})
    timestamp = facts.get('date_time', {}).get('iso8601')
    accounts = {}
    passwd = directory / 'configs/passwd'
    if passwd.is_file():
        for line in passwd.read_text(errors='replace').splitlines():
            fields = line.split(':')
            if len(fields) == 7:
                accounts[fields[2]] = fields[0]
    return {'accounts': accounts, 'timestamp_us': iso_us(timestamp) if timestamp else None,
            'source': reference(passwd), 'services': facts.get('services', {})}


def decode_audit(value: str, quoted: bool = False) -> str:
    """目标：解码 Audit 十六进制字符串；输入 str/是否带引号；输出 str，错误抛 ValueError。"""
    if not quoted and re.fullmatch(r'(?:[0-9a-fA-F]{2})+', value):
        return bytes.fromhex(value).decode('utf-8')
    return value


def auth_time(line: str, year: int) -> int:
    """目标：解释 ISO 或 syslog 时间；输入日志 str/场景年份 int；输出 UTC 微秒 int。"""
    first = line.split(' ', 1)[0]
    if re.match(r'\d{4}-\d{2}-\d{2}T', first):
        return iso_us(first)
    match = re.match(r'([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)', line)
    if not match:
        raise ValueError('unrecognized_auth_timestamp')
    # 当前 AIT 场景在同一个公历年；日志无时区时显式按场景 UTC。
    months = {name: index for index, name in enumerate(('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'), 1)}
    moment = datetime(year, months[match[1]], int(match[2]), *map(int, match[3].split(':')), tzinfo=timezone.utc)
    return int(moment.timestamp()) * 1_000_000


def ingest_host_records(raw: Path, db: sqlite3.Connection, config: dict, output: Path) -> dict:
    """目标：按原始行记录去向并在 SQLite 关联跨文件事件；输入目录/库/配置/输出；输出计数 dict。"""
    db.executescript('''
      CREATE TABLE audit_records(host TEXT,ts INTEGER,serial TEXT,type TEXT,source TEXT,line INTEGER,fields TEXT);
      CREATE INDEX audit_group ON audit_records(host,ts,serial);
      CREATE INDEX audit_source_line ON audit_records(source,line);
      CREATE TABLE source_ledger(source TEXT,line INTEGER,kind TEXT,disposition TEXT,reason TEXT,event_key TEXT,
                                 PRIMARY KEY(source,line,kind));
      CREATE TABLE auth_events(host TEXT,ts INTEGER,source TEXT,line INTEGER,fields TEXT);
      CREATE INDEX auth_source ON auth_events(source,line);
    ''')
    counts, files = Counter(), []
    directories = selected_hosts(raw, config)
    config_files = []
    for directory in directories:
        for relative in ('facts.json','configs/passwd','configs/apache2/ports.conf','configs/apache2/envvars','configs/ssh/sshd_config'):
            path = directory / relative
            if path.is_file():
                config_files.append({'source': reference(path), 'sha256': digest(path)})
    audit_limit, auth_limit = int(config.get('max_audit_lines', 0)), int(config.get('max_auth_lines', 0))
    for directory in directories:
        audit_files = sorted((directory / 'logs/audit').glob('audit.log*'))
        auth_files = sorted((directory / 'logs').glob('auth.log*'))
        if not audit_files:
            counts['hosts_without_audit_file'] += 1
        if not auth_files:
            counts['hosts_without_auth_file'] += 1
        for kind, paths, limit in (('audit', audit_files, audit_limit), ('auth', auth_files, auth_limit)):
            for path in paths:
                count_key = kind + '_lines_read'
                if limit and counts[count_key] >= limit:
                    counts[kind + '_limit_reached'] = 1
                    files.append({'source': reference(path), 'kind': kind, 'read': False, 'reason': 'global_line_limit'})
                    continue
                source, read_count = reference(path), 0
                with open_text(path) as stream:
                    available = itertools.islice(stream, max(0, limit - counts[count_key])) if limit else stream
                    for number, line in enumerate(tqdm(available, desc=f'B {directory.name}/{path.name}', unit='line', leave=False), 1):
                        counts[count_key] += 1
                        read_count += 1
                        status, reason, key = 'normalized', '', ''
                        if kind == 'audit':
                            match = AUDIT_HEADER.search(line)
                            if not match:
                                status, reason = 'malformed', 'missing_audit_header'
                            else:
                                try:
                                    ts = int(Decimal(match[2]) * 1_000_000)
                                except (ArithmeticError, ValueError):
                                    status, reason = 'malformed', 'invalid_audit_timestamp'
                                else:
                                    key = f'{directory.name}:{ts}:{match[3]}'
                                    if not in_time(ts, config):
                                        status = 'filtered_time'
                                    else:
                                        fields, quoted = {}, []
                                        for name, value in AUDIT_FIELD.findall(line):
                                            if value.startswith(('"', "'")) and value[-1:] == value[:1]:
                                                quoted.append(name)
                                                value = value[1:-1]
                                            fields[name] = value
                                        fields['_quoted'] = quoted
                                        db.execute('INSERT INTO audit_records VALUES(?,?,?,?,?,?,?)',
                                                   (directory.name, ts, match[3], match[1], source, number, json.dumps(fields, ensure_ascii=False)))
                        else:
                            try:
                                ts = auth_time(line, int(config.get('auth_year', 2022)))
                            except (ValueError, KeyError):
                                status, reason = 'malformed', 'unknown_auth_time'
                            else:
                                if not in_time(ts, config):
                                    status = 'filtered_time'
                                else:
                                    match = AUTH_SUCCESS.search(line)
                                    if match:
                                        try:
                                            ipaddress.ip_address(match[4])
                                            if not 0 < int(match[5]) <= 65535:
                                                raise ValueError('port')
                                            fields = {'result': 'success', 'pid': match[1], 'method': match[2], 'user': match[3],
                                                      'source_ip': match[4], 'source_port': int(match[5]), 'is_unauthorized': None}
                                        except ValueError:
                                            status, reason = 'malformed', 'invalid_auth_address_or_port'
                                    elif 'sshd[' in line and ('Failed ' in line or 'Invalid user' in line):
                                        fields = {'result': 'failed', 'is_unauthorized': None}
                                    else:
                                        status, reason = 'filtered_non_ssh_auth', 'not_a_supported_ssh_authentication_event'
                                    if status == 'normalized':
                                        key = f'{directory.name}:auth:{ts}:{source}:{number}'
                                        db.execute('INSERT INTO auth_events VALUES(?,?,?,?,?)',
                                                   (directory.name, ts, source, number, json.dumps(fields, ensure_ascii=False)))
                        counts[kind + '_' + status] += 1
                        db.execute('INSERT INTO source_ledger VALUES(?,?,?,?,?,?)', (source, number, kind, status, reason, key))
                        if counts[count_key] % 10000 == 0:
                            db.commit()
                files.append({'source': source, 'kind': kind, 'read': True, 'read_lines': read_count,
                              'sha256': digest(path), 'limit_may_truncate': bool(limit and counts[count_key] >= limit)})
                if limit and counts[count_key] >= limit:
                    counts[kind + '_limit_reached'] = 1
    db.commit()
    save_json(output / 'host_source_manifest.json', {'files': files, 'config_files': config_files, 'counts': dict(counts),
              'auth_time_assumption': f'syslog 无时区按 UTC；无年份按当前 AIT 场景 {config.get("auth_year", 2022)} 年解释。',
              'ledger': '同一输出目录evidence.sqlite的source_ledger表，逐原始行记录去向；未复制原始日志。'})
    return dict(counts)


def iter_host_events(db: sqlite3.Connection, counts: Counter) -> Iterator[Event]:
    """目标：按 host/time/eventID 合并跨轮转 Audit；输入 Connection/计数器；输出 Event 迭代器。"""
    cursor = db.execute('SELECT host,ts,serial,type,source,line,fields FROM audit_records ORDER BY host,ts,serial,source,line')
    for (host, ts, serial), grouped in itertools.groupby(cursor, key=lambda r: r[:3]):
        records, unique, refs = [], set(), []
        for _, _, _, kind, source, number, fields in grouped:
            data = json.loads(fields)
            marker = (kind, json.dumps(data, sort_keys=True))
            refs.append({'raw_ref': source, 'line': number})
            if marker in unique:
                counts['audit_duplicate_records'] += 1
                continue
            unique.add(marker)
            records.append({'type': kind, **data})
        counts['audit_event_groups'] += 1
        yield Event(host, ts, 'audit', refs[0]['raw_ref'], refs[0]['line'],
                    {'serial': serial, 'records': records, 'raw_refs': refs})
    for host, ts, source, line, fields in db.execute('SELECT host,ts,source,line,fields FROM auth_events ORDER BY ts,source,line'):
        counts['auth_events'] += 1
        yield Event(host, ts, 'auth', source, line, json.loads(fields))


def derive_host_facts(events: Iterable[Event], raw: Path, config: dict, db: sqlite3.Connection,
                      counts: Counter) -> Iterator[Fact]:
    """目标：保存主机观测并生成有证据事实；输入事件流/目录/配置/库/计数器；输出 Fact 流。"""
    snapshots = {p.name: account_snapshot(p) for p in selected_hosts(raw, config)}
    for event in events:
        evidence = {'raw_ref': event.source, 'line': event.line, 'host': event.host,
                    'observed_at': utc(event.timestamp_us), 'labels_used': False}
        if event.kind == 'auth':
            db.execute('INSERT INTO events VALUES(?,?,?,?,?)', (event.timestamp_us, 'auth', event.source, event.line,
                       json.dumps({'host': event.host, **event.fields}, ensure_ascii=False)))
            if event.fields['result'] == 'success':
                counts['successful_auth_observations'] += 1
                yield Fact('hasAccount', (event.host, event.fields['user']), event.timestamp_us,
                           {**evidence, 'meaning': 'observed_successful_login_account_not_unauthorized_login'})
            else:
                counts['failed_auth_not_illegalLogIn'] += 1
            continue
        records = event.fields['records']
        syscalls = [r for r in records if r['type'] == 'SYSCALL']
        summary = {'host': event.host, 'event_id': event.fields['serial'], 'raw_refs': event.fields['raw_refs'],
                   'record_types': sorted({r['type'] for r in records})}
        if len(syscalls) != 1:
            counts['audit_without_unique_syscall'] += 1
            db.execute('INSERT INTO events VALUES(?,?,?,?,?)', (event.timestamp_us, 'audit', event.source, event.line, json.dumps(summary)))
            continue
        syscall = syscalls[0]
        summary['process'] = {k: syscall[k] for k in ('pid','ppid','comm','exe','uid','euid','fsuid','auid','arch','syscall','success') if k in syscall}
        if 'exe' in summary['process']:
            try:
                summary['process']['exe'] = decode_audit(syscall['exe'], 'exe' in syscall.get('_quoted', []))
            except (ValueError, UnicodeError):
                counts['undecodable_process_exe'] += 1
        execution = [r for r in records if r['type'] == 'EXECVE']
        if execution:
            argv = {}
            for record in execution:
                for key, value in record.items():
                    if re.fullmatch(r'a\d+', key):
                        try:
                            argv[int(key[1:])] = decode_audit(value, key in record.get('_quoted', []))
                        except (ValueError, UnicodeError):
                            counts['undecodable_execve_arg'] += 1
            summary['process']['argv'] = [argv[k] for k in sorted(argv)]
        summary['meaning'] = 'process_observation_not_complete_process_lifecycle'
        db.execute('INSERT INTO events VALUES(?,?,?,?,?)', (event.timestamp_us, 'process_observed', event.source, event.line, json.dumps(summary, ensure_ascii=False)))
        counts['process_observations'] += 1
        if syscall.get('success') != 'yes':
            counts['file_capability_not_successful'] += 1
            continue
        if syscall.get('arch') != 'c000003e' or syscall.get('syscall') not in ('2', '257'):
            counts['not_supported_x86_64_open'] += 1
            continue
        paths = [r for r in records if r['type'] == 'PATH']
        try:
            if int(syscall.get('items', '-1')) != len(paths) or not paths:
                raise ValueError('incomplete_paths')
            flags = int(syscall['a1' if syscall['syscall'] == '2' else 'a2'], 16)
        except (ValueError, KeyError):
            counts['incomplete_open_records'] += 1
            continue
        if flags & 0o10000000:
            counts['o_path_not_read_write'] += 1
            continue
        operations = {0: ('read',), 1: ('write',), 2: ('read', 'write')}.get(flags & 3, ())
        uid = syscall.get('fsuid', syscall.get('euid', ''))
        if not uid.isdecimal() or uid in ('4294967295', '18446744073709551615'):
            counts['unknown_file_credential'] += 1
            continue
        snapshot = snapshots[event.host]
        user = snapshot['accounts'].get(uid, 'uid_' + uid)
        visible = event.timestamp_us
        if uid in snapshot['accounts'] and config.get('configuration_time') != 'initial':
            if snapshot['timestamp_us'] is None:
                counts['unknown_identity_snapshot_time'] += 1
                continue
            visible = max(visible, snapshot['timestamp_us'])
        cwd_record = next((r for r in records if r['type'] == 'CWD'), {})
        try:
            cwd = decode_audit(cwd_record.get('cwd', ''), 'cwd' in cwd_record.get('_quoted', []))
        except (ValueError, UnicodeError):
            cwd = ''
        for record in paths:
            if record.get('nametype') in ('PARENT', 'DELETE') or record.get('name') in ('', None, '(null)'):
                continue
            try:
                path = decode_audit(record['name'], 'name' in record.get('_quoted', []))
            except (ValueError, UnicodeError):
                counts['undecodable_path'] += 1
                continue
            if not path.startswith('/'):
                # openat 的相对路径只有 AT_FDCWD 才能结合 CWD；其他 dirfd 不能猜。
                if syscall['syscall'] == '257':
                    try:
                        dirfd = int(syscall['a0'], 16)
                    except (KeyError, ValueError):
                        dirfd = None
                    if dirfd not in (0xffffffffffffff9c, 0xffffff9c):
                        counts['relative_openat_unknown_dirfd'] += 1
                        continue
                if not cwd.startswith('/'):
                    counts['relative_path_without_cwd'] += 1
                    continue
                path = posixpath.join(cwd, path)
            if not in_time(visible, config):
                counts['file_fact_not_visible_in_selected_time'] += 1
                continue
            for operation in operations:
                counts['file_capability_observations'] += 1
                yield Fact('filesWithAccess', (event.host, user, operation, posixpath.normpath(path)), visible,
                           {**evidence, 'raw_refs': event.fields['raw_refs'], 'uid': uid, 'credential': 'fsuid' if 'fsuid' in syscall else 'euid',
                            'account_snapshot': snapshot['source'], 'identity_visible_us': visible,
                            'identity_mapping': 'snapshot_name_association_at_visibility_time' if uid in snapshot['accounts'] else 'unresolved_numeric_uid',
                            'meaning': 'successful_open_capability_not_actual_read_write_bytes_or_static_acl',
                            'path_resolution': 'observed_lexical_path_not_symlink_resolution'})

