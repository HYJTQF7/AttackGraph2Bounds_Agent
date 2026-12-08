"""B 的来源检查和分层样本；独立核对生成事实所需的原始前提。"""
from __future__ import annotations

import csv
import itertools
import json
import posixpath
import re
from collections import Counter
from decimal import Decimal
from pathlib import Path

from tqdm import tqdm

from ait.facts import ARITIES, iso_us
from ait.inventory import ROOT, save_csv, save_json
from .common import digest, read_json, readonly
from .host_adapter import auth_time, decode_audit, open_text
from .validation import encoded


def verify_host_ingestion(database: Path, config: dict, output: Path) -> dict:
    """目标：重新逐行核对主机日志入库；输入库/配置/输出；输出计数和失败位置 dict。"""
    manifest = read_json(output / 'host_source_manifest.json')
    counts, failures, sources = Counter(), [], []
    with readonly(database) as db:
        for item in manifest['files']:
            if not item.get('read'):
                continue
            source, kind = item['source'], item['kind']
            path = ROOT / source
            if kind == 'audit':
                query = '''SELECT l.line,l.disposition,a.ts,a.serial,a.type,a.fields,a.host FROM source_ledger l
                           LEFT JOIN audit_records a ON a.source=l.source AND a.line=l.line
                           WHERE l.source=? AND l.kind='audit' ORDER BY l.line'''
            else:
                query = '''SELECT l.line,l.disposition,a.ts,a.fields,a.host FROM source_ledger l
                           LEFT JOIN auth_events a ON a.source=l.source AND a.line=l.line
                           WHERE l.source=? AND l.kind='auth' ORDER BY l.line'''
            stored = iter(db.execute(query, (source,)))
            current = next(stored, None)
            file_checked, file_failed = 0, 0
            with open_text(path) as stream:
                selected_lines = itertools.islice(stream, item['read_lines'])
                for line_number, line in enumerate(tqdm(selected_lines, total=item['read_lines'], desc=f'B 复核 {path.name}', unit='line', leave=False), 1):
                    file_checked += 1
                    valid = current is not None and current[0] == line_number
                    if valid and kind == 'audit':
                        match = re.search(r'\btype=(\w+)\s+msg=audit\(([0-9.]+):(\d+)\)', line)
                        if match:
                            try:
                                ts = int(Decimal(match[2]) * 1_000_000)
                            except (ArithmeticError, ValueError):
                                ts = None
                            if ts is None:
                                valid = current[1] == 'malformed' and current[2] is None
                                if not valid:
                                    file_failed += 1
                                    if len(failures) < 100:
                                        failures.append({'source': source, 'line': line_number, 'kind': kind})
                                current = next(stored, None)
                                continue
                            in_range = (config.get('start_us') is None or ts >= config['start_us']) and (config.get('end_us') is None or ts < config['end_us'])
                            if in_range:
                                valid = current[1] == 'normalized' and (current[2], current[3], current[4]) == (ts, match[3], match[1]) and current[6] == path.parents[2].name
                                data = json.loads(current[5]) if current[5] else {}
                                for key in ('arch','syscall','success','pid','ppid','uid','euid','fsuid','auid','a0','a1','a2','a3','items','name','nametype','cwd','comm','exe'):
                                    if key not in data:
                                        continue
                                    found = re.search(r'(?<![\w-])' + key + r'=("[^"\n]*"|\S+)', line)
                                    if not found or found[1].strip('"') != data[key]:
                                        valid = False
                            else:
                                valid = current[1] == 'filtered_time' and current[2] is None
                        else:
                            valid = current[1] == 'malformed' and current[2] is None
                    elif valid:
                        try:
                            ts = auth_time(line, config['auth_year'])
                            in_range = (config.get('start_us') is None or ts >= config['start_us']) and (config.get('end_us') is None or ts < config['end_us'])
                            if not in_range:
                                valid = current[1] == 'filtered_time' and current[2] is None
                            elif current[1] == 'normalized':
                                data = json.loads(current[3]) if current[3] else {}
                                valid = current[2] == ts and current[4] == path.parent.parent.name
                                if data.get('result') == 'success':
                                    match = re.search(r'Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)', line)
                                    valid = valid and bool(match) and (data.get('method'), data.get('user'), data.get('source_ip'), data.get('source_port')) == (match[1], match[2], match[3], int(match[4]))
                                else:
                                    valid = valid and 'sshd[' in line and ('Failed ' in line or 'Invalid user' in line)
                            else:
                                valid = current[1] in ('filtered_non_ssh_auth', 'malformed') and current[2] is None
                        except (ValueError, KeyError):
                            valid = current[1] == 'malformed' and current[2] is None
                    if not valid:
                        file_failed += 1
                        if len(failures) < 100:
                            failures.append({'source': source, 'line': line_number, 'kind': kind})
                    current = next(stored, None)
            leftovers = int(current is not None) + sum(1 for _ in stored)
            unchanged = digest(path) == item['sha256']
            valid_file = file_failed == 0 and file_checked == item['read_lines'] and leftovers == 0 and unchanged
            counts['read_rows_checked'] += file_checked
            counts['failed_rows'] += file_failed
            sources.append({'source': source, 'kind': kind, 'checked': file_checked, 'failed': file_failed,
                            'unmatched_stored_rows': leftovers, 'source_unchanged': unchanged, 'passed': valid_file})
            print(f'B 原始主机日志复核：{source}，{file_checked}行，差异{file_failed}', flush=True)
    result = {'passed': all(s['passed'] for s in sources), 'counts': dict(counts), 'sources': sources,
              'failure_examples': failures, 'scope': '核对本次实际读取的全部主机日志行；不包含因范围或上限而未读取的文件。'}
    save_json(output / 'host_ingestion_checks.json', result)
    return result


def verify_host_facts(database: Path, coverage: dict, output: Path) -> dict:
    """目标：逐事实复核主机证据；输入 SQLite/覆盖 dict/输出 Path；输出 dict 与检查 CSV。"""
    mapping = read_json(database.parent / 'atom_mapping.json')
    config = read_json(database.parent / 'preparation_config.json')
    counts, samples, failures, account_cache, snapshot_times = Counter(), [], [], {}, {}
    failed_count = 0
    fields = ['fact', 'predicate', 'source', 'line', 'passed', 'issues']
    with readonly(database) as db, (output / 'host_fact_checks.csv').open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        cursor = db.execute('SELECT literal,predicate,args,ts,evidence FROM facts ORDER BY predicate,literal')
        for text, predicate, arguments, visible, evidence in tqdm(cursor, desc='B 全部事实证据检查', unit='fact'):
            args, ev, issues = json.loads(arguments), json.loads(evidence), []
            original = [mapping.get(a, a) for a in args]
            if predicate not in ARITIES or len(args) != ARITIES[predicate] or any(encoded(mapping.get(a, a)) != a for a in args):
                issues.append('fact_contract')
            if predicate == 'attackerLocated':
                if not ev.get('not_inferred_from_attack_labels'):
                    issues.append('seed_not_explicit')
            else:
                path = ROOT / ev.get('raw_ref', '')
                if not ev.get('raw_ref') or not path.is_file():
                    issues.append('missing_source')
            meaning = ev.get('meaning', '')
            if predicate == 'filesWithAccess':
                refs = ev.get('raw_refs', [])
                records, source_coordinates = [], set()
                for ref in refs:
                    found = db.execute('SELECT type,fields,ts,host FROM audit_records WHERE source=? AND line=?', (ref['raw_ref'], ref['line'])).fetchall()
                    records.extend({'type': kind, **json.loads(payload)} for kind, payload, _, _ in found)
                    source_coordinates.update((host, ts) for _, _, ts, host in found)
                unique = {(r['type'], json.dumps(r, sort_keys=True)): r for r in records}
                records = list(unique.values())
                calls = [r for r in records if r['type'] == 'SYSCALL']
                if len(calls) != 1:
                    issues.append('missing_unique_syscall')
                else:
                    call = calls[0]
                    paths = [r for r in records if r['type'] == 'PATH']
                    try:
                        flags = int(call['a1' if call['syscall'] == '2' else 'a2'], 16)
                        allowed = {0: {'read'}, 1: {'write'}, 2: {'read','write'}}.get(flags & 3, set())
                        if call.get('success') != 'yes' or call.get('arch') != 'c000003e' or call.get('syscall') not in ('2','257') or flags & 0o10000000 or original[2] not in allowed:
                            issues.append('unsupported_open_capability')
                        if int(call.get('items', '-1')) != len(paths) or call.get('fsuid', call.get('euid')) != ev.get('uid'):
                            issues.append('path_group_or_credential')
                        cwd = next((r for r in records if r['type'] == 'CWD'), {})
                        cwd_value = decode_audit(cwd.get('cwd', ''), 'cwd' in cwd.get('_quoted', []))
                        candidates = set()
                        for item in paths:
                            if item.get('nametype') in ('PARENT','DELETE') or item.get('name') in (None,'','(null)'):
                                continue
                            value = decode_audit(item['name'], 'name' in item.get('_quoted', []))
                            if not value.startswith('/'):
                                if call['syscall'] == '257' and int(call.get('a0', '0'), 16) not in (0xffffffffffffff9c, 0xffffff9c):
                                    continue
                                if not cwd_value.startswith('/'):
                                    continue
                                value = posixpath.join(cwd_value, value)
                            candidates.add(posixpath.normpath(value))
                        if original[3] not in candidates:
                            issues.append('file_path')
                    except (ValueError, KeyError, UnicodeError):
                        issues.append('undecodable_open_evidence')
                if not ev.get('observed_at') or visible < iso_us(ev['observed_at']) or visible != ev.get('identity_visible_us'):
                    issues.append('file_visibility_time')
                if source_coordinates != {(original[0], iso_us(ev['observed_at']))}:
                    issues.append('source_event_host_or_timestamp')
                if not meaning.startswith('successful_open_capability'):
                    issues.append('file_semantics')
                account_path = ROOT / ev.get('account_snapshot', '')
                if ev.get('identity_mapping') == 'snapshot_name_association_at_visibility_time':
                    if account_path not in account_cache:
                        account_cache[account_path] = account_path.read_text(errors='replace').splitlines() if account_path.is_file() else []
                    lines = account_cache[account_path]
                    if not any(len(parts := line.split(':')) == 7 and parts[0] == original[1] and parts[2] == ev.get('uid') for line in lines):
                        issues.append('uid_name_mapping')
                    if account_path not in snapshot_times:
                        snapshot_document = read_json(account_path.parent.parent / 'facts.json')
                        stamp = snapshot_document.get('ansible_facts', {}).get('date_time', {}).get('iso8601')
                        snapshot_times[account_path] = iso_us(stamp) if stamp else None
                    expected = iso_us(ev['observed_at'])
                    if config.get('configuration_time') != 'initial':
                        if snapshot_times[account_path] is None:
                            issues.append('missing_account_snapshot_time')
                        else:
                            expected = max(expected, snapshot_times[account_path])
                    if visible != expected:
                        issues.append('identity_visible_before_snapshot')
            elif predicate == 'hasAccount' and meaning.startswith('observed_successful_login'):
                found = db.execute('SELECT host,fields FROM auth_events WHERE source=? AND line=?', (ev.get('raw_ref'), ev.get('line'))).fetchall()
                if not any(host == original[0] and (data := json.loads(payload)).get('result') == 'success' and data.get('user') == original[1] for host, payload in found):
                    issues.append('successful_auth_account')
            elif predicate == 'hasAccount' and meaning == 'account_exists_not_unauthorized_login':
                lines = (ROOT / ev['raw_ref']).read_text(errors='replace').splitlines()
                line = int(ev.get('line', 0)) - 1
                if not 0 <= line < len(lines) or lines[line].split(':')[0] != original[1]:
                    issues.append('passwd_account')
            elif predicate == 'hostServiceInfo':
                if not all((ROOT / ev.get(k, '')).is_file() for k in ('ports_config','user_config')):
                    issues.append('service_configuration')
                if ev.get('meaning') != 'running_apache_plus_configured_listen_and_user':
                    issues.append('unsupported_service_evidence')
            elif predicate == 'illegalLogIn':
                if meaning != 'explicitly_reviewed_successful_unauthorized_ssh_login' or not ev.get('review_note'):
                    issues.append('unreviewed_illegal_login')
            row = {'fact': text, 'predicate': predicate, 'source': ev.get('raw_ref', ''),
                   'line': ev.get('line', ''), 'passed': not issues, 'issues': ';'.join(issues)}
            if config.get('detailed_output') or issues:
                writer.writerow(row)
            failed_count += bool(issues)
            counts[predicate] += 1
            if sum(1 for s in samples if s['predicate'] == predicate) < 5:
                samples.append({**row, 'arguments_original': original, 'visible_us': visible, 'evidence': ev})
            if issues and len(failures) < 100:
                failures.append(row)
        ledger_count = db.execute('SELECT COUNT(*) FROM source_ledger').fetchone()[0]
    # CSV 记录全部失败；JSON 仅保留前100条，避免失败时报告无界膨胀。
    if not config.get('detailed_output') and failed_count == 0:
        (output / 'host_fact_checks.csv').unlink()
    summary = {'passed': failed_count == 0 and coverage['all_read_host_lines_classified'],
               'facts_checked': sum(counts.values()), 'by_type': dict(counts), 'failed_count': failed_count,
               'failure_examples': failures, 'ledger_rows': ledger_count, 'source_truncated': coverage['truncated'],
               'scope': '全部输出事实的格式与证据前提自动核验；分层样本用于人工复核，不等于全部安全语义真值。'}
    save_json(output / 'host_fact_validation.json', summary)
    save_json(output / 'host_samples.json', {'selection': '每种原始事实最多5条确定性样本；不是随机准确率估计', 'samples': samples})
    return summary
