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

from .cpe import cpe_matches
from .legacy_facts import add_fact, atom, iso_us, utc
from .legacy_inventory import ROOT, save_csv, save_json
from baseline.common import digest, read_json
from .schema import Event, Fact
from .host_events import open_text, selected_hosts, in_time, account_snapshot, decode_audit, auth_time, ingest_host_records, iter_host_events, derive_host_facts
from .cpe import has_extra_cpe_conditions


AUDIT_HEADER = re.compile(r'\btype=(\w+).*?\bmsg=audit\(([0-9.]+):(\d+)\)')
AUDIT_FIELD = re.compile(r'(?<![\w-])([A-Za-z_][\w-]*)=("[^"\n]*"|\x27[^\x27\n]*\x27|\S+)')
AUTH_SUCCESS = re.compile(r'sshd\[(\d+)\]: Accepted (\S+) for (\S+) from (\S+) port (\d+)')


def bind_reviewed_cves(raw: Path, db: sqlite3.Connection, mapping: dict, config: dict, output: Path) -> list[Fact]:
    """目标：离线评估候选并绑定服务；输入目录/库/映射/配置/输出；输出漏洞 Fact list。"""
    policy = config.get('cve_policy', 'none')
    requested = []
    if policy == 'none':
        save_json(output / 'cve_assessment.json', {'policy': policy, 'candidates': [], 'enabled_facts': 0,
                  'download_performed': False, 'all_installed_software_covered': False})
        save_csv(output / 'cve_assessment.csv', [], ['host','program','cve_id','eligible','issues'])
        return []
    if policy == 'reviewed':
        review = Path(config['cve_review'])
        with review.open(encoding='utf-8-sig', newline='') as stream:
            requested = [r for r in csv.DictReader(stream) if r.get('enabled', '').lower() == 'true']
        if not requested:
            raise ValueError('人工审核表尚无 enabled=true 记录；可先使用 --cve-policy declared-candidate 评估声明版本候选，或完成审核后重试。')
    elif policy == 'declared-candidate':
        for directory in selected_hosts(raw, config):
            document = read_json(directory / 'facts.json')
            for plugin in document.get('wp_plugins', []):
                if plugin.get('name') == 'wpdiscuz' and plugin.get('activate') and plugin.get('version'):
                    requested.append({'host': directory.name, 'program': 'wpdiscuz', 'cve_id': 'CVE-2020-24186',
                                      'package_version': str(plugin['version']), 'range': 'remoteExploit', 'impact': 'privEscalation',
                                      'review_note': '显式声明版本候选实验，不是漏洞扫描确证或人工核实安装。'})
    elif policy != 'none':
        raise ValueError('未知 CVE 策略')
    results, facts = [], []
    with (ROOT / 'reports/ait/software_inventory.csv').open(encoding='utf-8-sig', newline='') as stream:
        inventory = list(csv.DictReader(stream))
    for row in requested:
        issues = []
        if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', row['cve_id']):
            raise ValueError('CVE编号格式不合法')
        path = ROOT / 'data/cve/nvd_records' / (row['cve_id'] + '.json')
        asset = next((a for a in inventory if a['host'] == row['host'] and a['product'] == row['program'] and a['package_version'] == row['package_version']), None)
        services = []
        for arguments, ts, evidence in db.execute("SELECT args,ts,evidence FROM facts WHERE predicate='hostServiceInfo'"):
            args = json.loads(arguments)
            if [mapping.get(a, a) for a in args[:2]] == [row['host'], row['program']]:
                services.append((args, ts, json.loads(evidence)))
        record = read_json(path) if path.is_file() else {}
        if not asset:
            issues.append('no_matching_asset_inventory')
        else:
            asset_path = ROOT / asset['evidence']
            document = read_json(asset_path) if asset_path.is_file() else {}
            if asset.get('evidence_kind') == 'declared_application_configuration':
                if row['program'] == 'wpdiscuz':
                    current = any(p.get('name') == 'wpdiscuz' and p.get('activate') and str(p.get('version')) == row['package_version'] for p in document.get('wp_plugins', []))
                else:
                    current = row['program'] == 'owncloud' and str(document.get('owncloud_version')) == row['package_version']
            else:
                current = any(str(p.get('version')) == row['package_version'] for p in document.get('ansible_facts', {}).get('packages', {}).get(asset.get('package', ''), []))
            if not current:
                issues.append('asset_inventory_not_supported_by_current_snapshot')
        if not record or record.get('id') != row['cve_id'] or record.get('vulnStatus') == 'Rejected':
            issues.append('missing_or_rejected_cve')
        if asset and cpe_matches(record, asset)[0] != 'upstream_version_candidate':
            issues.append('version_not_matched')
        if not services:
            issues.append('no_same_host_program_service')
        if asset and (not record.get('published') or record['published'][:10] > asset['snapshot_time'][:10]):
            issues.append('published_after_snapshot_or_unknown')
        if has_extra_cpe_conditions(record) and row.get('platform_reviewed', '').lower() != 'true':
            issues.append('extra_platform_conditions_require_review')
        if asset and asset.get('evidence_kind') == 'ansible_installed_package' and row.get('vendor_status') != 'affected':
            issues.append('distribution_backport_status_requires_affected_evidence')
        if row.get('range') not in ('remoteExploit', 'localExploit') or row.get('impact') not in ('privEscalation', 'denialOfService'):
            issues.append('missing_rule_semantics')
        if policy == 'reviewed' and (not row.get('evidence') or not row.get('review_note')):
            issues.append('missing_manual_review_evidence')
        visible = max([s[1] for s in services] + [iso_us(asset['snapshot_time']) if asset else 0])
        evidence = {'raw_ref': asset['evidence'] if asset else '', 'cve_record': str(path.relative_to(ROOT)),
                    'cve_sha256': digest(path) if path.is_file() else None, 'service_evidence': [s[2] for s in services],
                    'policy': policy, 'review': row, 'meaning': 'version_candidate_not_scanner_confirmation',
                    'application_binding': 'declared_configuration_not_runtime_plugin_verification',
                    'impact_note': 'privEscalation 为官方规则用语；RCE 得到服务用户能力，不自动等于 root。'}
        if not issues and in_time(visible, config):
            facts.append(Fact('vulExists', tuple(row[k] for k in ('host','cve_id','program','range','impact')), visible, evidence))
        elif not in_time(visible, config):
            issues.append('not_visible_in_selected_time')
        results.append({**row, 'eligible': not issues, 'issues': ';'.join(issues), 'services': len(services),
                        'visible_utc': utc(visible), 'evidence_level': policy, 'confirmed_vulnerable': False})
    save_json(output / 'cve_assessment.json', {'policy': policy, 'candidates': results, 'enabled_facts': len(facts),
              'download_performed': False, 'all_installed_software_covered': False})
    fields = ['host','program','cve_id','package_version','eligible','issues','services','visible_utc','evidence_level','confirmed_vulnerable']
    save_csv(output / 'cve_assessment.csv', results, fields)
    return facts


def reviewed_logins(path: Path | None, db: sqlite3.Connection, raw: Path, config: dict) -> list[Fact]:
    """目标：仅从明确审核的成功认证建立 illegalLogIn；输入审核 Path/库/原目录/配置；输出 Fact list。"""
    if path is None:
        return []
    results = []
    with path.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.DictReader(stream):
            if row.get('enabled', '').lower() != 'true':
                continue
            if not row.get('review_note') or row.get('protocol') != 'tcp':
                raise ValueError('未授权登录审核缺少说明或不是受支持的 TCP/SSH 证据')
            selected = db.execute('SELECT host,ts,fields FROM auth_events WHERE source=? AND line=?',
                                  (row['source'], int(row['line']))).fetchall()
            if len(selected) != 1 or selected[0][0] != row['host'] or json.loads(selected[0][2]).get('result') != 'success':
                raise ValueError('illegalLogIn 必须引用本次选中且成功的认证事件；失败记录不能使用')
            directory = raw / 'logs/gather' / row['host']
            cfg = directory / 'configs/ssh/sshd_config'
            explicit_ports = set(re.findall(r'^\s*Port\s+(\d+)\s*(?:#.*)?$', cfg.read_text(), re.M)) if cfg.is_file() else set()
            if row['port'] not in explicit_ports:
                raise ValueError('审核的服务器端口缺少显式 sshd Port 配置；不会把客户端源端口当服务端口')
            snap = account_snapshot(directory)
            visible = max(selected[0][1], snap['timestamp_us'] or selected[0][1])
            if in_time(visible, config):
                results.append(Fact('illegalLogIn', (row['host'], 'tcp', row['port']), visible,
                                   {'raw_ref': row['source'], 'line': int(row['line']), 'review_table': str(path),
                                    'review_note': row['review_note'], 'meaning': 'explicitly_reviewed_successful_unauthorized_ssh_login',
                                    'rule_limitation': '官方 illegalLogIn 不含用户参数；hasAccount 的组合语义按原规则保留。'}))
    return results


def extend_host_input(raw: Path, database: Path, config: dict, output: Path) -> tuple[dict, list[Fact]]:
    """目标：一次补充基础主机输入并生成独立 CVE 增量；输入目录/库/配置/输出；输出覆盖 dict 与 CVE Fact list。"""
    mapping = read_json(database.parent / 'atom_mapping.json')
    with sqlite3.connect(database) as db:
        counts = Counter(ingest_host_records(raw, db, config, output))
        for fact in derive_host_facts(iter_host_events(db, counts), raw, config, db, counts):
            fact.validate()
            add_fact(db, fact.predicate, list(fact.arguments), fact.timestamp_us, fact.evidence, mapping)
        for fact in reviewed_logins(Path(config['login_review']) if config.get('login_review') else None, db, raw, config):
            fact.validate()
            add_fact(db, fact.predicate, list(fact.arguments), fact.timestamp_us, fact.evidence, mapping)
            counts['reviewed_illegalLogIn_observations'] += 1
        db.commit()
        cves = bind_reviewed_cves(raw, db, mapping, config, output)
        for fact in cves:
            for value in fact.arguments:
                atom(value, mapping)
        distribution = dict(db.execute('SELECT predicate,COUNT(*) FROM facts GROUP BY predicate'))
        ledger_count = db.execute('SELECT COUNT(*) FROM source_ledger').fetchone()[0]
        read_count = counts['audit_lines_read'] + counts['auth_lines_read']
        coverage = {'counts': dict(counts), 'facts_without_cve': distribution,
                    'cve_overlay_facts': len(cves), 'all_read_host_lines_classified': ledger_count == read_count,
                    'truncated': bool(counts['audit_limit_reached'] or counts['auth_limit_reached']),
                    'missing_types_without_cve': sorted(set(('attackerLocated','hacl','vulExists','hostServiceInfo','filesWithAccess','hasAccount','illegalLogIn')) - set(distribution)),
                    'not_implemented_stage_C': ['PageRank','PMM','Host-Centric','APD/ASI'],
                    'identity_time_note': '用稍后账户快照关联 UID 名称的文件事实延后至快照可见；不伪装为日志当时已知。',
                    'authentication_note': '成功登录只补账户观测；未审核时不生成 illegalLogIn，也不默认 root/SSH 会话服务。'}
    save_json(database.parent / 'atom_mapping.json', mapping)
    save_json(output / 'host_fact_coverage.json', coverage)
    return coverage, cves
