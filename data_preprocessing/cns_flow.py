"""CNS 流量入口：逐行核对原始 NetFlow 与已处理事件，保留来源并按固定窗口聚合。"""
from __future__ import annotations

import csv
import ipaddress
import json
import math
from collections import Counter
from decimal import Decimal
from pathlib import Path

from tqdm import tqdm

from .common import stable_hash, utc
from .cns_state import accessibility, canonical_ip, endpoint, identifier
from .network import normalized_header


def number(value: object) -> float | None:
    """目标：读取可缺失的非负统计数；输入原始值 object；输出有限 float|None，不把缺失填成零。"""
    try:
        result = float(value)
        return result if math.isfinite(result) and result >= 0 else None
    except (ValueError, TypeError):
        return None


def ingest_flows(source_db, target_db, project: Path, begin: int, finish: int, width: int,
                 owners: dict, bindings: list[dict], known_hosts: set[str], known_subnets: list[dict]) -> dict:
    """目标：构建有来源的窗口观测；输入两 SQLite Connection、项目 Path、时间 int、身份/租约数据；输出审计 dict。

    外层遍历源 CSV，内层按真实行号对齐已处理事件；相同五元组的多次通信不会被误删。
    只有全部原始字段相同的重复行才合并；重复来源仍留在 raw_records 中可追溯。
    """
    source_counts = source_db.execute("SELECT source,COUNT(*) FROM events WHERE kind='flow' GROUP BY source ORDER BY source").fetchall()
    if not source_counts:
        raise ValueError('公共输入没有flow事件，不能生成窗口数据库')
    counts, per_window, endpoints = Counter(), Counter(), {}
    sources = set()
    for source, total in source_counts:
        path = (project / source).resolve()
        if not path.is_relative_to((project / 'data/ait/raw/netflows').resolve()):
            raise ValueError('NetFlow 来源不在公共原始目录内：' + source)
        sources.add(path)
        cursor = iter(source_db.execute("SELECT line,ts,payload FROM events WHERE kind='flow' AND source=? ORDER BY line", (source,)))
        pending = next(cursor, None)
        seen_content = {}
        with path.open(encoding='utf-8-sig', newline='') as stream, tqdm(total=total, desc=path.name + ' 核对', unit='flow') as progress:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)):
                raise ValueError('原始 CSV 列名为空或重复')
            for line_number, raw_fields in enumerate(reader, 2):
                if pending is None:
                    break
                if line_number < pending[0]:
                    continue
                if line_number != pending[0]:
                    raise ValueError('同一来源行重复或来源行号无效')
                _, timestamp, old = pending
                old = json.loads(old)
                if None in raw_fields:
                    raise ValueError('原始 CSV 行宽超出表头')
                normalized = {normalized_header(k): v for k, v in raw_fields.items()}
                proto = old['protocol'].strip().lower()
                if proto not in ('tcp', 'udp'):
                    raise ValueError('当前输入只支持 TCP/UDP NetFlow')
                raw_ts = int(Decimal(normalized['c_first_abs' if proto == 'udp' else 'first']) * 1000)
                src_ip, dst_ip = canonical_ip(normalized['c_ip']), canonical_ip(normalized['s_ip'])
                sport, dport = int(normalized['c_port']), int(normalized['s_port'])
                if raw_ts != timestamp or timestamp != old['timestamp_us'] or not 0 <= sport <= 65535 or not 0 <= dport <= 65535:
                    raise ValueError(f'原始/已处理时间或端口不一致：{source}:{line_number}')
                if (src_ip, dst_ip, sport, dport) != (canonical_ip(old['raw_src']), canonical_ip(old['raw_dst']), old['src_port'], old['dst_port']):
                    raise ValueError(f'原始/已处理五元组不一致：{source}:{line_number}')
                counts['processed_rows_checked'] += 1
                progress.update(1)
                pending = next(cursor, None)
                if not begin <= timestamp < finish:
                    counts['outside_requested_range'] += 1
                    continue
                window_id = (timestamp - begin) // width
                rid = identifier('record', [source, line_number])
                content = stable_hash(raw_fields)
                duplicate = seen_content.get(content)
                seen_content.setdefault(content, rid)
                src, unknown_src = endpoint(src_ip, timestamp, owners, bindings)
                dst, unknown_dst = endpoint(dst_ip, timestamp, owners, bindings)
                for item in (unknown_src, unknown_dst):
                    if item:
                        # 广播地址也只是端点，不赋予虚构的软件或漏洞。
                        for subnet in known_subnets:
                            addr, net = ipaddress.ip_address(item['ips'][0]), ipaddress.ip_network(subnet['cidr'])
                            if addr.version == net.version == 4 and addr == net.broadcast_address:
                                item['entity_kind'] = 'broadcast_address'
                        endpoints[item['host_id']] = item
                decision = dict(old['configuration_decision'])
                # 源端口约束可能导致同一目标端口不同判定，保留条件以免错误合并。
                decision['source_port_condition'] = sport if any(len(e.get('tokens', [])) > 5 and e['tokens'][5] != '-' for e in decision.get('evidence', [])) else None
                logical_dst = identifier('host', decision['logical_dst'])
                if logical_dst not in known_hosts:
                    logical_dst = dst
                access = accessibility(decision, src, logical_dst, 'flow_endpoint_configuration')
                access['observed_dst_host_id'] = dst
                access['accessibility_id'] = identifier('accessibility', {k: v for k, v in access.items() if k != 'accessibility_id'})
                # 临时 VPN 地址的路由不由静态解释器覆盖，不能沿用旧快照的永久身份。
                if any(b['ip'] in (src_ip, dst_ip) for b in bindings):
                    access.update(status='unknown', reason='temporal_vpn_route_not_modelled', route_status='unknown', matched_rule_ids=[], path=None)
                    access['accessibility_id'] = identifier('accessibility', {k: v for k, v in access.items() if k != 'accessibility_id'})
                norm = {'source_record_id': rid, 'timestamp_us': timestamp, 'timestamp': utc(timestamp),
                        'src_ip': src_ip, 'src_port': sport, 'dst_ip': dst_ip, 'dst_port': dport,
                        'protocol': proto, 'src_host_id': src, 'dst_host_id': dst,
                        'policy_accessibility_id': access['accessibility_id']}
                target_db.execute('INSERT INTO raw_records VALUES(?,?,?,?,?,?,?,?,?)',
                                  (rid, source, line_number, timestamp, window_id, duplicate,
                                   json.dumps(raw_fields, ensure_ascii=False), json.dumps(norm), content))
                counts['raw_records_preserved'] += 1
                if duplicate:
                    counts['exact_duplicates_removed'] += 1
                    continue
                counts['retained_records'] += 1
                per_window[window_id] += 1
                target_db.execute('INSERT OR IGNORE INTO accessibility VALUES(?,?,?,?,?)',
                                  (window_id, access['accessibility_id'], src, logical_dst, json.dumps(access, ensure_ascii=False)))
                flow_id = identifier('flow', [window_id, src, dst, proto, dport])
                target_db.execute('''INSERT INTO flow_members VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                                  (window_id, flow_id, rid, src, dst, proto, dport, sport, timestamp,
                                   number(normalized.get('c_bytes_all')), number(normalized.get('s_bytes_all')),
                                   number(normalized.get('c_pkts_all')), number(normalized.get('s_pkts_all'))))
                counts['policy_' + access['status']] += 1
                counts['dnat_observations'] += int(bool(decision.get('backend_ip')))
                if counts['retained_records'] % 10000 == 0:
                    target_db.commit()
        if pending is not None:
            raise ValueError('原始文件提前结束，无法找到已处理事件的来源行：' + source)
    target_db.commit()
    if counts['processed_rows_checked'] != sum(r[1] for r in source_counts):
        raise ValueError('已处理事件未全部关联原始数据')
    for item in sorted(endpoints.values(), key=lambda r: r['host_id']):
        target_db.execute('INSERT INTO endpoints VALUES(?,?)', (item['host_id'], json.dumps(item)))
    return {'counts': dict(counts), 'source_paths': sorted(sources), 'window_counts': dict(per_window)}


def aggregate_window(db, window_id: int) -> list[dict]:
    """目标：合并本窗口同方向同目标端口通信；输入 Connection、窗口 int；输出 observed_flows list[dict]。

    循环只读取本窗口 flow_members；src_ports/raw_refs 完整保留，统计缺失独立计数。
    """
    groups = {}
    for row in db.execute('SELECT * FROM flow_members WHERE window_id=? ORDER BY flow_id,ts,record_id', (window_id,)):
        _, fid, rid, src, dst, proto, port, sport, ts, cb, sb, cp, sp = row
        item = groups.setdefault(fid, {'flow_id': fid, 'src_host_id': src, 'dst_host_id': dst,
                                      'protocol': proto, 'dst_port': port, 'src_ports_seen': set(),
                                      'record_count': 0, 'first_seen_us': ts, 'last_seen_us': ts,
                                      'raw_refs': [], 'extra_flow_features': {}, 'missing_extra_fields': {}})
        item['record_count'] += 1
        item['src_ports_seen'].add(sport)
        item['last_seen_us'] = ts
        item['raw_refs'].append(rid)
        for key, value in zip(('client_bytes', 'server_bytes', 'client_packets', 'server_packets'), (cb, sb, cp, sp)):
            if value is None:
                item['missing_extra_fields'][key] = item['missing_extra_fields'].get(key, 0) + 1
            else:
                item['extra_flow_features'][key] = item['extra_flow_features'].get(key, 0) + value
    result = []
    for item in groups.values():
        item['src_ports_seen'] = sorted(item['src_ports_seen'])
        item['first_seen'], item['last_seen'] = utc(item['first_seen_us']), utc(item['last_seen_us'])
        item['meaning'] = 'observed communication; not permission or attack success'
        result.append(item)
    return result
