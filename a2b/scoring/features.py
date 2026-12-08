"""Stage 3 (scoring), features: one row per hidden fact (every fact in D ∪ C).

Plain-language summary for ML readers
-------------------------------------
Each hidden fact becomes a tabular example.  The label is "is this fact in the true set T?"
(available only for simulated networks; used for training / calibration / evaluation).  The
features use only what a defender can see: facts in O, the documented firewall policy, the asset
inventory (host role, security zone, installed software) and which hosts were scanned.

Columns
  CATEGORICAL  template, fact class (hacl / vulExists / networkServiceInfo), source (D or C),
               role/zone of the one or two hosts involved, protocol/port, program, CVE effect.
  NUMERIC      network size tier, whether the destination port is observed for other sources,
               observation rate of each endpoint, how many candidates a host has, ...
(Old location: S2b/lib_s2b.py.)  Importing this module reads no data.

S2b 公共库（特征部分）：隐藏事实（D ∪ C）的特征。特征只用防守方看得到的东西：O 里的事实、文档化策略、
资产清单（角色、安全区、软件）、哪些主机做过扫描。真值 T 只用来打标签。
"""
from __future__ import annotations

import math
from collections import Counter

import numpy as np
import pandas as pd

from a2b.observation.observe import arguments, predicate

CATEGORICAL = ['template', 'cls', 'source', 'role_a', 'zone_a', 'role_b', 'zone_b', 'proto_port', 'program', 'effect']
NUMERIC = ['tier', 'derived', 'scanned_a', 'scanned_b',
           'o_dstport', 'o_szone_dstport', 'doc_szone_dstport', 'o_undoc_zones_port', 'o_undoc_src', 'o_undoc_dst',
           'src_obs_rate', 'dst_obs_rate', 'n_cand_host', 'n_cand_prog', 'remote', 'log_hosts']
FEATURES = CATEGORICAL + NUMERIC


def fact_table(prepared, facts: dict[str, set[str]]) -> pd.DataFrame:
    """目标：给一个网络的隐藏事实（D ∪ C）建特征表；输入 S2a 的 Prepared、observe 的结果 {'O','D','C'}；
    输出 DataFrame，每条隐藏事实一行：term、label（是否在 T 里）和 FEATURES 各列。"""
    network = prepared.network
    hosts = {h['id']: h for h in network['hosts']}
    role = {h: v['role'] for h, v in hosts.items()}
    zone = {h: v['zone'] for h, v in hosts.items()}
    role['internet'], zone['internet'] = 'internet', 'inet'
    zone_size = Counter(zone.values())
    observed = facts['O']
    scanned = {arguments(t)[0] for t in observed if predicate(t) == 'networkServiceInfo'}
    o_hacl = [arguments(t) for t in observed if predicate(t) == 'hacl']
    documented = prepared.documented_hacl
    doc_args = [arguments(t) for t in documented]
    o_dstport, o_szone_dstport, doc_szone_dstport = Counter(), Counter(), Counter()
    o_undoc_zones, o_undoc_src, o_undoc_dst = Counter(), Counter(), Counter()
    o_src, o_dst, doc_src, doc_dst = Counter(), Counter(), Counter(), Counter()
    for s, d, p, port in o_hacl:
        o_dstport[(d, p, port)] += 1
        o_szone_dstport[(zone[s], d, p, port)] += 1
        o_src[s] += 1
        o_dst[d] += 1
    for t, (s, d, p, port) in zip([f'hacl({",".join(a)})' for a in o_hacl], o_hacl):
        if t not in documented:
            o_undoc_zones[(zone[s], zone[d], p, port)] += 1
            o_undoc_src[s] += 1
            o_undoc_dst[d] += 1
    for s, d, p, port in doc_args:
        doc_szone_dstport[(zone[s], d, p, port)] += 1
        doc_src[s] += 1
        doc_dst[d] += 1
    cand_host, cand_prog = Counter(), Counter()
    for t in prepared.candidates:
        h, _cve, prog = arguments(t)
        cand_host[h] += 1
        cand_prog[(h, prog)] += 1
    n_hosts = len(hosts)
    base = {'template': network['template'], 'tier': network['tier'], 'log_hosts': math.log(n_hosts)}
    rows = []
    for source in ('D', 'C'):
        for t in facts[source]:
            pred, args = predicate(t), arguments(t)
            row = dict(base, term=t, cls=pred, source=source, label=int(t in prepared.truth),
                       role_a=None, zone_a=None, role_b=None, zone_b=None, proto_port=None, program=None, effect=None,
                       derived=0, scanned_a=0, scanned_b=0, o_dstport=0.0, o_szone_dstport=0.0, doc_szone_dstport=0.0,
                       o_undoc_zones_port=0.0, o_undoc_src=0.0, o_undoc_dst=0.0, src_obs_rate=np.nan,
                       dst_obs_rate=np.nan, n_cand_host=0.0, n_cand_prog=0.0, remote=0)
            if pred == 'hacl':
                s, d, p, port = args
                row.update(role_a=role.get(s), zone_a=zone.get(s), role_b=role.get(d), zone_b=zone.get(d),
                           proto_port=f'{p}/{port}', derived=int(p in ('httpProtocol', 'nfsProtocol')),
                           scanned_a=int(s in scanned), scanned_b=int(d in scanned),
                           o_dstport=o_dstport[(d, p, port)] / (n_hosts + 1),
                           o_szone_dstport=o_szone_dstport[(zone[s], d, p, port)] / zone_size[zone[s]],
                           doc_szone_dstport=doc_szone_dstport[(zone[s], d, p, port)] / zone_size[zone[s]],
                           o_undoc_zones_port=math.log1p(o_undoc_zones[(zone[s], zone[d], p, port)]),
                           o_undoc_src=math.log1p(o_undoc_src[s]), o_undoc_dst=math.log1p(o_undoc_dst[d]),
                           src_obs_rate=o_src[s] / doc_src[s] if doc_src[s] else np.nan,
                           dst_obs_rate=o_dst[d] / doc_dst[d] if doc_dst[d] else np.nan)
            elif pred == 'vulExists':
                h, _cve, prog = args
                props = prepared.candidates.get(t, set())
                effects = sorted({'/'.join(arguments(x)[1:]) for x in props})
                row.update(role_a=role.get(h), zone_a=zone.get(h), program=prog, effect='+'.join(effects),
                           scanned_a=int(h in scanned), n_cand_host=math.log1p(cand_host[h]),
                           n_cand_prog=math.log1p(cand_prog[(h, prog)]),
                           remote=int(any(e.startswith('remote') for e in effects)))
            elif pred == 'networkServiceInfo':
                h, prog, p, port, _user = args
                row.update(role_a=role.get(h), zone_a=zone.get(h), program=prog, proto_port=f'{p}/{port}',
                           scanned_a=int(h in scanned))
            rows.append(row)
    return pd.DataFrame(rows)


def template_key(df: pd.DataFrame) -> pd.Series:
    """目标：只看模板的基线用的"角色级事实"键；输入特征表；输出每行一个字符串键。

    hacl：（源角色, 目的角色, 协议/端口, D 或 C）；vulExists：（主机角色, CVE, 程序）；networkServiceInfo：（角色, 程序, 端口）。
    键里不含主机编号，所以同一模板、同一档的不同网络之间可以比较。
    """
    cve = df['term'].str.extract(r'^vulExists\([^,]+,([^,]+),')[0].fillna('')
    return (df['cls'] + '|' + df['source'] + '|' + df['role_a'].fillna('') + '|' + df['role_b'].fillna('') + '|'
            + df['proto_port'].fillna('') + '|' + df['program'].fillna('') + '|' + cve)
