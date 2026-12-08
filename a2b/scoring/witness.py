"""Stage 3 (scoring), witness features for the S3bench stress setting, and a GBDT with a
configurable feature list.

"Witness" features are indirect evidence a defender can see for a hidden fact, e.g. "the same CVE
was confirmed on other scanned hosts of this network" or "this destination endpoint has observed
traffic that is not in the documentation".  They matter when truth is correlated across hosts
(S3bench), and are useless under S1's independent 10 % vulnerability sampling.
(Old location: S3bench/lib_bench.py.)  Importing this module reads no data.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict

import numpy as np
import pandas as pd

from a2b.observation.observe import arguments, predicate
from a2b.scoring.features import CATEGORICAL, FEATURES, fact_table
from a2b.scoring.scorers import GBDTScorer

WITNESS = ['peer_cve_rate', 'peer_cve_n', 'role_vuln_rate', 'role_scanned_n', 'inv_stale',
           'host_cand_peer_rate', 'endpoint_undoc_obs', 'endpoint_doc_unobs']
FEATURES_WITNESS = FEATURES + WITNESS


def witness_table(prepared, facts: dict[str, set[str]]) -> pd.DataFrame:
    """目标：S2b 事实级特征 + 见证/结构特征；输入 StressPrepared、observe 结果；输出 DataFrame（FEATURES_WITNESS 各列）。

    见证特征只用防守方能看到的东西：
      peer_cve_rate / peer_cve_n   已扫描的其他主机上，同一 CVE 作为候选时被证实的比例（拉普拉斯平滑）和样本数；
      role_vuln_rate / role_scanned_n  同角色已扫描主机上候选被证实的比例和已扫描主机数；
      inv_stale                    资产清单的"补丁过期"标记（有噪声）；
      host_cand_peer_rate          该主机全部候选的 peer_cve_rate 的均值（主机级聚合）；
      endpoint_undoc_obs           同一目的端点上，流量日志里看到、但文档里没有的可达条数（影子规则的见证）；
      endpoint_doc_unobs           同一目的端点上，文档里有、源主机有其他流量被看到、但这条没被看到的比例（过期文档的见证）。
    """
    df = fact_table(prepared, facts)
    observed = facts['O']
    scanned = {arguments(t)[0] for t in observed if predicate(t) == 'networkServiceInfo'}
    role = {h['id']: h['role'] for h in prepared.network['hosts']}
    cve_n, cve_conf = Counter(), Counter()
    role_n, role_conf, role_hosts = Counter(), Counter(), Counter()
    for t in prepared.candidates:
        h, c, _p = arguments(t)
        if h in scanned:
            hit = int(t in observed)
            cve_n[c] += 1
            cve_conf[c] += hit
            role_n[role[h]] += 1
            role_conf[role[h]] += hit
    for h in scanned:
        if h in role:
            role_hosts[role[h]] += 1
    host_rates = defaultdict(list)
    for t in prepared.candidates:
        h, c, _p = arguments(t)
        host_rates[h].append((cve_conf[c] + 0.5) / (cve_n[c] + 1))
    o_hacl = [arguments(t) for t in observed if predicate(t) == 'hacl']
    doc = prepared.documented_hacl
    undoc_obs = Counter()
    src_seen = Counter()
    for a in o_hacl:
        t = f'hacl({",".join(a)})'
        if t not in doc:
            undoc_obs[(a[1], a[2], a[3])] += 1
        src_seen[a[0]] += 1
    doc_n, doc_unobs = Counter(), Counter()
    obs_set = {t for t in observed if predicate(t) == 'hacl'}
    for t in doc:
        s, d, p, port = arguments(t)
        if src_seen[s] > 0:
            doc_n[(d, p, port)] += 1
            doc_unobs[(d, p, port)] += int(t not in obs_set)
    rows = {k: [] for k in WITNESS}
    for term, cls in zip(df['term'], df['cls']):
        a = arguments(term)
        vals = dict.fromkeys(WITNESS, np.nan)
        if cls == 'vulExists':
            h, c = a[0], a[1]
            vals.update(peer_cve_rate=(cve_conf[c] + 0.5) / (cve_n[c] + 1), peer_cve_n=math.log1p(cve_n[c]),
                        role_vuln_rate=(role_conf[role.get(h)] + 0.5) / (role_n[role.get(h)] + 1),
                        role_scanned_n=role_hosts[role.get(h)], inv_stale=prepared.inv_stale.get(h, 0),
                        host_cand_peer_rate=float(np.mean(host_rates[h])) if host_rates[h] else np.nan)
        elif cls == 'hacl':
            ep = (a[1], a[2], a[3])
            vals.update(endpoint_undoc_obs=math.log1p(undoc_obs[ep]),
                        endpoint_doc_unobs=doc_unobs[ep] / doc_n[ep] if doc_n[ep] else np.nan)
        elif cls == 'networkServiceInfo':
            vals.update(inv_stale=prepared.inv_stale.get(a[0], 0))
        for k in WITNESS:
            rows[k].append(vals[k])
    for k in WITNESS:
        df[k] = rows[k]
    return df


class FeatureGBDT(GBDTScorer):
    """目标：可指定特征列表的 GBDT（S2b GBDTScorer 的特征是写死的 FEATURES）。"""

    def __init__(self, params: dict, seed: int, features: list[str]):
        super().__init__(params, seed)
        self.features = list(features)

    def fit(self, df: pd.DataFrame) -> 'FeatureGBDT':
        from sklearn.ensemble import HistGradientBoostingClassifier
        for c in CATEGORICAL:
            counts = df[c].dropna().value_counts()
            self.vocab[c] = {v: i for i, v in enumerate(counts.index[:250])}
        self.columns = {}
        for cls, part in df.groupby('cls'):
            y = part['label'].to_numpy()
            if y.min() == y.max():
                self.models[cls] = float(y[0])
                continue
            columns = [c for c in self.features if part[c].dropna().nunique() >= 2]
            mask = [c in CATEGORICAL for c in columns]
            model = HistGradientBoostingClassifier(categorical_features=mask, random_state=self.seed, **self.params)
            model.fit(self._matrix(part, columns), y)
            self.models[cls], self.columns[cls] = model, columns
        return self
