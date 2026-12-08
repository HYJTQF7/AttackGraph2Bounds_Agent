"""S3bench 公共库：专项压力测试场景（stress benchmark），专门放大 S2a/S2b 暴露的三个问题。

在 S1 的网络（拓扑、服务、软件版本、真实防火墙规则都不变）上，重新定义两样东西：
  1. 漏洞真值（问题 1：S1 里漏洞真值是 10% 哈希抽样，任何打分器 AUROC≈0.5）
     改为"有结构、可学习"的真值：
       - 每个网络、每个角色有一个"疏于打补丁"的比例 q_r ~ Beta(a, b)；每台主机以 q_r 的概率是疏于管理的（latent）；
       - 每个网络里每个 CVE 有一个"在本网络配置下可利用"的开关 e_c ~ Bernoulli(p_cve)，同一网络里所有主机共享；
       - 候选 (h, c) 为真 ⇔ e_c = 1 且 (h 疏于管理时以 p_neglected、否则以 p_managed 的概率)。
     防守方能看到的"见证"信号：做过扫描的同网络主机上同一 CVE 是否被证实（peer witness）、同角色已扫描主机的漏洞证实率、
     资产清单里一个有噪声的"补丁过期"标记。真值只用于打标签和求真值图。
  2. 文档漂移（问题 2：S1 的漂移很轻，按文档的图几乎就是真值）
     在 S1 的 rules_documented 推出的可达关系上，按"服务端点"为单位再加两类漂移：
       - 影子规则（shadow）：一部分真实可达的端点 (目的, 协议, 端口) 整个不在文档里，只能靠 C 补回；
       - 过期文档（stale）：一部分端点在文档里被写成对若干安全区（可能含外网）开放，实际不通，是 D 里的假事实。
问题 3（核实优先级）在 step5 里用这个场景的区间做预算曲线。
本模块只定义函数，导入时不读数据。
"""
from __future__ import annotations

import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

BENCH_DIR = Path(__file__).resolve().parent
PROJECT = BENCH_DIR.parent
for extra in (PROJECT / 'S1', PROJECT / 'S2a', PROJECT / 'S2b'):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from lib_common import rng_for  # noqa: E402
from lib_observe import (Prepared, arguments, documented_raw, enumerated_raw, expand_hacl,  # noqa: E402
                         predicate)
from lib_s2b import CATEGORICAL, FEATURES, GBDTScorer, fact_table  # noqa: E402
from data_preprocessing.common import atom  # noqa: E402

WITNESS = ['peer_cve_rate', 'peer_cve_n', 'role_vuln_rate', 'role_scanned_n', 'inv_stale',
           'host_cand_peer_rate', 'endpoint_undoc_obs', 'endpoint_doc_unobs']
FEATURES_WITNESS = FEATURES + WITNESS


def load_bench_config(path: Path | None = None) -> dict:
    """目标：读取 S3bench 配置；输入配置路径（默认 S3bench/config/bench_v1.yaml）；输出 dict。"""
    path = Path(path) if path else BENCH_DIR / 'config' / 'bench_v1.yaml'
    config = yaml.safe_load(path.read_text(encoding='utf-8'))
    config['config_path'] = str(path)
    return config


def output_root(config: dict) -> Path:
    """目标：S3bench 输出目录；输入配置；输出 Path。"""
    return PROJECT / config['output_dir']


# ------------------------------------------------------------------ 压力场景：重定义真值与文档
class StressPrepared(Prepared):
    """目标：在 S2a 的 Prepared 之上换掉漏洞真值和文档化可达，其余（拓扑、真实可达、候选、观测模型）沿用。

    observe() 直接继承：它读 self.truth、self.true_vul、self.documented_hacl，这里都已替换。
    """

    def __init__(self, folder: Path, family: str, vdb, catalog: dict, drop: tuple[str, ...], bench: dict):
        super().__init__(folder, family, vdb, catalog, drop)
        self.bench = bench
        nid = self.network['id']
        self._stress_vulns(rng_for('s3bench-vuln', bench['seed'], nid))
        self._stress_drift(rng_for('s3bench-drift', bench['seed'], nid))

    # 问题 1：可学习的漏洞真值
    def _stress_vulns(self, rng: np.random.Generator) -> None:
        spec = self.bench['vuln_truth']
        hosts = self.network['hosts']
        roles = sorted({h['role'] for h in hosts})
        q = {r: float(rng.beta(spec['neglect_beta'][0], spec['neglect_beta'][1])) for r in roles}
        self.neglected = {h['id']: bool(rng.random() < q[h['role']]) for h in hosts}
        flip = spec['inventory_flag']
        self.inv_stale = {h: int(rng.random() < (flip['neglected'] if n else flip['managed']))
                          for h, n in self.neglected.items()}
        cves = sorted({arguments(t)[1] for t in self.candidates})
        self.cve_on = {c: bool(rng.random() < spec['p_cve_exploitable']) for c in cves}
        new_vul = set()
        for t in sorted(self.candidates):
            h, c, _p = arguments(t)
            p = spec['p_neglected'] if self.neglected[h] else spec['p_managed']
            if self.cve_on[c] and rng.random() < p:
                new_vul.add(t)
        old_vul = self.true_vul
        old_props = {t for t in self.truth if predicate(t) == 'vulProperty'}
        new_props = set().union(*(self.candidates[t] for t in new_vul)) if new_vul else set()
        self.truth = (self.truth - old_vul - old_props) | new_vul | new_props
        self.true_vul = new_vul
        self.s1_true_vul = old_vul

    # 问题 2：强文档漂移（按服务端点成片地漂）
    def _stress_drift(self, rng: np.random.Generator) -> None:
        spec = self.bench['drift']
        net = self.network
        doc = set(documented_raw(net))
        actual = self.actual_raw
        zone_of = {h['id']: h['zone'] for h in net['hosts']}
        zone_of['internet'] = 'inet'
        endpoints = sorted({(d, p, int(port)) for d, p, port in net['endpoints']})
        by_endpoint_actual = defaultdict(set)
        for r in actual:
            by_endpoint_actual[(r[1], r[2], r[3])].add(r)
        enumerated = enumerated_raw(net)
        by_endpoint_enum = defaultdict(set)
        for r in enumerated:
            by_endpoint_enum[(r[1], r[2], r[3])].add(r)
        zones = sorted(set(zone_of.values()))
        self.shadow_endpoints, self.stale_endpoints = [], []
        for ep in endpoints:
            if by_endpoint_actual[ep] and rng.random() < spec['shadow_endpoint_rate']:
                doc -= by_endpoint_actual[ep]
                self.shadow_endpoints.append(ep)
        for ep in endpoints:
            if rng.random() < spec['stale_endpoint_rate']:
                k = int(rng.integers(1, spec['stale_max_zones'] + 1))
                pool = [z for z in zones if z != zone_of.get(ep[0])]
                chosen = set(rng.choice(pool, size=min(k, len(pool)), replace=False).tolist()) if pool else set()
                if rng.random() < spec['stale_internet_prob']:
                    chosen.add('inet')
                added = {r for r in by_endpoint_enum[ep] if zone_of.get(r[0]) in chosen and r not in actual}
                if added:
                    doc |= added
                    self.stale_endpoints.append(ep)
        self.documented_raw_stress = doc
        self.documented_hacl = expand_hacl(doc, net, self.spec)

    def stress_stats(self) -> dict:
        """目标：本网络压力场景的统计；输入无；输出计数 dict。"""
        return {'vul_true_new': len(self.true_vul), 'vul_true_s1': len(self.s1_true_vul),
                'vul_candidates': len(self.candidates),
                'neglected_hosts': int(sum(self.neglected.values())), 'n_hosts': len(self.hosts),
                'shadow_endpoints': len(self.shadow_endpoints), 'stale_endpoints': len(self.stale_endpoints),
                'doc_false_hacl': len(self.documented_hacl - self.true_hacl),
                'true_hacl_undocumented': len(self.true_hacl - self.documented_hacl),
                'true_hacl': len(self.true_hacl)}


# ------------------------------------------------------------------ 见证特征
def witness_table(prepared: StressPrepared, facts: dict[str, set[str]]) -> pd.DataFrame:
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


def make_prepared(path: str, observe: dict, shared: tuple, bench: dict) -> StressPrepared:
    """目标：便捷构造；输入网络目录、S2a 观测配置、(vdb, catalog, drop)、bench 配置；输出 StressPrepared。"""
    vdb, catalog, drop = shared
    return StressPrepared(Path(path), observe['family'], vdb, catalog, drop, bench)


def md(df: pd.DataFrame, index: bool = True) -> str:
    """目标：DataFrame 写成 Markdown 表（不依赖 tabulate）；输入 DataFrame、是否带索引；输出字符串。"""
    d = df.reset_index() if index else df
    fmt = lambda v: f'{v:.3f}' if isinstance(v, float) else str(v)  # noqa: E731
    lines = ['| ' + ' | '.join(map(str, d.columns)) + ' |', '|' + '---|' * len(d.columns)]
    lines += ['| ' + ' | '.join(fmt(v) for v in row) + ' |' for row in d.itertuples(index=False)]
    return '\n'.join(lines)


# ------------------------------------------------------------------ 按事实类别分开的阈值（类别条件分位数）
def class_thresholds(scores: dict, fraction: float) -> dict:
    """目标：同一个放行比例 f 在每个事实类别里各取一个阈值；输入 {类别: 训练分数数组}、f；输出 {类别: τ}。

    S2b 用一个全局 τ，各类别分数的量纲不同（漏洞的基率 ~5%，可达 ~35%），全局阈值要么漏掉真漏洞、要么放进大量假可达。
    这里沿同一个 f 在每类里取 (1−f) 分位数，路径仍是一维、单调的，CRC 的保证不变。
    """
    from lib_s2b import upper_tail_threshold
    return {c: upper_tail_threshold(s, fraction) for c, s in scores.items()}


def build_grids_cls(config: dict, train_scores: dict) -> dict:
    """目标：按类别的阈值网格；输入配置、{打分器: {'C': {类别: 分数}, 'D': {类别: 分数}}}；输出 {打分器: {'upper','lower'}}。

    upper：[(f, {类别: τ})]（只作用于 C）；lower：[(λ, {类别: τ_D}, {类别: τ_C})]。
    """
    import math as _m
    grids = {}
    for name, sc in train_scores.items():
        upper = [(f, class_thresholds(sc['C'], f)) for f in config['upper_fractions']]
        lower = [(f, class_thresholds(sc['D'], f), {c: _m.inf for c in sc['C']}) for f in config['lower_d_fractions']]
        lower += [(1.0 + f, {c: -_m.inf for c in sc['D']}, class_thresholds(sc['C'], f)) for f in config['lower_c_fractions']]
        grids[name] = {'upper': upper, 'lower': lower}
    return grids


def admitted_cls(df: pd.DataFrame, scores: np.ndarray, source: str, taus: dict) -> set[str]:
    """目标：取某来源里分数 ≥ 本类别阈值的事实；输入特征表、分数、'D'/'C'、{类别: τ}；输出事实集合（没见过的类别全放行）。"""
    import math as _m
    tau = df['cls'].map(lambda c: taus.get(c, -_m.inf)).to_numpy(float)
    mask = (df['source'].to_numpy() == source) & (scores >= tau)
    return set(df['term'].to_numpy()[mask])


def taus_json(taus: dict) -> dict:
    from lib_s2b import to_jsonable
    return {c: to_jsonable(float(v)) for c, v in taus.items()}


def taus_from_json(taus) -> dict:
    from lib_s2b import from_jsonable
    if isinstance(taus, dict):
        return {c: float(from_jsonable(v)) for c, v in taus.items()}
    return taus
