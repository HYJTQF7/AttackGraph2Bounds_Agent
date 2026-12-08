"""S2b 公共库：隐藏事实（D ∪ C）的特征、两种打分器（GBDT、只看模板的频率基线）、阈值网格和 G_up / G_low 的构造。

术语与研究计划 v4 的 M3 一致：
  G_up(τ)  = O ∪ D ∪ {f ∈ C : s(f) ≥ τ}
  G_low(λ) = O ∪ {f ∈ D : s(f) ≥ τ_low^D(λ)} ∪ {f ∈ C : s(f) ≥ τ_low^C(λ)}
特征只用防守方看得到的东西：O 里的事实、文档化策略（rules_documented 推出的可达）、资产清单（角色、安全区、软件）、
哪些主机做过扫描（由 O 里有没有该主机的服务事实推断）。真值 T 只用来打标签。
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

S2B_DIR = Path(__file__).resolve().parent
PROJECT = S2B_DIR.parent
for extra in (PROJECT / 'S1', PROJECT / 'S2a'):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from lib_observe import arguments, predicate  # noqa: E402

CATEGORICAL = ['template', 'cls', 'source', 'role_a', 'zone_a', 'role_b', 'zone_b', 'proto_port', 'program', 'effect']
NUMERIC = ['tier', 'derived', 'scanned_a', 'scanned_b',
           'o_dstport', 'o_szone_dstport', 'doc_szone_dstport', 'o_undoc_zones_port', 'o_undoc_src', 'o_undoc_dst',
           'src_obs_rate', 'dst_obs_rate', 'n_cand_host', 'n_cand_prog', 'remote', 'log_hosts']
FEATURES = CATEGORICAL + NUMERIC


def load_s2b_config(path: Path | None = None) -> dict:
    """目标：读取 S2b 配置；输入配置文件路径（默认 S2b/config/s2b_v1.yaml）；输出 dict。"""
    path = Path(path) if path else S2B_DIR / 'config' / 's2b_v1.yaml'
    config = yaml.safe_load(path.read_text(encoding='utf-8'))
    config['config_path'] = str(path)
    return config


def output_root(config: dict) -> Path:
    """目标：S2b 的输出目录；输入配置；输出 Path。"""
    return PROJECT / config['output_dir']


# ------------------------------------------------------------------ 特征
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


class TemplateScorer:
    """目标：只看模板的频率基线：一条隐藏事实的分数 = 训练集同模板、同档里同一个角色级事实为真的频率（向类别先验收缩）。"""

    def __init__(self, prior_weight: float = 1.0):
        self.prior_weight = prior_weight
        self.table: dict = {}
        self.prior: dict = {}

    def fit(self, df: pd.DataFrame) -> 'TemplateScorer':
        """目标：从训练集统计频率；输入训练特征表；输出自身。"""
        keys = df['template'] + '|' + df['tier'].astype(str) + '|' + template_key(df)
        grouped = df.assign(key=keys).groupby('key')['label'].agg(['sum', 'count'])
        self.table = {k: (int(s), int(c)) for k, (s, c) in grouped.iterrows()}
        prior = df.groupby(['template', 'tier', 'cls', 'source'])['label'].mean()
        self.prior = {'|'.join(map(str, k)): float(v) for k, v in prior.items()}
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        """目标：给特征表打分；输入特征表；输出分数数组（0–1）。"""
        keys = (df['template'] + '|' + df['tier'].astype(str) + '|' + template_key(df)).tolist()
        pkeys = (df['template'] + '|' + df['tier'].astype(str) + '|' + df['cls'] + '|' + df['source']).tolist()
        out = np.empty(len(df))
        a = self.prior_weight
        for i, (k, pk) in enumerate(zip(keys, pkeys)):
            p0 = self.prior.get(pk, 0.5)
            s, c = self.table.get(k, (0, 0))
            out[i] = (s + a * p0) / (c + a)
        return out


class GBDTScorer:
    """目标：事实级 GBDT 打分器（sklearn HistGradientBoostingClassifier），每个事实类别一个模型。"""

    def __init__(self, params: dict, seed: int):
        self.params, self.seed = params, seed
        self.models: dict = {}
        self.vocab: dict = {}

    def _matrix(self, df: pd.DataFrame, columns: list[str]) -> np.ndarray:
        cols = []
        for c in columns:
            if c in CATEGORICAL:
                mapping = self.vocab[c]
                cols.append(df[c].map(lambda v: mapping.get(v, np.nan) if isinstance(v, str) else np.nan)
                            .astype(float).to_numpy())
            else:
                cols.append(df[c].astype(float).to_numpy())
        return np.column_stack(cols)

    def fit(self, df: pd.DataFrame) -> 'GBDTScorer':
        """目标：训练；输入训练特征表；输出自身。类别特征的取值表只用训练集建（最多 250 个取值，其余记缺失）。"""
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
            # 每个类别只用在该类别里有至少两种取值的特征（例如漏洞行没有可达类特征）
            columns = [c for c in FEATURES if part[c].dropna().nunique() >= 2]
            mask = [c in CATEGORICAL for c in columns]
            model = HistGradientBoostingClassifier(categorical_features=mask, random_state=self.seed, **self.params)
            model.fit(self._matrix(part, columns), y)
            self.models[cls], self.columns[cls] = model, columns
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        """目标：给特征表打分；输入特征表；输出 P(事实为真) 的数组。"""
        out = np.zeros(len(df))
        for cls, idx in df.groupby('cls').indices.items():
            model = self.models.get(cls, 0.0)
            if isinstance(model, float):
                out[idx] = model
            else:
                out[idx] = model.predict_proba(self._matrix(df.iloc[idx], self.columns[cls]))[:, 1]
        return out


# ------------------------------------------------------------------ 阈值网格与两张界图
def upper_tail_threshold(scores: np.ndarray, fraction: float) -> float:
    """目标：放行比例对应的分数阈值；输入训练集分数、放行比例 f；输出 τ（分数 ≥ τ 的放行；f=0 为 +∞，f=1 为 −∞）。"""
    if fraction <= 0:
        return math.inf
    if fraction >= 1:
        return -math.inf
    return float(np.quantile(scores, 1.0 - fraction))


def build_grids(config: dict, train_scores: dict) -> dict:
    """目标：按训练集分数定阈值网格；输入配置、{打分器: {'C': 分数, 'D': 分数}}；输出 {打分器: {'upper': [...], 'lower': [...]}}。

    upper：[(放行比例, τ)]；lower：[(λ, τ_D, τ_C)]，λ ∈ [0, 1] 时只放行 D，λ ∈ (1, 2] 时 D 全放行、再放行 C。
    """
    grids = {}
    for name, sc in train_scores.items():
        upper = [(f, upper_tail_threshold(sc['C'], f)) for f in config['upper_fractions']]
        lower = [(f, upper_tail_threshold(sc['D'], f), math.inf) for f in config['lower_d_fractions']]
        lower += [(1.0 + f, -math.inf, upper_tail_threshold(sc['C'], f)) for f in config['lower_c_fractions']]
        grids[name] = {'upper': upper, 'lower': lower}
    return grids


def admitted(df: pd.DataFrame, scores: np.ndarray, source: str, tau: float) -> set[str]:
    """目标：取某来源里分数 ≥ τ 的事实；输入特征表、分数、'D' 或 'C'、阈值；输出事实集合。"""
    mask = (df['source'].to_numpy() == source) & (scores >= tau)
    return set(df['term'].to_numpy()[mask])


def to_jsonable(x):
    """目标：把 ±∞ 写成字符串，便于存 JSON；输入数；输出数或字符串。"""
    if isinstance(x, float) and math.isinf(x):
        return 'inf' if x > 0 else '-inf'
    return x


def from_jsonable(x):
    """目标：to_jsonable 的反过程；输入数或字符串；输出 float。"""
    return float(x) if isinstance(x, str) else x
