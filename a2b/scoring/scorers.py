"""Stage 3 (scoring), models: estimate s(f) ≈ P(hidden fact f is true | what the defender sees).

  GBDTScorer      main scorer (M1/M2): sklearn HistGradientBoostingClassifier, one model per fact
                  class.  Trained offline on simulated networks, then frozen; stage 4 calibrates
                  thresholds on its scores, so the scorer itself need not be well calibrated.
  TemplateScorer  baseline: frequency with which the same role-level fact was true in training
                  networks of the same template and size (shrunk to the class prior).
  Witness features and a GBDT with a configurable feature list are in a2b/scoring/witness.py.
(Old location: S2b/lib_s2b.py.)  Importing this module reads no data.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from a2b.scoring.features import CATEGORICAL, FEATURES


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
