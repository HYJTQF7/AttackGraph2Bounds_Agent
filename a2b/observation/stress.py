"""Stage 1+2 variant for the stress benchmark (S3bench): harder truth and heavier documentation drift.

Same networks as S1 (topology, services, versions, real firewall rules unchanged), but
  1. vulnerability truth becomes structured and learnable (per-role patch neglect, per-network
     CVE exploitability shared across hosts), instead of S1's independent 10 % sampling;
  2. documentation drift is applied per service endpoint: shadow rules (real but undocumented
     reachability, recoverable only from C) and stale rules (documented but closed, i.e. false
     facts in D).
`StressPrepared` subclasses the stage-2 `Prepared`, so `observe()` (O / D / C masks) is unchanged.
(Old location: S3bench/lib_bench.py.)

S3bench 公共库：专项压力测试场景（stress benchmark），专门放大 S2a/S2b 暴露的三个问题。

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

from collections import defaultdict
from pathlib import Path

import numpy as np

from a2b.common import rng_for
from a2b.observation.observe import Prepared, arguments, documented_raw, enumerated_raw, expand_hacl, predicate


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


def make_prepared(path: str, observe: dict, shared: tuple, bench: dict) -> StressPrepared:
    """目标：便捷构造；输入网络目录、S2a 观测配置、(vdb, catalog, drop)、bench 配置；输出 StressPrepared。"""
    vdb, catalog, drop = shared
    return StressPrepared(Path(path), observe['family'], vdb, catalog, drop, bench)
