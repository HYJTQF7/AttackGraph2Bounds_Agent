"""Stage 1 (generation): vulnerability database access.  Version sequences per package, sampling
a version by patch lag, matching (package, version) to CVEs, and mapping each CVE to its MulVAL
effect (e.g. remote code execution as root).  These become `vulExists(...)` / `vulProperty(...)`
facts.  (Old path: S1/lib_vuln.py.)

漏洞库的读取与使用：版本序列、按补丁滞后抽版本、包版本匹配 CVE、CVE 的规则效果（含假设 A1）。

漏洞库由 step2_build_vulndb.py 生成，放在 generate_network/common/vulndb/。
"""
from __future__ import annotations

from functools import lru_cache

import numpy as np

from a2b.common import COMMON_DIR, debian_compare, read_json, sort_versions


class LagDistribution:
    """补丁滞后 k 的分布：经验分布或几何分布（拟合出的 k 几乎都是 0 时用后者）。"""

    def __init__(self, spec: dict):
        """目标：由 patch_lag_fit.json 里一个模板的条目建立分布；输入 dict；输出实例。"""
        self.mode = spec['mode']
        self.p = float(spec.get('geometric_p', 0.5))
        self.values = np.array([int(k) for k in spec.get('values', [0])])
        probs = np.array(spec.get('probs', [1.0]), dtype=float)
        self.probs = probs / probs.sum()

    def sample(self, rng: np.random.Generator) -> int:
        """目标：抽一个 k；输入 numpy Generator；输出非负 int。"""
        if self.mode == 'geometric':
            return int(rng.geometric(self.p)) - 1      # numpy 的几何分布从 1 开始
        return int(rng.choice(self.values, p=self.probs))


class VulnDB:
    """按发行版懒加载的漏洞库。"""

    def __init__(self, common_dir=COMMON_DIR):
        """目标：读入 CVE 信息和补丁滞后拟合结果；输入 common 目录 Path；输出实例（发行版数据用到时再读）。"""
        self.dir = common_dir / 'vulndb'
        self.cve = read_json(self.dir / 'cve_info.json.gz')
        self.lag = read_json(common_dir / 'patch_lag_fit.json')
        self._os = {}
        self._pools = {}

    def packages(self, os_name: str) -> dict:
        """目标：取一个发行版的包表；输入如 'ubuntu-jammy'；输出 {包: {'versions': [[版本, 日期]], 'entries': [...]}}。"""
        if os_name not in self._os:
            path = self.dir / f'{os_name}.json.gz'
            self._os[os_name] = read_json(path)['packages'] if path.is_file() else {}
        return self._os[os_name]

    def has_pool(self, os_name: str, package: str) -> bool:
        """目标：判断某包在该发行版有没有版本序列；输入发行版、包名；输出 bool。"""
        return bool(self.packages(os_name).get(package, {}).get('versions'))

    def pool(self, os_name: str, package: str, cutoff: str | None) -> tuple[str, ...]:
        """目标：取不晚于 cutoff 的版本序列（升序）；输入发行版、包名、'YYYY-MM-DD' 或 None；输出版本 tuple。"""
        key = (os_name, package, cutoff)
        if key not in self._pools:
            versions = self.packages(os_name).get(package, {}).get('versions', [])
            chosen = [v for v, day in versions if cutoff is None or (day is not None and day <= cutoff)]
            self._pools[key] = tuple(sort_versions(chosen))
        return self._pools[key]

    def lag_distribution(self, template: str) -> LagDistribution:
        """目标：取模板的补丁滞后分布；输入模板名；输出 LagDistribution。"""
        return LagDistribution(self.lag[template])

    def sample_version(self, os_name: str, package: str, cutoff: str | None, observed: str | None,
                       mode: str, rng: np.random.Generator, lag: LagDistribution | None) -> str | None:
        """目标：为一台生成主机的一个包抽版本；输入发行版、包、参照日、参照主机的版本、'fitted'/'random'、Generator、k 分布；输出版本或 None。

        拟合版：序列 = 不晚于参照日的版本 ∪ 参照主机的版本；最新版往前数 k 步（k 来自分布）。
        随机版：在序列中均匀抽。没有任何版本信息时返回参照版本（可能为 None，此时该包不产生漏洞）。
        """
        sequence = list(self.pool(os_name, package, cutoff))
        if observed and observed not in sequence:
            sequence = sort_versions(sequence + [observed])
        if not sequence:
            return observed
        if mode == 'random':
            return sequence[int(rng.integers(len(sequence)))]
        k = lag.sample(rng) if lag is not None else 0
        return sequence[max(0, len(sequence) - 1 - k)]

    def matches(self, os_name: str, package: str, version: str | None, drop: tuple[str, ...]) -> list[tuple[str, str | None]]:
        """目标：列出该包版本受影响的 CVE（纳入抽样之前的候选）；输入发行版、包、版本、要丢弃的优先级；输出 [(CVE, 优先级)]。"""
        if not version:
            return []
        return list(_matches_cached(self, os_name, package, version, drop))

    def effects(self, cve: str, package: str, catalog: dict) -> list[list[str]]:
        """目标：给出 CVE 在 MulVAL 里的效果；输入 CVE、受影响的包、服务目录；输出 [[range, consequence]]。

        基础效果来自 NVD 描述和 CVSS 向量（复用 data_preprocessing.vulnerabilities.effects）。
        假设 A1：受影响的是客户端程序，且 AV:N、UI:R、描述有 crafted 类字样时，另加 remoteClient。
        """
        info = self.cve.get(cve)
        if not info:
            return []
        result = [list(e) for e in info.get('effects', [])]
        signals = info.get('signals', {})
        if package in catalog['client_packages'] and signals.get('av_n') and signals.get('ui_r') and signals.get('keyword'):
            if ['remoteClient', 'privEscalation'] not in result:
                result.append(['remoteClient', 'privEscalation'])
        return result


@lru_cache(maxsize=200000)
def _matches_cached(db: VulnDB, os_name: str, package: str, version: str, drop: tuple[str, ...]) -> tuple:
    """目标：缓存的版本匹配；输入同 VulnDB.matches；输出 ((CVE, 优先级), ...)。"""
    found = {}
    for cve, fixed, introduced, priority, _ref in db.packages(os_name).get(package, {}).get('entries', []):
        if priority in drop:
            continue
        if introduced and introduced != '0' and debian_compare(version, introduced) < 0:
            continue
        if debian_compare(version, fixed) < 0:
            found.setdefault(cve, priority)
    return tuple(sorted(found.items()))
