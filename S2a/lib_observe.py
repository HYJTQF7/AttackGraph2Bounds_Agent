"""S2a 观测模型的公共库：从 S1 的真值 T 构造防守方手里的三类事实 O、D、C，并用规则最小模型求三张攻击图。

术语与研究计划 v4 一致：
  T  真值事实（S1 的 F*，即 facts.P）
  O  已证实事实（都是真的）
  D  有文档但没核实的事实（可能是错的：文档里有、实际没实现的误配置）
  C  候选的未观测事实（在已知主机、服务端点和版本匹配上枚举出来，不在 O ∪ D 里的部分）
三张图（都用 S1/lib_fixpoint 的最小模型，口径与 S1 的 M(F*) 相同）：
  只看到的图  closure(O)
  按文档的图  closure(O ∪ D)（传统 MulVAL 的做法）
  全放行      closure(O ∪ D ∪ C)
本模块只定义函数，导入时不读数据、不运行任何步骤。
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import yaml

S2A_DIR = Path(__file__).resolve().parent
PROJECT = S2A_DIR.parent
if str(PROJECT / 'S1') not in sys.path:
    sys.path.insert(0, str(PROJECT / 'S1'))

from lib_common import load_catalog, load_config, read_json, read_text, rng_for  # noqa: E402
from lib_reach import Reach  # noqa: E402
from data_preprocessing.common import atom  # noqa: E402

CONTEXT_NOTE = '未遮挡的事实类别视为资产清单里已知且正确，直接进入 O'


# ------------------------------------------------------------------ 配置与读取
def load_observe_config(path: Path | None = None) -> dict:
    """目标：读取 S2a 观测配置；输入配置文件路径（默认 S2a/config/observe_v1.yaml）；输出 dict（含 config_path）。"""
    path = Path(path) if path else S2A_DIR / 'config' / 'observe_v1.yaml'
    config = yaml.safe_load(path.read_text(encoding='utf-8'))
    config['config_path'] = str(path)
    return config


def output_root(config: dict) -> Path:
    """目标：给出 S2a 的输出目录；输入观测配置；输出 Path（项目根目录下的 output_dir）。"""
    return PROJECT / config['output_dir']


def predicate(term: str) -> str:
    """目标：取事实的谓词名；输入如 'hacl(h0001,h0002,tcp,22)'；输出 'hacl'。"""
    return term.split('(', 1)[0]


def arguments(term: str) -> list[str]:
    """目标：取平面事实的参数；输入如 'hacl(h0001,h0002,tcp,22)'；输出 ['h0001','h0002','tcp','22']。"""
    return term[term.index('(') + 1:-1].split(',')


def read_network(folder: Path) -> tuple[dict, set[str], set[tuple]]:
    """目标：读一个 S1 网络；输入网络目录；输出 (network dict, 真值事实集合 T, 实际可达原始条目集合)。

    T 的每个元素是 facts.P 里的一行去掉末尾句点，例如 'hacl(h0001,h0002,tcp,22)'。
    原始可达条目为 (源, 目的, 协议, 端口)，来自生成器的真值表 reachability.json.gz。
    """
    network = read_json(folder / 'network.json.gz')
    truth = {line.strip()[:-1] for line in read_text(folder / 'facts.P.gz').splitlines() if line.strip()}
    actual = {(s, d, p, int(port)) for s, d, p, port, _origin in read_json(folder / 'reachability.json.gz')}
    return network, truth, actual


def template_spec(family: str, template: str) -> dict:
    """目标：取 S1 配置里一个模板的说明（共享端口、代理等）；输入网络族、模板名；输出 dict。"""
    return load_config(family)['templates'][template]


# ------------------------------------------------------------------ 可达事实：文档化、枚举、展开
def sources_and_endpoints(network: dict) -> tuple[list[str], list[tuple[str, str, int]]]:
    """目标：列出可达关系的源和服务端点；输入 network；输出 (源主机 list（含 internet）, [(目的, 协议, 端口)])。"""
    sources = [h['id'] for h in network['hosts']] + ['internet']
    endpoints = [(d, p, int(port)) for d, p, port in network['endpoints']]
    return sources, endpoints


def documented_raw(network: dict) -> set[tuple]:
    """目标：按文档化防火墙规则计算可达关系；输入 network；输出原始条目集合 {(源, 目的, 协议, 端口)}。

    与 S1 生成器同一个判定器（S1/lib_reach.Reach），只是规则换成误配置注入之前的 rules_documented。
    """
    zone_of = {h['id']: h['zone'] for h in network['hosts']}
    zone_of['internet'] = 'inet'
    reach = Reach(zone_of, network['firewall'], network['rules_documented'], network['policies'])
    sources, endpoints = sources_and_endpoints(network)
    allowed, _reasons = reach.table(sources, endpoints)
    return set(allowed)


def enumerated_raw(network: dict) -> set[tuple]:
    """目标：枚举所有可能的可达条目（已知主机 × 已知服务端点）；输入 network；输出原始条目集合。"""
    sources, endpoints = sources_and_endpoints(network)
    return {(s, d, p, port) for s in sources for d, p, port in endpoints if d != s}


def expand_hacl(raw: set[tuple], network: dict, spec: dict) -> set[str]:
    """目标：把原始可达条目写成 MulVAL 的 hacl 事实；输入原始条目集合、network、模板说明；输出 hacl 事实集合。

    与 S1/lib_network.NetworkBuilder.build_facts 的写法相同：
      每个条目一条 hacl(源, 目的, 协议, 端口)；
      tcp 80/443 指向外网或 Web 服务器的 Web 端口时，另加 hacl(源, 目的, httpProtocol, httpPort)；
      共享端口指向共享服务器时，另加 hacl(源, 目的, nfsProtocol, nfsPort)（模板 A 的 Samba 按 NFS 处理，假设 A5）；
      模板有 Web 代理时（假设 A8），防火墙能访问外网 80 且主机能访问代理端口，则加 hacl(主机, internet, httpProtocol, httpPort)。
    """
    mapping: dict[str, str] = {}
    web_ports = {h['id']: {(s['protocol'], int(s['port'])) for s in h['services'] if s.get('category') == 'web'}
                 for h in network['hosts'] if h.get('is_web_server')}
    nfs_ports = {(p, int(port)) for p, port in spec['share']['nfs_ports']}
    share_servers = {row[0] for row in network['nfs_exports']}
    terms = set()

    def hacl(src, dst, proto, port) -> str:
        return 'hacl(' + ','.join(atom(str(x), mapping) for x in (src, dst, proto, port)) + ')'

    for src, dst, proto, port in raw:
        terms.add(hacl(src, dst, proto, port))
        if proto == 'tcp' and port in (80, 443) and (dst == 'internet' or (proto, port) in web_ports.get(dst, set())):
            terms.add(hacl(src, dst, 'httpProtocol', 'httpPort'))
        if (proto, port) in nfs_ports and dst in share_servers:
            terms.add(hacl(src, dst, 'nfsProtocol', 'nfsPort'))
    proxy = spec.get('web_proxy')
    firewall = network['firewall']
    if proxy and (firewall, 'internet', 'tcp', 80) in raw:
        for host in network['hosts']:
            if host['id'] != firewall and (host['id'], firewall, 'tcp', int(proxy['port'])) in raw:
                terms.add(hacl(host['id'], 'internet', 'httpProtocol', 'httpPort'))
    return terms


# ------------------------------------------------------------------ 漏洞候选
def vulnerability_candidates(network: dict, vdb, catalog: dict, drop: tuple[str, ...]) -> dict[str, set[str]]:
    """目标：列出按版本匹配得到的全部漏洞候选（纳入抽样之前）；输入 network、S1 的 VulnDB、服务目录、丢弃的优先级；
    输出 {vulExists 事实: 它对应的 vulProperty 事实集合}。

    与 S1 生成器相同的匹配和效果判定（VulnDB.matches、VulnDB.effects），但不做 10% 纳入抽样：
    T 里的漏洞是这些候选中被抽中的部分，其余候选是"版本匹配上、实际不可利用"的假候选。
    """
    mapping: dict[str, str] = {}
    result: dict[str, set[str]] = {}
    for host in network['hosts']:
        programs = [(s['program'], s['package']) for s in host['services'] if s.get('package')]
        programs += [(c['program'], c['package']) for c in host['clients']] + [(c['program'], c['package']) for c in host['local']]
        packages = dict(host['packages'])
        for program, package in sorted(set(programs)):
            version = packages.get(package)
            for cve, _priority in vdb.matches(host['os'], package, version, drop):
                effects = vdb.effects(cve, package, catalog)
                if not effects:
                    continue
                term = 'vulExists(' + ','.join(atom(str(x), mapping) for x in (host['id'], cve, program)) + ')'
                props = {'vulProperty(' + ','.join(atom(str(x), mapping) for x in (cve, r, c)) + ')' for r, c in effects}
                result.setdefault(term, set()).update(props)
    return result


# ------------------------------------------------------------------ 观测：O、D、C
class Prepared:
    """目标：保存一个网络在任何遮挡下都不变的量（真值、文档化可达、枚举可达、漏洞候选），避免重复计算。"""

    def __init__(self, folder: Path, family: str, vdb, catalog: dict, drop: tuple[str, ...]):
        """目标：读网络并预计算；输入网络目录、网络族、VulnDB、服务目录、丢弃的优先级；输出实例。"""
        self.folder = Path(folder)
        self.network, self.truth, self.actual_raw = read_network(self.folder)
        self.spec = template_spec(family, self.network['template'])
        self.hosts = [h['id'] for h in self.network['hosts']]
        self.true_hacl = {t for t in self.truth if predicate(t) == 'hacl'}
        self.true_vul = {t for t in self.truth if predicate(t) == 'vulExists'}
        self.true_service = {t for t in self.truth if predicate(t) == 'networkServiceInfo'}
        self.documented_hacl = expand_hacl(documented_raw(self.network), self.network, self.spec)
        self.enumerated_hacl = expand_hacl(enumerated_raw(self.network), self.network, self.spec)
        self.candidates = vulnerability_candidates(self.network, vdb, catalog, drop)
        self.candidate_props = set().union(*self.candidates.values()) if self.candidates else set()

    def sanity(self, hidden: list[str]) -> dict:
        """目标：检查预计算和 S1 的真值一致；输入被遮挡的类别；输出计数 dict（各项 mismatch 都应为 0）。

        hacl_mismatch：用实际规则的真值表重新展开的 hacl 与 T 里的 hacl 不同的条数；
        vul_not_candidate：T 里有、但不在版本匹配候选里的漏洞数；
        hacl_not_enumerated：T 里有、但不在枚举集合里的 hacl 数。
        """
        rebuilt = expand_hacl(self.actual_raw, self.network, self.spec)
        return {'hacl_mismatch': len(rebuilt ^ self.true_hacl),
                'vul_not_candidate': len(self.true_vul - set(self.candidates)),
                'hacl_not_enumerated': len(self.true_hacl - self.enumerated_hacl),
                'documented_false_hacl': len(self.documented_hacl - self.true_hacl),
                'true_hacl_not_documented': len(self.true_hacl - self.documented_hacl),
                'false_vul_candidates': len(set(self.candidates) - self.true_vul),
                'hidden_classes': list(hidden)}

    def observe(self, config: dict, mask: str, level: float) -> dict[str, set[str]]:
        """目标：在一种遮挡、一个观测强度下构造 O、D、C；输入观测配置、遮挡名、强度 v；输出 {'O','D','C'} 三个事实集合。

        随机缺口：每条真实的原始可达条目独立地以概率 v 被流量日志看到；每台主机独立地以概率 v 做过认证扫描。
        探针覆盖缺口：每台主机以概率 v 为"亮"；目的主机亮（或目的是外网）时，原始可达条目以 lit_flow_visibility 的概率被看到；
          亮的主机做过认证扫描。
        派生的 hacl（httpProtocol、nfsProtocol、代理）随它所依赖的原始条目一起被看到，所以 O 里的 hacl 都是真的。
        """
        rng = rng_for('s2a-observe', config['seed'], self.network['id'], mask, round(float(level), 6))
        hidden = set(config['hidden_classes'])
        if mask == 'random':
            scanned = {h: bool(rng.random() < level) for h in self.hosts}
            seen_raw = {r for r in sorted(self.actual_raw) if rng.random() < level}
        elif mask == 'coverage_holes':
            lit = {h: bool(rng.random() < level) for h in self.hosts}
            visibility = float(config['masks']['coverage_holes']['lit_flow_visibility'])
            scanned = lit
            seen_raw = {r for r in sorted(self.actual_raw)
                        if (r[1] == 'internet' or lit.get(r[1], False)) and rng.random() < visibility}
        else:
            raise ValueError(f'未知遮挡：{mask}')
        context = {t for t in self.truth if predicate(t) not in hidden} | self.candidate_props
        observed_hacl = expand_hacl(seen_raw, self.network, self.spec) & self.true_hacl if 'hacl' in hidden else set(self.true_hacl)
        observed_vul = {t for t in self.true_vul if scanned[arguments(t)[0]]} if 'vulExists' in hidden else set(self.true_vul)
        candidate_vul = {t for t in self.candidates if not scanned[arguments(t)[0]]} - observed_vul if 'vulExists' in hidden else set()
        if 'networkServiceInfo' in hidden:
            observed_service = {t for t in self.true_service if scanned[arguments(t)[0]]}
            documented_service = self.true_service - observed_service
        else:
            observed_service, documented_service = set(self.true_service), set()
        observed = context | observed_hacl | observed_vul | observed_service
        documented = ((self.documented_hacl - observed_hacl) if 'hacl' in hidden else set()) | documented_service
        candidates = ((self.enumerated_hacl - observed_hacl - documented) if 'hacl' in hidden else set()) | candidate_vul
        return {'O': observed, 'D': documented - observed, 'C': candidates - observed - documented}


# ------------------------------------------------------------------ 最小模型
class Closure:
    """目标：在一个工作进程里复用 schema 和编译后的规则，求事实集合的最小模型（与 S1 第 4b 步口径相同）。"""

    def __init__(self) -> None:
        """目标：载入 schema、编译 25 条生效规则；输入无；输出实例。"""
        from lib_fixpoint import compile_rules
        from lib_mulval import load_schema
        self.schema = load_schema()
        self.rules = compile_rules(self.schema['active_rules'])
        self.derived = {(d['derived_fact'], d['arity']) for d in self.schema['derived_facts']}

    def run(self, network: dict, facts: set[str], scenario: str) -> dict:
        """目标：求一个场景的攻击图结论；输入 network、事实集合、场景名；输出 {'terms','compromised','targets'}。

        compromised 为被拿下（execCode 任意权限）的内部主机；targets 为 {数据库主机: 是否拿到 root}。
        """
        from lib_fixpoint import least_model, model_terms, parse_facts, query_bindings
        from lib_mulval import build_inputs
        text = ''.join(t + '.\n' for t in sorted(facts))
        input_text, query_text = build_inputs(network, text, scenario, self.schema)
        store = least_model(parse_facts(input_text), self.rules)
        terms = model_terms(store, self.derived, query_bindings(query_text))
        inside = {h['id'] for h in network['hosts']}
        compromised = sorted({arguments(t)[0] for t in terms if t.startswith('execCode(') and arguments(t)[0] in inside})
        targets = {db: f'execCode({db},root)' in terms for db in network['targets']}
        return {'terms': terms, 'compromised': compromised, 'targets': targets}


def class_counts(facts: set[str], classes: list[str]) -> dict[str, int]:
    """目标：按事实类别计数；输入事实集合、类别列表；输出 {类别: 条数}。"""
    counts = {c: 0 for c in classes}
    for t in facts:
        p = predicate(t)
        if p in counts:
            counts[p] += 1
    return counts


def new_rng(*keys) -> np.random.Generator:
    """目标：给图脚本等处用的可复现随机数；输入若干键；输出 numpy Generator。"""
    return rng_for('s2a', *keys)


def shared_resources(family: str) -> tuple:
    """目标：载入一个工作进程共用的只读资料；输入网络族；输出 (VulnDB, 服务目录, 丢弃的优先级)。"""
    from lib_vuln import VulnDB
    config = load_config(family)
    return VulnDB(), load_catalog(), tuple(config['vulnerabilities']['drop_priorities'])
