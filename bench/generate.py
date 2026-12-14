"""训练基准（bench）第 3 步：按形状生成网络、版本与真实漏洞、模拟漏洞、配置事实，并用 MulVAL 规则求最小模型做检查。

一张网络的生成顺序（每一层用自己的随机种子，由总种子、形状、编号、层名派生，改一层不影响其他层）：
  topology   快照 T、各区台数、角色、每个角色的系统大版本、防火墙放行偏差
  versions   主机是否"有漏洞"（按 r）、每个包落后几个版本 k、真实 CVE
  apps       AI 新软件的安装与版本
  generated  模拟漏洞组合（按 q 和 KEV 权重）
  config     账户、文件权限、NFS、员工是否谨慎
输出：<output_dir>/<shape>/<id>/network.json.gz、facts.P（真实 + 模拟）、facts_real.P（只有真实），以及 rows.jsonl（逐网络统计）。
运行：python3 -B bench/generate.py [--shapes flat,chain] [--n 50] [--workers 4]
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import gzip
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'S1'), str(ROOT), str(ROOT / 'MulVAL'), str(ROOT / 'bench')]
from lib_common import COMMON_DIR, debian_compare, load_catalog, read_json, stable_int, write_json  # noqa: E402
from lib_fixpoint import _solve, compile_rules, least_model, parse_facts  # noqa: E402
from data_preprocessing.common import atom  # noqa: E402
from packaging.version import Version  # noqa: E402
from shapes import AI_HOST_ROLES, ALL, EXPOSED, ROLE_CLASSES, ROLE_TEMPLATE, SHAPES  # noqa: E402

DATA = ROOT / 'generate_network' / 'bench' / 'data'
WORKSTATION_CLASSES = {'user', 'admin'}


# ================================================================== 共用资料
class Context:
    """一个进程内共用的只读资料。"""

    def __init__(self, config: dict):
        """目标：载入配置、服务目录、模板画像、版本与漏洞数据、KEV 计数、库依赖、规则；输入配置；输出实例。"""
        self.config = config
        self.catalog = load_catalog()
        self.services = {s['program']: s for s in self.catalog['services']}
        self.templates = read_json(COMMON_DIR / 'templates.json')['templates']
        self.os_tables = {c: read_json(DATA / f'os_{c}.json.gz')['packages'] for c in ('focal', 'jammy', 'noble', 'bullseye', 'bookworm')}
        self.released = {c: read_json(DATA / f'os_{c}.json.gz')['released'] for c in self.os_tables}
        self.apps = read_json(DATA / 'apps.json.gz')
        self.effects = read_json(DATA / 'cve_effects.json.gz')
        self.depends = read_json(DATA / 'depends.json')
        self.kev = json.loads((DATA / 'kev_counts.json').read_text())['counts']
        lag = read_json(COMMON_DIR / 'patch_lag_fit.json')
        pooled = Counter()
        for spec in lag.values():
            for value, prob in zip(spec['values'], spec['probs']):
                pooled[int(value)] += prob / len(lag)
        self.lag_values = np.array(sorted(pooled))
        self.lag_probs = np.array([pooled[v] for v in self.lag_values])
        self.lag_probs /= self.lag_probs.sum()
        schema = yaml.safe_load((ROOT / 'data' / 'derived_fact_schema.yaml').read_text())
        self.rules = compile_rules(schema['active_rules'])
        self.rule_names = [r.get('description') or f'rule{i}' for i, r in enumerate(schema['active_rules'])]
        span = config['vuln_rate']['train_range']
        width = config['vuln_rate']['heldout_band_width']
        low = float(np.random.default_rng(stable_int(config['master_seed'], 'r1')).uniform(span[0], span[1] - width))
        self.r1 = (round(low, 4), round(low + width, 4))
        self.ait_testbeds = self.templates['ait']['testbeds']


def layer_rng(config: dict, shape: str, index: int, layer: str, attempt: int = 0) -> np.random.Generator:
    """目标：给一张网络的一层建独立随机数；输入配置、形状、编号、层名、重抽次数；输出 Generator。"""
    return np.random.default_rng(stable_int(config['master_seed'], shape, index, layer, attempt))


def day_between(rng: np.random.Generator, start: str, end: str) -> str:
    """目标：在两日期之间均匀抽一天；输入 Generator、起止 'YYYY-MM-DD'；输出日期 str。"""
    a, b = dt.date.fromisoformat(start), dt.date.fromisoformat(end)
    return (a + dt.timedelta(days=int(rng.integers((b - a).days + 1)))).isoformat()


def runas_class(run_as: str) -> str:
    """目标：服务运行身份分两类；输入运行账户；输出 'root' 或 'user'。"""
    return 'root' if run_as == 'root' else 'user'


# ================================================================== 拓扑层
def build_topology(ctx: Context, shape: str, index: int) -> dict:
    """目标：生成快照日期、主机、区、系统版本、防火墙放行偏差；输入上下文、形状、编号；输出网络 dict（尚无版本和漏洞）。"""
    config, spec = ctx.config, SHAPES[shape]
    rng = layer_rng(config, shape, index, 'topology')
    window = 'old' if rng.random() < 0.5 else 'new'
    snapshot = day_between(rng, config['snapshots'][window]['start'], config['snapshots'][window]['end'])
    n_total = config['hosts_per_network']
    testbed = ctx.ait_testbeds[int(rng.integers(len(ctx.ait_testbeds)))]
    ws_fraction = testbed['n_workstations'] / testbed['n_inside']
    n_db = config['databases_per_network']
    n_ws = int(round(ws_fraction * n_total))
    n_admin = max(1, int(round(0.05 * n_ws)))
    n_user = n_ws - n_admin
    n_rest = n_total - n_ws - n_db
    n_public = int(round(n_rest * rng.uniform(0.3, 0.5)))
    counts = {'public': n_public, 'server': n_rest - n_public, 'user': n_user, 'admin': n_admin}
    # 每个类别内部按角色等权多项分布，每个角色至少 1 台
    roles = []
    for klass, total in counts.items():
        names = ROLE_CLASSES[klass]
        alloc = np.ones(len(names), dtype=int)
        alloc += rng.multinomial(total - len(names), np.ones(len(names)) / len(names)) if total > len(names) else 0
        roles += [(klass, name) for name, c in zip(names, alloc) for _ in range(int(c))]
    roles += [('server', 'database')] * n_db
    # 区：类别出现在多个区时轮流分配；数据库放在目标区
    zones_of = defaultdict(list)
    for zone, klasses in spec['zones'].items():
        for klass in klasses:
            zones_of[klass].append(zone)
    turn = Counter()
    hosts = []
    for klass, role in roles:
        if role == 'database':
            zone = spec['target']
        else:
            options = zones_of[klass] or zones_of['server']
            zone = options[turn[klass] % len(options)]
            turn[klass] += 1
        hosts.append({'role': role, 'class': klass, 'zone': zone})
    # 系统大版本：每个角色抽一次
    os_of = {}
    for role in sorted({h['role'] for h in hosts}):
        if rng.random() < config['os']['ubuntu_share']:
            options = [c for c in config['os']['ubuntu'][window] if ctx.released[c] <= snapshot]
        else:
            options = [c for c in config['os']['debian'][window] if ctx.released[c] <= snapshot]
        os_of[role] = options[int(rng.integers(len(options)))]
    order = rng.permutation(len(hosts))
    for host, number in zip(hosts, order):
        host['id'] = f'h{int(number) + 1:04d}'
        host['os'] = os_of[host['role']]
    hosts.sort(key=lambda h: h['id'])
    deviation = {'extra_allow': float(rng.uniform(*config['firewall_deviation']['extra_allow_range'])),
                 'missing_allow': float(rng.uniform(*config['firewall_deviation']['missing_allow_range']))}
    return {'shape': shape, 'index': index, 'window': window, 'snapshot': snapshot, 'hosts': hosts, 'os_of_role': os_of,
            'reference_testbed': testbed['testbed'], 'workstation_fraction': ws_fraction, 'deviation_params': deviation,
            'zones': list(spec['zones']), 'target_zone': spec['target']}


def assign_profiles(ctx: Context, net: dict) -> None:
    """目标：给每台主机定服务、客户端和本地程序（画像取自 AIT/CAM 的参照主机，包名换成所选系统里的包）；输入上下文、网络；输出 None。"""
    rng = layer_rng(ctx.config, net['shape'], net['index'], 'profiles')
    for host in net['hosts']:
        table = ctx.os_tables[host['os']]
        if host['role'] == 'database':
            mysql = next((p for p in ctx.services['mysqld']['packages'] + ['mariadb-server'] if p in table), None)
            host['services'] = [{'program': 'sshd', 'protocol': 'tcp', 'port': 22, 'run_as': 'root', 'category': 'login', 'package': 'openssh-server'},
                                {'program': 'mysqld', 'protocol': 'tcp', 'port': 3306, 'run_as': 'mysql', 'category': 'db', 'package': mysql}]
            host['clients'], host['local'] = [], [{'program': 'sudo', 'package': 'sudo'}, {'program': 'polkit', 'package': 'policykit-1'}]
        else:
            refs = ctx.templates[ROLE_TEMPLATE[host['role']]]['references'][host['role']]
            ref = refs[int(rng.integers(len(refs)))]
            seen, services = set(), []
            for s in ref['services']:
                key = (s['program'], s['protocol'], s['port'])
                if key not in seen:
                    seen.add(key)
                    services.append(dict(s))
            host['services'] = services
            host['clients'] = [dict(c) for c in ref['clients']]
            host['local'] = list({c['program']: dict(c) for c in ref['local']}.values())
        for item in host['services'] + host['clients'] + host['local']:
            package = item.get('package')
            if package and package not in table:
                # 跨发行版的包名差异（如 polkitd / policykit-1、mariadb 的版本后缀）
                alternatives = {'policykit-1': ['polkitd'], 'polkitd': ['policykit-1'], 'pkexec': ['policykit-1', 'polkitd']}
                item['package'] = next((a for a in alternatives.get(package, []) if a in table), package)


# ================================================================== 防火墙与可达性
def reachability(ctx: Context, net: dict) -> tuple[set, list]:
    """目标：由区级放行规则和放行偏差算出主机级可达表；输入上下文、网络；输出 ({(源, 目的, 协议, 端口)}, 偏差记录)。"""
    spec = SHAPES[net['shape']]
    rng = layer_rng(ctx.config, net['shape'], net['index'], 'firewall')
    allow = defaultdict(set)
    for src, dst, cats in spec['allow']:
        allow[(src, dst)] = ALL if cats == ALL else set(cats)
    endpoints = [(h, s) for h in net['hosts'] for s in h['services']]
    deviations, extra, missing = [], set(), set()
    for host in net['hosts']:
        if rng.random() < net['deviation_params']['extra_allow'] and host['services']:
            others = [h for h in net['hosts'] if h['zone'] != host['zone']]
            if others:
                src = others[int(rng.integers(len(others)))]
                s = host['services'][int(rng.integers(len(host['services'])))]
                extra.add((src['id'], host['id'], s['protocol'], int(s['port'])))
                deviations.append({'type': 'extra_allow', 'src': src['id'], 'dst': host['id'], 'port': int(s['port'])})
        if rng.random() < net['deviation_params']['missing_allow'] and host['services']:
            zones = [z for (a, b), c in allow.items() if b == host['zone'] for z in [a]]
            if zones:
                zone = zones[int(rng.integers(len(zones)))]
                s = host['services'][int(rng.integers(len(host['services'])))]
                missing.add((zone, host['id'], s['protocol'], int(s['port'])))
                deviations.append({'type': 'missing_allow', 'src_zone': zone, 'dst': host['id'], 'port': int(s['port'])})
    table = set()
    for src in net['hosts']:
        for dst, s in endpoints:
            if src is dst:
                continue
            key = (src['id'], dst['id'], s['protocol'], int(s['port']))
            if src['zone'] == dst['zone']:
                ok = True
            else:
                rule = allow.get((src['zone'], dst['zone']))
                ok = rule == ALL or (rule is not None and s['category'] in rule)
                ok = ok and (src['zone'], dst['id'], s['protocol'], int(s['port'])) not in missing
            if ok or key in extra:
                table.add(key)
    for dst, s in endpoints:
        if dst['class'] == 'public' and s['category'] in EXPOSED:
            table.add(('internet', dst['id'], s['protocol'], int(s['port'])))
    return table, deviations


# ================================================================== 版本与真实漏洞
def version_sequence(ctx: Context, os_name: str, package: str, snapshot: str) -> list[str]:
    """目标：取某包在快照日能装的版本序列（发布当天版本 + T 之前发布的安全修复）；输入系统、包、T；输出升序版本 list。"""
    record = ctx.os_tables[os_name].get(package)
    if not record:
        return []
    return [v for v, day in record['versions'] if day <= snapshot]


def real_cves(ctx: Context, os_name: str, package: str, version: str, sequence: list[str]) -> list[str]:
    """目标：列出某版本在快照日"已有修复、但本机未装"的 CVE；输入系统、包、版本、版本序列；输出 CVE list。"""
    record = ctx.os_tables[os_name].get(package)
    if not record or not version:
        return []
    available = set(sequence)
    found = set()
    for cve, fixed, introduced, _priority in record['entries']:
        if fixed not in available:
            continue                          # 修复在 T 之后才发布：截至 T 未修复，按约定不计入真实漏洞
        if introduced and debian_compare(version, introduced) < 0:
            continue
        if debian_compare(version, fixed) < 0:
            found.add(cve)
    return sorted(found)


def usable_effects(ctx: Context, cve: str, package: str) -> list[list[str]]:
    """目标：CVE 在 MulVAL 里的效果（含 S1 的 remoteClient 判定）；输入 CVE、包；输出 [[range, consequence]]。"""
    info = ctx.effects.get(cve) or {}
    result = [list(e) for e in info.get('effects', [])]
    signals = info.get('signals', {})
    if package in ctx.catalog['client_packages'] and signals.get('av_n') and signals.get('ui_r') and signals.get('keyword'):
        if ['remoteClient', 'privEscalation'] not in result:
            result.append(['remoteClient', 'privEscalation'])
    return result


def host_items(host: dict) -> list[dict]:
    """目标：列出主机上所有带包名的程序（服务、客户端、本地程序、新软件）；输入主机；输出 list。"""
    return [x for x in host['services'] + host['clients'] + host['local'] if x.get('package')]


def sample_k(ctx: Context, rng: np.random.Generator, k_max: int, stuck: bool) -> int:
    """目标：抽一个包落后几个版本；输入上下文、Generator、该包的 k_max、主机是否"停在原版本"；输出 k。"""
    if k_max <= 0:
        return 0
    if stuck:
        return k_max
    return int(min(k_max, rng.choice(ctx.lag_values, p=ctx.lag_probs)))


def host_vulns(ctx: Context, host: dict, snapshot: str) -> list[dict]:
    """目标：按主机当前版本列出真实漏洞及其效果；输入上下文、主机、T；输出 [{cve, program, package, effects}]。"""
    result = []
    for item in host_items(host):
        package = item['package']
        if item.get('app'):
            cves = app_cves(ctx, item['app'], host['versions'].get(package), snapshot)
        else:
            cves = real_cves(ctx, host['os'], package, host['versions'].get(package), host['sequences'].get(package, []))
        for cve in cves:
            effects = usable_effects(ctx, cve, package)
            if effects:
                result.append({'cve': cve, 'program': item['program'], 'package': package, 'effects': effects,
                               'category': item.get('category'), 'run_as': item.get('run_as')})
    return result


def is_usable(vulns: list[dict]) -> bool:
    """目标：判断主机是否有"可用"真实漏洞（能导致获得权限）；输入漏洞 list；输出 bool。"""
    return any(e[1] == 'privEscalation' for v in vulns for e in v['effects'])


def assign_versions(ctx: Context, net: dict, attempt: int) -> None:
    """目标：抽 r、选出"有漏洞"主机、给每个包抽 k、得到真实漏洞；输入上下文、网络、重抽次数；输出 None。"""
    config = ctx.config
    rng = layer_rng(config, net['shape'], net['index'], 'versions', attempt)
    low, high = config['vuln_rate']['train_range']
    while True:
        r = float(rng.uniform(low, high))
        if not (ctx.r1[0] <= r < ctx.r1[1]):
            break
    net['r_target'] = r
    for host in net['hosts']:
        host['sequences'] = {}
        for item in host_items(host):
            if not item.get('app'):
                host['sequences'][item['package']] = version_sequence(ctx, host['os'], item['package'], net['snapshot'])
        host['target_vulnerable'] = bool(rng.random() < r)
        host['stuck'] = bool(rng.random() < config['patch_lag']['stuck_share'])
        tries = 0
        while True:
            host['k'], host['versions'] = {}, {}
            for item in host_items(host):
                package = item['package']
                sequence = host['sequences'].get(package) if not item.get('app') else item['sequence']
                if not sequence:
                    continue
                k = sample_k(ctx, rng, len(sequence) - 1, host['stuck']) if host['target_vulnerable'] else 0
                host['k'][package] = k
                host['versions'][package] = sequence[len(sequence) - 1 - k]
            vulns = host_vulns(ctx, host, net['snapshot'])
            tries += 1
            if not host['target_vulnerable'] or is_usable(vulns) or tries >= config['vuln_rate']['max_tries_per_host']:
                break
            if tries == config['vuln_rate']['max_tries_per_host'] - 1:
                host['stuck'] = True          # 最后一次改为"停在原版本"，给可用 CVE 最大机会
        host['real_vulns'] = vulns


# ================================================================== AI 新软件
def app_cves(ctx: Context, app: str, version: str | None, snapshot: str) -> list[str]:
    """目标：列出新软件某版本在快照日已有修复的漏洞；输入软件名、版本、T；输出编号 list。"""
    if not version:
        return []
    data = ctx.apps[app]
    released = {v: d for v, d in data['versions']}
    current = Version(version)
    found = set()
    for key, fixed, introduced, _ in data['entries']:
        if not fixed or fixed not in released or released[fixed] > snapshot:
            continue
        try:
            if introduced and current < Version(introduced):
                continue
            if current < Version(fixed):
                found.add(key)
        except Exception:  # noqa: BLE001 - 个别非标准版本号跳过
            continue
    return sorted(found)


def install_apps(ctx: Context, net: dict) -> None:
    """目标：在部分内部应用服务器上装 AI 新软件（只装 T 时已发布的软件和版本）；输入上下文、网络；输出 None。"""
    rng = layer_rng(ctx.config, net['shape'], net['index'], 'apps')
    share = float(rng.uniform(*ctx.config['new_software']['ai_share_range']))
    window_start = ctx.config['snapshots'][net['window']]['start']
    net['ai_share'] = share
    for host in net['hosts']:
        if host['role'] not in AI_HOST_ROLES or rng.random() >= share:
            continue
        options = []
        for name, data in ctx.apps.items():
            released = [v for v in data['versions'] if v[1] <= net['snapshot']]
            if not released:
                continue
            before = [v for v in released if v[1] <= window_start]
            base_index = released.index(before[-1]) if before else 0
            options.append((name, [v[0] for v in released[base_index:]]))
        if not options:
            continue
        name, sequence = options[int(rng.integers(len(options)))]
        data = ctx.apps[name]
        host['services'].append({'program': data['program'], 'protocol': 'tcp', 'port': int(data['port']),
                                 'run_as': data['run_as'], 'category': 'ai_app', 'package': name, 'app': name,
                                 'sequence': sequence})


# ================================================================== 模拟漏洞
def combos_on(host: dict, net: dict, libraries: dict) -> list[tuple]:
    """目标：列出一台服务器上可以放的模拟漏洞组合；输入主机、网络、{程序: [库]}；输出组合 list。

    组合 = (步骤类型, 服务类别或库名, 运行身份类)：remote 远程攻破服务；two_step 普通身份服务 + 本地提权；
    local 登录后本地提权；library 共享库漏洞经 dependsOn 影响用它的服务。
    """
    combos = set()
    has_local = any(x['program'] in ('sudo', 'polkit') for x in host['local'])
    for s in host['services']:
        combos.add(('remote', s['category'], runas_class(s['run_as'])))
        if runas_class(s['run_as']) == 'user' and has_local:
            combos.add(('two_step', s['category'], 'user'))
        if libraries.get(s['program']):
            combos.add(('library', 'library', '-'))
    if has_local and host['id'] in net['account_hosts']:
        combos.add(('local', 'local', '-'))
    return sorted(combos)


def covered_combos(net: dict) -> set:
    """目标：列出真实漏洞已经覆盖的组合（整张网络）；输入网络；输出组合集合。"""
    covered = set()
    for host in net['hosts']:
        remote_user, has_local = set(), False
        for v in host['real_vulns']:
            for rng_, cons in v['effects']:
                if cons != 'privEscalation':
                    continue
                if rng_ == 'remoteExploit' and v['category']:
                    covered.add(('remote', v['category'], runas_class(v['run_as'] or 'root')))
                    if runas_class(v['run_as'] or 'root') == 'user':
                        remote_user.add(v['category'])
                elif rng_ == 'localExploit':
                    covered.add(('local', 'local', '-'))
                    has_local = True
        if has_local:
            covered |= {('two_step', c, 'user') for c in remote_user}
    return covered


def combo_weight(ctx: Context, combo: tuple, n_libs: int) -> float:
    """目标：组合的 KEV 计数 n_c；输入上下文、组合、该主机可受影响的库数；输出 float。"""
    step, what, _ = combo
    if step in ('remote', 'two_step'):
        return float(ctx.kev.get(f'{what}|remote', 0))
    if step == 'local':
        return float(ctx.kev.get('local|local', 0))
    return float(ctx.kev.get('library|library', 0))


def place_generated(ctx: Context, net: dict, attempt: int) -> None:
    """目标：抽 q，选出服务器，各放一个模拟漏洞组合；输入上下文、网络、重抽次数；输出 None（写 net['generated']）。"""
    config = ctx.config['generated']
    rng = layer_rng(ctx.config, net['shape'], net['index'], 'generated', attempt)
    q = float(rng.uniform(*config['q_range']))
    servers = [h for h in net['hosts'] if h['class'] not in WORKSTATION_CLASSES]
    chosen = rng.choice(len(servers), size=int(round(q * len(servers))), replace=False)
    covered = covered_combos(net)
    lam = config['lambda_floor']
    net['q_target'], net['generated'], net['generated_skipped'] = q, [], 0
    for i in sorted(int(x) for x in chosen):
        host = servers[i]
        libraries = {}
        for s in host['services']:
            libraries[s['program']] = ctx.depends.get(host['os'], {}).get(s.get('package'), [])
        options = [c for c in combos_on(host, net, libraries) if c not in covered]
        if not options:
            net['generated_skipped'] += 1
            continue
        n_libs = len({c[1] for c in options if c[0] == 'library'})
        n = np.array([combo_weight(ctx, c, n_libs) for c in options])
        p = (1 - lam) * (n / n.sum() if n.sum() > 0 else np.ones(len(n)) / len(n)) + lam / len(options)
        combo = options[int(rng.choice(len(options), p=p / p.sum()))]
        step, what, _ = combo
        facts = []
        services = [s for s in host['services'] if s['category'] == what and (step != 'two_step' or runas_class(s['run_as']) == 'user')]
        local = next((x for x in host['local'] if x['program'] in ('sudo', 'polkit')), None)
        if step in ('remote', 'two_step'):
            s = services[int(rng.integers(len(services)))] if step == 'two_step' else next(
                x for x in host['services'] if x['category'] == what and runas_class(x['run_as']) == combo[2])
            facts.append([s['program'], 'remoteExploit', 'privEscalation', s.get('package')])
            if step == 'two_step':
                facts.append([local['program'], 'localExploit', 'privEscalation', local.get('package')])
        elif step == 'local':
            facts.append([local['program'], 'localExploit', 'privEscalation', local.get('package')])
        else:
            libs = sorted({lib for v in libraries.values() for lib in v})
            what = libs[int(rng.integers(len(libs)))]          # 具体是哪个库：在本机服务用到的库中均匀抽
            facts.append([what, 'remoteExploit', 'privEscalation', None])
        records = []
        for program, rng_, cons, package in facts:
            # 版本范围：本机落后时，修复版本取比本机新的某个版本；本机已是最新时（k=0），记为"截至 T 未修复"
            sequence = host['sequences'].get(package) or []
            version = host['versions'].get(package)
            fixed = None
            if version in sequence and sequence.index(version) < len(sequence) - 1:
                newer = sequence[sequence.index(version) + 1:]
                fixed = newer[int(rng.integers(len(newer)))]
            records.append({'program': program, 'range': rng_, 'consequence': cons, 'package': package,
                            'installed': version, 'fixed_in': fixed, 'unfixed_at_T': fixed is None})
        net['generated'].append({'host': host['id'], 'combo': list(combo), 'library': what if step == 'library' else None, 'facts': records,
                                 'weight_n_c': combo_weight(ctx, combo, n_libs)})


# ================================================================== 配置事实
def build_config(ctx: Context, net: dict) -> None:
    """目标：生成员工与账户、是否谨慎、网页目录权限、NFS 共享；输入上下文、网络；输出 None。"""
    rng = layer_rng(ctx.config, net['shape'], net['index'], 'config')
    acc = ctx.config['accounts']
    testbed = next(t for t in ctx.ait_testbeds if t['testbed'] == net['reference_testbed'])
    ssh_admin = testbed['n_ssh_admin'] / testbed['n_employees']
    remote_ratio = testbed['n_remote_employees'] / testbed['n_workstations']
    hosts = net['hosts']
    workstations = [h for h in hosts if h['class'] in WORKSTATION_CLASSES]
    servers = [h for h in hosts if h['class'] not in WORKSTATION_CLASSES]
    accounts, people = set(), []
    for i, ws in enumerate(workstations):
        person = f'p{i + 1:03d}'
        admin = ws['class'] == 'admin' or rng.random() < ssh_admin
        people.append({'id': person, 'home': ws['id'], 'ssh_admin': bool(admin),
                       'incompetent': bool(rng.random() < acc['incompetent_probability'])})
        accounts.add((person, ws['id'], 'user'))
        if admin:
            accounts |= {(person, s['id'], 'user') for s in servers}
    vpns = [h for h in hosts if any(s['program'] == 'vpnService' for s in h['services'])]
    for j in range(int(round(remote_ratio * len(workstations))) if vpns else 0):
        person = f'p{len(people) + 1:03d}'
        people.append({'id': person, 'home': None, 'ssh_admin': False, 'incompetent': bool(rng.random() < acc['incompetent_probability'])})
        accounts |= {(person, v['id'], 'user') for v in vpns}
    net['principals'], net['accounts'] = people, sorted(accounts)
    net['account_hosts'] = {a[1] for a in accounts}
    files, exports, mounts = set(), [], []
    for h in hosts:
        web = [s for s in h['services'] if s['category'] == 'web']
        h['is_web_server'] = bool(web)
        if web and rng.random() < acc['writable_webroot_probability']:
            files.add((h['id'], web[0]['run_as'], 'write', '/var/www/html'))
    # AIT 式：Samba 共享按 NFS 语义（S1 假设 A5）；CAM 式：linuxshare 的 NFS 导出给 reposerver
    share_servers = [h for h in hosts if h['role'] in ('internal_share', 'linuxshare')]
    clients = [h for h in hosts if h['role'] in ('internal_employee', 'client', 'cloud_share', 'reposerver')]
    for server in share_servers:
        path = '/srv/share' if server['role'] == 'internal_share' else '/media/data'
        for client in clients:
            exports.append([server['id'], path, 'write', client['id']])
    for client in clients:
        if share_servers and rng.random() < acc['nfs_mount_probability']:
            server = share_servers[int(rng.integers(len(share_servers)))]
            path = '/srv/share' if server['role'] == 'internal_share' else '/media/data'
            mounts.append([client['id'], '/mnt/share', server['id'], path, 'write'])
            files.add((client['id'], 'root', 'write', '/mnt/share'))
    net['file_protection'], net['nfs_exports'], net['nfs_mounts'] = sorted(files), exports, mounts


# ================================================================== 事实
NFS_PORTS = {('tcp', 139), ('tcp', 445), ('tcp', 2049), ('udp', 2049)}


def build_facts(ctx: Context, net: dict, table: set) -> tuple[str, str, dict]:
    """目标：写出 MulVAL 事实（全部，以及去掉模拟漏洞后的"只有真实"版本）；输入上下文、网络、可达表；输出 (全部文本, 真实文本, 编码表)。"""
    atoms, real, generated = {}, set(), set()

    def term(predicate: str, args) -> str:
        return predicate + '(' + ','.join(atom(str(a), atoms) for a in args) + ').'

    web = {h['id'] for h in net['hosts'] if h['is_web_server']}
    share_servers = {e[0] for e in net['nfs_exports']}
    spec = SHAPES[net['shape']]
    for src, dst, proto, port in sorted(table):
        real.add(term('hacl', [src, dst, proto, port]))
        if proto == 'tcp' and port in (80, 443) and dst in web:
            real.add(term('hacl', [src, dst, 'httpProtocol', 'httpPort']))
        if (proto, port) in NFS_PORTS and dst in share_servers:
            real.add(term('hacl', [src, dst, 'nfsProtocol', 'nfsPort']))
    for h in net['hosts']:
        if h['zone'] in spec['outbound']:
            real.add(term('hacl', [h['id'], 'internet', 'httpProtocol', 'httpPort']))
        for s in h['services']:
            real.add(term('networkServiceInfo', [h['id'], s['program'], s['protocol'], int(s['port']), s['run_as']]))
        if h['is_web_server']:
            real.add(term('isWebServer', [h['id']]))
        for v in h['real_vulns']:
            real.add(term('vulExists', [h['id'], v['cve'], v['program']]))
            for rng_, cons in v['effects']:
                real.add(term('vulProperty', [v['cve'], rng_, cons]))
        for item in h['services'] + h['clients'] + h['local']:
            for lib in ctx.depends.get(h['os'], {}).get(item.get('package'), []):
                real.add(term('dependsOn', [h['id'], item['program'], lib]))
    for p in net['principals']:
        real.add(term('inCompetent' if p['incompetent'] else 'competent', [p['id']]))
    for row in net['accounts']:
        real.add(term('hasAccount', row))
    for row in net['file_protection']:
        real.add(term('localFileProtection', row))
    for row in net['nfs_exports']:
        real.add(term('nfsExportInfo', row))
    for row in net['nfs_mounts']:
        real.add(term('nfsMounted', row))
    for g in net['generated']:
        for f in g['facts']:
            generated.add(term('bugHyp', [g['host'], f['program'], f['range'], f['consequence']]))
    real_text = '\n'.join(sorted(real)) + '\n'
    return real_text + '\n'.join(sorted(generated)) + '\n', real_text, atoms


def analyse(ctx: Context, text: str, attacker: str, targets: list[str]) -> dict:
    """目标：求最小模型，统计每条规则的实例数、被攻陷主机、目标是否可达；输入上下文、事实文本、攻击者位置、目标；输出 dict。"""
    store = least_model(parse_facts(text + f'attackerLocated({attacker}).\n'), ctx.rules)
    counts = {}
    for i, (_head, _args, body) in enumerate(ctx.rules):
        n = sum(1 for _ in _solve(body, 0, {}, [store] * len(body)))
        if n:
            counts[i] = n
    exec_code = store.facts.get(('execCode', 2), set())
    owned = {t[0] for t in exec_code}
    return {'rules': counts, 'owned': len(owned), 'target': any((t, 'root') in exec_code for t in targets)}


# ================================================================== 一张网络
def generate_one(args: tuple) -> dict:
    """目标：生成并检查一张网络（含不可达时的按需重抽由上层控制）；输入 (配置, 形状, 编号, 重抽次数)；输出统计行。"""
    config, shape, index, attempt = args
    ctx = CTX if CTX is not None else Context(config)
    net = build_topology(ctx, shape, index)
    assign_profiles(ctx, net)
    install_apps(ctx, net)
    build_config(ctx, net)
    assign_versions(ctx, net, attempt)
    place_generated(ctx, net, attempt)
    table, deviations = reachability(ctx, net)
    net['deviations'] = deviations
    text, real_text, atoms = build_facts(ctx, net, table)
    targets = [atom(h['id'], atoms) for h in net['hosts'] if h['role'] == 'database']
    ws = [h for h in net['hosts'] if h['class'] == 'user']
    foothold = ws[int(layer_rng(config, shape, index, 'scenario').integers(len(ws)))]['id']
    result = {}
    for scenario, attacker in (('external', 'internet'), ('internal', foothold)):
        a = atom(attacker, atoms)
        result[scenario] = analyse(ctx, text, a, targets)
        result[scenario + '_real'] = analyse(ctx, real_text, a, targets)
    hosts = net['hosts']
    servers = [h for h in hosts if h['class'] not in WORKSTATION_CLASSES]
    remote_cves = {v['cve'] for h in servers for v in h['real_vulns'] if any(e == ['remoteExploit', 'privEscalation'] for e in v['effects'])}
    row = {
        'id': f'{shape}_{index:03d}', 'shape': shape, 'index': index, 'attempt': attempt, 'window': net['window'],
        'snapshot': net['snapshot'], 'os_of_role': net['os_of_role'],
        'r_target': net['r_target'], 'r_achieved': sum(is_usable(h['real_vulns']) for h in hosts) / len(hosts),
        'r_remote_achieved': sum(any(e[0] == 'remoteExploit' and e[1] == 'privEscalation' for v in h['real_vulns'] for e in v['effects']) for h in hosts) / len(hosts),
        'hosts_target_vulnerable': sum(h['target_vulnerable'] for h in hosts),
        'q_target': net['q_target'], 'q_achieved': len(net['generated']) / len(servers), 'generated_skipped': net['generated_skipped'],
        'generated_combos': [g['combo'] for g in net['generated']],
        'generated_unfixed': sum(f['unfixed_at_T'] for g in net['generated'] for f in g['facts']),
        'real_vuln_instances': sum(len(h['real_vulns']) for h in hosts),
        'real_distinct_cves': len({v['cve'] for h in hosts for v in h['real_vulns']}),
        'real_server_remote_cves': len(remote_cves),
        'real_server_remote_programs': sorted({v['program'] for h in servers for v in h['real_vulns'] if v['cve'] in remote_cves}),
        'real_covered_combos': sorted(list(c) for c in covered_combos(net)),
        'ai_hosts': sum(any(s.get('app') for s in h['services']) for h in hosts),
        'deviations': Counter(d['type'] for d in deviations), 'n_hacl': len(table),
        'analysis': result,
    }
    out = ROOT / config['output_dir'] / shape / row['id']
    out.mkdir(parents=True, exist_ok=True)
    for h in hosts:
        h.pop('sequences', None)
        for s in h['services']:
            s.pop('sequence', None)
    net['account_hosts'] = sorted(net['account_hosts'])
    write_json(out / 'network.json.gz', {**net, 'r1_heldout_band': ctx.r1, 'atoms': atoms})
    with gzip.open(out / 'facts.P.gz', 'wt') as stream:
        stream.write(text)
    with gzip.open(out / 'facts_real.P.gz', 'wt') as stream:
        stream.write(real_text)
    return row


CTX = None


def init_worker(config: dict) -> None:
    """目标：工作进程初始化共用资料；输入配置；输出 None。"""
    global CTX
    CTX = Context(config)


def main() -> None:
    """目标：按形状批量生成，控制不可达比例，写出逐网络统计；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shapes', default=','.join(SHAPES))
    parser.add_argument('--n', type=int, default=None)
    parser.add_argument('--workers', type=int, default=4)
    args = parser.parse_args()
    config = yaml.safe_load((ROOT / 'bench' / 'config.yaml').read_text())
    n = args.n or config['networks_per_shape']
    out = ROOT / config['output_dir']
    out.mkdir(parents=True, exist_ok=True)
    rows = {}
    with cf.ProcessPoolExecutor(args.workers, initializer=init_worker, initargs=(config,)) as pool:
        for shape in args.shapes.split(','):
            jobs = [(config, shape, i, 0) for i in range(n)]
            batch = {r['id']: r for r in pool.map(generate_one, jobs)}
            limit = config['unreachable']
            for _ in range(limit['max_resamples']):
                bad = [r for r in batch.values() if not r['analysis']['external']['target']]
                if len(bad) / len(batch) <= limit['resample_above']:
                    break
                keep = int(round(limit['target'] * len(batch)))
                redo = sorted(bad, key=lambda r: r['id'])[keep:]
                for r in pool.map(generate_one, [(config, shape, x['index'], x['attempt'] + 1) for x in redo]):
                    batch[r['id']] = r
            rows.update(batch)
            print(shape, 'unreachable', sum(not r['analysis']['external']['target'] for r in batch.values()), '/', len(batch), flush=True)
    with (out / 'rows.jsonl').open('w') as stream:
        for row in rows.values():
            stream.write(json.dumps(row, default=lambda o: dict(o) if isinstance(o, Counter) else str(o)) + '\n')
    print('done', len(rows))


if __name__ == '__main__':
    main()
