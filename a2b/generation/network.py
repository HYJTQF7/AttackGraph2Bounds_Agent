"""Stage 1 (generation): build one synthetic enterprise network and its true fact set T.

Pipeline inside one network: roles and host counts -> hosts, software and versions -> accounts ->
shared folders -> documented vs. actual firewall policy (the difference is injected
misconfiguration) -> reachability truth table -> MulVAL input facts T (`facts.P`).
The ground-truth attack graph G_true = closure_R(T) is then computed by the stage-5 engine
(experiments/S1_generation/step4_run_mulval.py).  Two parameter modes share this code: `fitted`
(parameters fitted to the AIT-LDS / CAM-LDS testbeds) and `random` (uniform within config ranges).
(Old path: S1/lib_network.py.)

生成一个合成网络：角色与台数 → 主机、软件和版本 → 账户与属性 → 共享 → 文档化策略与实际策略 → 真值表 → MulVAL 事实。

拟合版（parameter_mode: fitted）和随机版（random）用同一套代码，区别只在 sample_parameters 和主机画像的取法：
  拟合版：参数来自 AIT/CAM-LDS（参照测试床或运行、拟合出的比例和 k 分布）；
  随机版：结构不变，参数在配置给出的范围内均匀随机，版本在补丁序列中均匀抽。
"""
from __future__ import annotations

import copy
import ipaddress
from collections import Counter

import numpy as np

from a2b.common import COMMON_DIR, load_catalog, read_json, rng_for
from a2b.generation.reach import Reach, parse_ports, render_shorewall
from a2b.generation.vuln import VulnDB
from data_preprocessing.common import atom
from data_preprocessing.sampling import candidate_id, selected


class Context:
    """一个工作进程里共用的只读资料：配置、服务目录、模板、漏洞库。"""

    def __init__(self, config: dict):
        """目标：载入生成所需的全部资料；输入完整配置 dict；输出实例。"""
        self.config = config
        self.catalog = load_catalog()
        self.templates = read_json(COMMON_DIR / 'templates.json')['templates']
        self.vdb = VulnDB()
        self.lags = {name: self.vdb.lag_distribution(name) for name in self.templates}
        self.fitted = config['parameter_mode'] == 'fitted'
        self.services = {s['program']: s for s in self.catalog['services']}
        self.drop = tuple(config['vulnerabilities']['drop_priorities'])
        self.max_date = {name: max(p['collection_date'] for ps in t['references'].values() for p in ps)
                         for name, t in self.templates.items()}


def uniform(rng: np.random.Generator, bounds) -> float:
    """目标：在区间内均匀抽数；输入 Generator、[下界, 上界]；输出 float。"""
    return float(rng.uniform(float(bounds[0]), float(bounds[1])))


def allocate(rng: np.random.Generator, roles: list[str], total: int, weights: dict[str, float]) -> dict[str, int]:
    """目标：把名额分给若干角色，每个角色至少 1 台，其余按权重多项分布；输入 Generator、角色 list、总数、权重；输出 {角色: 台数}。"""
    if total < len(roles):
        raise ValueError(f'名额 {total} 不够 {len(roles)} 个角色各 1 台')
    counts = {role: 1 for role in roles}
    extra = total - len(roles)
    if extra:
        probabilities = np.array([weights[r] for r in roles], dtype=float)
        for role, n in zip(roles, rng.multinomial(extra, probabilities / probabilities.sum())):
            counts[role] += int(n)
    return counts


def instantiate_template_rules(template_rules: list[dict], hosts_of) -> list[dict]:
    """目标：把模板的角色级规则实例化成主机级规则（生成网络和复现真实网络共用）；输入模板规则 list、角色→主机编号的函数；输出规则 list。

    选择器里有角色时展开成该角色全部主机（按生成顺序）；DNAT 只转发到该角色的第一台（一个公网端口只能对应一个后端）。
    该角色没有主机时整条规则不生成。
    """
    rules = []
    for number, template_rule in enumerate(template_rules):
        rule = {'id': f'd{number}', 'action': template_rule['action'], 'proto': template_rule['proto'],
                'dport': template_rule['dport'], 'origin': 'template', 'template_raw': template_rule.get('raw')}
        skip = False
        for side in ('src', 'dst'):
            selector = template_rule[side]
            roles = selector.get('roles')
            if roles is None or roles == ['fw'] or selector['zone'] == 'fw':
                rule[side] = {'zone': selector['zone'], 'hosts': None}
                continue
            hosts = list(hosts_of(roles))
            if not hosts:
                skip = True
                break
            if side == 'dst' and template_rule['action'] == 'DNAT':
                hosts = hosts[:1]
            rule[side] = {'zone': selector['zone'], 'hosts': hosts}
        if not skip:
            rules.append(rule)
    return rules


class NetworkBuilder:
    """生成一个网络的全过程；所有随机性都来自由网络身份派生的 Generator，可完全复现。"""

    def __init__(self, ctx: Context, template: str, mode: str, size: int | None, index: int, split: str):
        """目标：确定网络身份和随机数；输入上下文、模板名、'tier' 或 'fidelity'、规模（fidelity 时可为 None）、编号、划分；输出实例。"""
        self.ctx, self.name, self.mode, self.index, self.split = ctx, template, mode, index, split
        self.config, self.catalog = ctx.config, ctx.catalog
        self.tpl, self.spec = ctx.templates[template], ctx.config['templates'][template]
        self.rng = rng_for(self.config['seed'], self.config['family'], template, mode, size, index)
        self.size = size
        self.hosts, self.principals, self.notes = [], [], []

    # ---------------------------------------------------------- 参数
    def sample_parameters(self) -> dict:
        """目标：抽这个网络的参照和参数；输入无；输出参数 dict（同时确定 self.testbed 和 self.size）。"""
        rng, config, ait = self.rng, self.config, self.ctx.templates['ait']
        accounts = config['accounts']
        self.testbed = None
        if self.spec.get('reference') == 'random_testbed':
            self.testbed = self.tpl['testbeds'][int(rng.integers(len(self.tpl['testbeds'])))]
        if self.mode == 'fidelity':
            sizes = config['fidelity_native']['sizes'][self.name]
            if sizes == 'reference':
                self.size = int(self.testbed['n_inside'])
            else:
                self.size = int(rng.integers(int(sizes[0]), int(sizes[1]) + 1))
        params = {}
        if self.ctx.fitted:
            fraction_source = self.testbed or ait['testbeds'][int(rng.integers(len(ait['testbeds'])))]
            params['workstation_fraction'] = fraction_source['n_workstations'] / fraction_source['n_inside']
            params['server_weights'] = dict(self.spec['server_roles'])
            params['workstation_weights'] = {r: 1.0 for r in self.spec['workstation_roles']}
            tb = self.testbed
            params['ssh_admin_probability'] = (tb['n_ssh_admin'] / tb['n_employees']) if tb and tb.get('n_employees') else accounts['ssh_admin_probability']
            params['remote_employee_ratio'] = (tb['n_remote_employees'] / tb['n_workstations']) if tb and tb.get('n_workstations') else accounts['remote_employee_ratio']
            params['incompetent_probability'] = accounts['incompetent_probability']
            params['writable_webroot_probability'] = accounts['writable_webroot_probability']
            params['nfs_mount_probability'] = accounts['nfs_mount']['fallback_probability']
            group_counts = [c for t in ait['testbeds'] for c in t.get('samba_group_counts', [])] if self.name == 'ait' else []
            if group_counts:
                histogram = Counter(group_counts)
                params['share_group_count_probs'] = [histogram.get(k, 0) / len(group_counts) for k in range(max(histogram) + 1)]
            else:
                params['share_group_count_probs'] = list(accounts['share_group_count_probs'])
        else:
            ranges = config['random_ranges']
            params['workstation_fraction'] = uniform(rng, ranges['workstation_fraction'])
            params['server_weights'] = dict(zip(self.spec['server_roles'], rng.dirichlet(np.ones(len(self.spec['server_roles'])))))
            params['workstation_weights'] = dict(zip(self.spec['workstation_roles'], rng.dirichlet(np.ones(len(self.spec['workstation_roles'])))))
            for key in ('ssh_admin_probability', 'remote_employee_ratio', 'incompetent_probability',
                        'writable_webroot_probability', 'nfs_mount_probability'):
                params[key] = uniform(rng, ranges[key])
            low, high = ranges['share_group_count']
            params['share_group_count_probs'] = [1.0 / (high - low + 1) if low <= k <= high else 0.0 for k in range(high + 1)]
        return {k: (float(v) if isinstance(v, (np.floating, float)) else v) for k, v in params.items()}

    # ---------------------------------------------------------- 角色与台数
    def composition(self, params: dict) -> list[str]:
        """目标：决定每个角色的台数；输入参数 dict；输出按生成顺序排列的角色 list（同一角色的第一台是"主"实例）。"""
        spec = self.spec
        fixed, servers, workstations = spec['fixed_roles'], list(spec['server_roles']), spec['workstation_roles']
        extension = self.config['extension_roles']['database']['count']
        databases = 0 if self.mode == 'fidelity' else max(extension['min'], self.size // extension['hosts_per_instance'])
        remaining = self.size - len(fixed) - databases
        if remaining < len(servers) + len(workstations):
            raise ValueError(f'规模 {self.size} 太小，放不下模板 {self.name} 的全部角色')
        n_ws = int(round(params['workstation_fraction'] * self.size))
        n_ws = min(max(n_ws, len(workstations)), remaining - len(servers))
        server_counts = allocate(self.rng, servers, remaining - n_ws, params['server_weights'])
        ws_counts = allocate(self.rng, workstations, n_ws, params['workstation_weights'])
        roles = list(fixed) + ['database'] * databases
        roles += [r for r in servers for _ in range(server_counts[r])]
        roles += [r for r in workstations for _ in range(ws_counts[r])]
        return roles

    # ---------------------------------------------------------- 主机
    def role_profile(self, role: str, params: dict) -> dict:
        """目标：给一台主机定 OS、参照日、服务、客户端和本地软件；输入角色、参数；输出主机画像 dict（尚无版本）。"""
        rng, profiles = self.rng, self.tpl['references'][role]
        if self.ctx.fitted:
            candidates = profiles
            if self.testbed is not None:
                candidates = [p for p in profiles if p['reference'] == self.testbed['testbed']] or profiles
            profile = candidates[int(rng.integers(len(candidates)))]
            return {'os': profile['os'], 'cutoff': profile['collection_date'],
                    'profile_ref': f"{profile['reference']}/{profile['host']}",
                    'services': copy.deepcopy(profile['services']), 'clients': copy.deepcopy(profile['clients']),
                    'local': copy.deepcopy(profile['local']), 'observed': dict(profile['packages'])}
        ranges = self.config['random_ranges']
        counts = Counter((s['program'], s['protocol'], s['port']) for p in profiles for s in p['services'])
        first = {}
        for p in profiles:
            for s in p['services']:
                first.setdefault((s['program'], s['protocol'], s['port']), s)
        services = [copy.deepcopy(first[key]) for key in sorted(counts)
                    if counts[key] == len(profiles) or rng.random() < ranges['optional_service_probability']]
        clients = {c['package']: c for p in profiles for c in p['clients']}
        local = {c['package']: c for p in profiles for c in p['local']}
        observed = {}
        for p in profiles:
            for package, version in p['packages'].items():
                observed.setdefault(package, version)
        return {'os': self.tpl['role_os'][role], 'cutoff': self.ctx.max_date[self.name], 'profile_ref': None,
                'services': services,
                'clients': [c for _, c in sorted(clients.items()) if rng.random() < ranges['client_package_probability']],
                'local': [c for _, c in sorted(local.items()) if rng.random() < ranges['local_package_probability']],
                'observed': observed}

    def database_profile(self, params: dict) -> dict:
        """目标：给抽象数据库角色（假设 A7）定画像；输入参数；输出主机画像 dict。"""
        rng, tpl, spec = self.rng, self.tpl, self.spec
        server_roles = list(spec['fixed_roles']) + list(spec['server_roles'])
        os_name = [tpl['role_os'][r] for r in server_roles][int(rng.integers(len(server_roles)))]
        if self.ctx.fitted:
            if self.testbed is not None:
                cutoff = self.testbed['collection_date']
            else:
                cutoff = tpl['runs'][int(rng.integers(len(tpl['runs'])))]['collection_date']
        else:
            cutoff = self.ctx.max_date[self.name]
        same_os = [p for r in server_roles for p in tpl['references'][r] if p['os'] == os_name]
        observed = {}
        if self.ctx.fitted and same_os:
            donor = same_os[int(rng.integers(len(same_os)))]
            local = copy.deepcopy(donor['local'])
            observed = dict(donor['packages'])
        elif same_os:
            pool = {c['package']: c for p in same_os for c in p['local']}
            local = [c for _, c in sorted(pool.items()) if rng.random() < self.config['random_ranges']['local_package_probability']]
        else:
            local = [{'program': 'sudo', 'package': 'sudo'}]
        services = []
        for item in self.config['extension_roles']['database']['services']:
            candidates = self.ctx.services[item['program']]['packages'] if item['packages'] == 'catalog' else item['packages']
            package = next((p for p in candidates if self.ctx.vdb.has_pool(os_name, p)), candidates[0])
            services.append({'program': item['program'], 'protocol': item['protocol'], 'port': int(item['port']),
                             'run_as': item['run_as'], 'category': self.ctx.services[item['program']]['category'],
                             'package': package})
        return {'os': os_name, 'cutoff': cutoff, 'profile_ref': 'extension:database', 'services': services,
                'clients': [], 'local': local, 'observed': observed}

    def assign_versions(self, host: dict, role: str) -> None:
        """目标：为主机上所有相关包抽版本（补丁滞后 B3）；输入主机 dict、角色；输出 None（写入 host['packages']）。"""
        names = {s['package'] for s in host['services'] if s.get('package')}
        names |= {c['package'] for c in host['clients']} | {c['package'] for c in host['local']}
        mode = 'fitted' if self.ctx.fitted else 'random'
        host['packages'] = {}
        for package in sorted(names):
            observed = host['observed'].get(package) if self.ctx.fitted else None
            version = self.ctx.vdb.sample_version(host['os'], package, host['cutoff'], observed, mode, self.rng,
                                                  self.ctx.lags[self.name])
            if version is None:
                version = host['observed'].get(package)
            if version:
                host['packages'][package] = version
        host.pop('observed')

    def build_hosts(self, roles: list[str], params: dict) -> None:
        """目标：生成全部防火墙内主机（含防火墙本机）；输入角色 list、参数；输出 None（写入 self.hosts）。"""
        for order, role in enumerate(roles):
            profile = self.database_profile(params) if role == 'database' else self.role_profile(role, params)
            zone = self.config['extension_roles']['database']['zone'] if role == 'database' else self.tpl['role_zone'][role]
            host = {'order': order, 'role': role, 'zone': 'fw' if role == self.spec['firewall_role'] else zone, **profile,
                    'host_firewall': self.config['host_firewall']['default']}
            self.assign_versions(host, role)
            self.hosts.append(host)
        ids = self.rng.permutation(len(self.hosts))
        prefix = self.config['identifiers']['host_prefix']
        for host, number in zip(self.hosts, ids):
            host['id'] = f'{prefix}{int(number) + 1:04d}'
        self.by_id = {h['id']: h for h in self.hosts}
        self.firewall = next(h for h in self.hosts if h['role'] == self.spec['firewall_role'])

    def hosts_of(self, roles) -> list[dict]:
        """目标：按生成顺序取某些角色的主机；输入角色名或其集合；输出主机 list。"""
        roles = {roles} if isinstance(roles, str) else set(roles)
        return [h for h in self.hosts if h['role'] in roles]

    # ---------------------------------------------------------- 地址
    def address_plan(self) -> None:
        """目标：随机定各区子网和每台主机的地址（照 AIT 生成器：区的地址类别、主机地址都随机）；输入无；输出 None。"""
        rng, plan = self.rng, self.config['address_plan']
        zones = [z for z in self.tpl['zones'] if z != 'inet']
        chosen = {}
        for zone in zones:
            for _ in range(200):
                kind = plan['internal_classes'][int(rng.integers(len(plan['internal_classes'])))]
                if kind == 'a':
                    cidr = f'10.{int(rng.integers(256))}.0.0/16'
                elif kind == 'b':
                    cidr = f'172.{16 + int(rng.integers(16))}.0.0/16'
                else:
                    cidr = f'192.168.{2 * int(rng.integers(128))}.0/23'
                network = ipaddress.ip_network(cidr)
                if not any(network.overlaps(ipaddress.ip_network(c)) for c in chosen.values()):
                    chosen[zone] = cidr
                    break
            else:
                raise ValueError('无法为各区选出互不重叠的子网')
        block = ipaddress.ip_network(plan['inet_block'])
        inet = ipaddress.ip_network(f'{block.network_address + 256 * int(rng.integers(block.num_addresses // 256))}/24')
        self.zones = {'inet': str(inet), **chosen}
        self.zones = {z: self.zones[z] for z in self.tpl['zones']}
        used = {zone: set() for zone in self.zones}

        def take(zone: str) -> str:
            """目标：在区内随机取一个未用的主机地址；输入区名；输出 IP str。"""
            network = ipaddress.ip_network(self.zones[zone])
            while True:
                offset = int(rng.integers(1, network.num_addresses - 1))
                if offset not in used[zone]:
                    used[zone].add(offset)
                    return str(network.network_address + offset)

        self.firewall_interfaces = {zone: take(zone) for zone in self.zones}
        for host in self.hosts:
            host['ip'] = self.firewall_interfaces['inet'] if host is self.firewall else take(host['zone'])
        self.internet = {'id': 'internet', 'ip': take('inet'), 'zone': 'inet', 'endpoints': [['tcp', 80], ['tcp', 443]],
                         'host_firewall': 'disabled'}

    # ---------------------------------------------------------- 账户、属性、共享
    def build_principals(self, params: dict) -> None:
        """目标：生成员工、远程员工主体及其账户、用户属性和共享组（身份层不建模，只照模板）；输入参数；输出 None。"""
        rng, accounts = self.rng, self.config['accounts']
        workstations = self.hosts_of(self.spec['workstation_roles'])
        people = [{'kind': 'employee', 'home': ws['id']} for ws in workstations]
        for role, login_role in (self.spec.get('outside_principal_roles') or {}).items():
            count = int(round(params['remote_employee_ratio'] * len(workstations)))
            people += [{'kind': role, 'home': None, 'login_role': login_role} for _ in range(count)]
        ids = rng.permutation(len(people))
        servers = [h for h in self.hosts if h['role'] not in self.spec['workstation_roles']]
        probs = np.array(params['share_group_count_probs'], dtype=float)
        self.accounts = []
        for person, number in zip(people, ids):
            person['id'] = f"{self.config['identifiers']['principal_prefix']}{int(number) + 1:03d}"
            person['ssh_admin'] = bool(rng.random() < params['ssh_admin_probability'])
            person['incompetent'] = bool(rng.random() < params['incompetent_probability'])
            n_groups = int(rng.choice(len(probs), p=probs / probs.sum()))
            groups = list(accounts['share_groups'])
            person['share_groups'] = sorted(rng.choice(groups, size=min(n_groups, len(groups)), replace=False).tolist()) if n_groups else []
            if person['home']:
                self.accounts.append([person['id'], person['home'], 'user'])
            if person.get('login_role'):
                for host in self.hosts_of(person['login_role']):
                    self.accounts.append([person['id'], host['id'], 'user'])
            if person['ssh_admin']:
                for host in servers:
                    self.accounts.append([person['id'], host['id'], 'user'])
        self.principals = people
        self.accounts = [list(a) for a in sorted({tuple(a) for a in self.accounts})]

    def build_files_and_shares(self, params: dict) -> None:
        """目标：生成 web 服务器标记（A3）、文件权限（A4）、共享导出与挂载（A5 或模板 B 的 NFS）；输入参数；输出 None。"""
        rng = self.rng
        self.file_protection, self.exports, self.mounts = [], [], []
        for host in self.hosts:
            web = [s for s in host['services'] if s.get('category') == 'web']
            host['is_web_server'] = bool(web) and host['zone'] not in ('inet', 'fw')
            if host['is_web_server'] and rng.random() < params['writable_webroot_probability']:
                self.file_protection.append([host['id'], web[0]['run_as'], 'write', '/var/www/html'])
        share = self.spec['share']
        home_of = {p['home']: p for p in self.principals if p['home']}
        if share.get('source') == 'template':
            for rule in self.tpl['exports']:
                if rule['client_role'].startswith('unresolved'):
                    continue
                for server in self.hosts_of(rule['server_role']):
                    for client in self.hosts_of(rule['client_role']):
                        self.exports.append([server['id'], rule['path'], rule['access'], client['id']])
            for rule in self.tpl['mounts']:
                if rule['server_role'].startswith('unresolved'):
                    continue
                servers = self.hosts_of(rule['server_role'])
                if self.ctx.fitted:
                    probability = rule['runs_with_mount'] / rule['runs_with_both_roles'] if rule['runs_with_both_roles'] else params['nfs_mount_probability']
                else:
                    probability = params['nfs_mount_probability']
                for client in self.hosts_of(rule['client_role']):
                    if servers and rng.random() < probability:
                        server = servers[int(rng.integers(len(servers)))]
                        self.mounts.append([client['id'], rule['client_path'], server['id'], rule['server_path'], rule['access']])
                        if rule['access'] == 'write':
                            self.file_protection.append([client['id'], 'root', 'write', rule['client_path']])
        else:
            servers = self.hosts_of(share['server_roles'])
            clients = self.hosts_of(share['client_roles'])
            groups = {s['id']: str(rng.choice(self.config['accounts']['share_groups'])) for s in servers}
            for server in servers:
                server['share_group'] = groups[server['id']]

            def access(client: dict, server: dict) -> str:
                """目标：客户端对共享的权限：组成员或服务主机可写，其余只读；输入客户端、服务器；输出 'write'/'read'。"""
                person = home_of.get(client['id'])
                if person is None:
                    return 'write'
                return 'write' if groups[server['id']] in person['share_groups'] else 'read'

            for server in servers:
                for client in clients:
                    self.exports.append([server['id'], share['path'], access(client, server), client['id']])
            for client in clients:
                if servers and rng.random() < params['nfs_mount_probability']:
                    server = servers[int(rng.integers(len(servers)))]
                    mode = access(client, server)
                    self.mounts.append([client['id'], share['client_path'], server['id'], share['path'], mode])
                    if mode == 'write':
                        self.file_protection.append([client['id'], 'root', 'write', share['client_path']])
                        if client['id'] in home_of:
                            self.file_protection.append([client['id'], 'user', 'write', share['client_path']])
        self.file_protection = [list(x) for x in sorted({tuple(x) for x in self.file_protection})]

    # ---------------------------------------------------------- 策略
    def zone_map(self) -> dict[str, str]:
        """目标：给 Reach 用的 {主机: 区}，含 internet 节点；输入无；输出 dict。"""
        result = {h['id']: h['zone'] for h in self.hosts}
        result['internet'] = 'inet'
        return result

    def reach(self, rules: list[dict]) -> Reach:
        """目标：在给定规则上建判定器；输入规则 list；输出 Reach。"""
        return Reach(self.zone_map(), self.firewall['id'], rules, self.tpl['policies'])

    def instantiate_rules(self) -> list[dict]:
        """目标：把模板的角色级规则实例化成本网络的文档化规则；输入无；输出规则 list（见 instantiate_template_rules）。"""
        return instantiate_template_rules(self.tpl['rules'], lambda roles: [h['id'] for h in self.hosts_of(roles)])

    def denied_pair(self, reach: Reach, target: dict, attempts: int = 40):
        """目标：找一个当前被拒绝、来自其他内部区主机到目标服务端口的访问；输入判定器、目标主机、尝试次数；输出 (源主机, 协议, 端口) 或 None。"""
        services = [(s['protocol'], int(s['port'])) for s in target['services']]
        sources = [h for h in self.hosts if h['zone'] not in ('fw', target['zone'])]
        if not services or not sources:
            return None
        for _ in range(attempts):
            source = sources[int(self.rng.integers(len(sources)))]
            proto, port = services[int(self.rng.integers(len(services)))]
            if not reach.decide(source['id'], target['id'], proto, port)[0]:
                return source, proto, port
        return None

    def add_exceptions(self, rules: list[dict]) -> list[dict]:
        """目标：按主机例外率（B2）加登记在文档里的主机级放行；输入文档化规则；输出加了例外的新规则 list。"""
        rules, exceptions = list(rules), []
        for host in self.hosts:
            if host is self.firewall or self.rng.random() >= self.config['policy']['host_exception_rate']:
                continue
            found = self.denied_pair(self.reach(rules), host)
            if found is None:
                continue
            source, proto, port = found
            rule = {'id': f'x{len(exceptions)}', 'action': 'ACCEPT', 'proto': proto, 'dport': str(port), 'origin': 'exception',
                    'src': {'zone': source['zone'], 'hosts': [source['id']]}, 'dst': {'zone': host['zone'], 'hosts': [host['id']]}}
            rules.append(rule)
            exceptions.append({'host': host['id'], 'rule': rule['id']})
        self.exceptions = exceptions
        return rules

    def inject_misconfigs(self, documented: list[dict]) -> list[dict]:
        """目标：按误配置率（B1）在实际配置里注入误配置，文档化规则不变；输入文档化规则；输出实际规则 list。

        四类：broad（端口放宽）、stale_allow（文档外的放行）、not_implemented（文档里有、实际没有）、lateral_ssh（dmz→lan 的 SSH）。
        抽中的类型对该主机不适用时，在其余适用的类型中按权重重抽；都不适用则跳过。
        """
        actual = copy.deepcopy(documented)
        weights = self.config['policy']['misconfig_type_weights']
        self.misconfigs, added = [], 0
        for host in self.hosts:
            if host is self.firewall or self.rng.random() >= self.config['policy']['misconfig_rate']:
                continue
            reach = self.reach(actual)
            options = {}
            ports = {(s['protocol'], int(s['port'])) for s in host['services']}
            broad = [r for r in actual if r['action'] == 'ACCEPT' and r.get('dport', '-') != '-'
                     and r['proto'] in ('tcp', 'udp') and r['dst']['zone'] == host['zone']
                     and (r['dst']['hosts'] is None or host['id'] in r['dst']['hosts'])
                     and any(p == r['proto'] and not reach._service(
                         {'macro': None, 'proto': r['proto'], 'ports': parse_ports(r['dport'])}, p, port)
                         for p, port in ports)]
            if broad:
                options['broad'] = broad
            stale = self.denied_pair(reach, host)
            if stale:
                options['stale_allow'] = stale
            missing = [r for r in actual if r['action'] in ('ACCEPT', 'DNAT') and r['dst'].get('hosts')
                       and host['id'] in r['dst']['hosts'] and r.get('origin') in ('template', 'exception')]
            if missing:
                options['not_implemented'] = missing
            dmz = [h for h in self.hosts if h['zone'] == 'dmz']
            if host['zone'] == 'lan' and ('tcp', 22) in ports and dmz:
                source = dmz[int(self.rng.integers(len(dmz)))]
                if not reach.decide(source['id'], host['id'], 'tcp', 22)[0]:
                    options['lateral_ssh'] = source
            if not options:
                continue
            kinds = sorted(options)
            probabilities = np.array([weights[k] for k in kinds], dtype=float)
            kind = kinds[int(self.rng.choice(len(kinds), p=probabilities / probabilities.sum()))]
            record = {'host': host['id'], 'type': kind}
            if kind == 'broad':
                base = options['broad'][int(self.rng.integers(len(options['broad'])))]
                actual.append({'id': f'm{added}', 'action': 'ACCEPT', 'proto': base['proto'], 'dport': '-',
                               'origin': 'misconfig:broad', 'src': copy.deepcopy(base['src']),
                               'dst': {'zone': host['zone'], 'hosts': [host['id']]}, 'based_on': base['id']})
                record['rule'], added = f'm{added}', added + 1
            elif kind == 'stale_allow':
                source, proto, port = options['stale_allow']
                actual.append({'id': f'm{added}', 'action': 'ACCEPT', 'proto': proto, 'dport': str(port),
                               'origin': 'misconfig:stale_allow', 'src': {'zone': source['zone'], 'hosts': [source['id']]},
                               'dst': {'zone': host['zone'], 'hosts': [host['id']]}})
                record['rule'], added = f'm{added}', added + 1
            elif kind == 'not_implemented':
                base = options['not_implemented'][int(self.rng.integers(len(options['not_implemented'])))]
                base['dst']['hosts'] = [h for h in base['dst']['hosts'] if h != host['id']]
                record['rule'] = base['id']
                if not base['dst']['hosts']:
                    actual = [r for r in actual if r is not base]
                    record['removed_rule'] = True
            else:
                source = options['lateral_ssh']
                actual.append({'id': f'm{added}', 'action': 'ACCEPT', 'proto': 'tcp', 'dport': '22',
                               'origin': 'misconfig:lateral_ssh', 'src': {'zone': 'dmz', 'hosts': [source['id']]},
                               'dst': {'zone': 'lan', 'hosts': [host['id']]}})
                record['rule'], added = f'm{added}', added + 1
            self.misconfigs.append(record)
        return actual

    # ---------------------------------------------------------- 真值表与事实
    def endpoints(self) -> list[tuple[str, str, int]]:
        """目标：列出全部服务端点（含 internet 节点的 80/443）；输入无；输出 [(主机, 协议, 端口)]。"""
        result = {(h['id'], s['protocol'], int(s['port'])) for h in self.hosts for s in h['services']}
        result |= {('internet', proto, int(port)) for proto, port in self.internet['endpoints']}
        return sorted(result)

    def build_facts(self, network_id: str, allowed: dict) -> tuple[str, dict, list, dict]:
        """目标：写出 F* 的 MulVAL 事实（不含 attackerLocated）；输入网络编号、真值表；输出 (事实文本, 来源表, 漏洞列表, 编码表)。"""
        atoms, facts = {}, {}
        catalog, vdb = self.catalog, self.ctx.vdb

        def add(predicate: str, arguments, tag: str) -> None:
            """目标：登记一条事实及其来源；输入谓词、参数、来源标签；输出 None。"""
            term = predicate + '(' + ','.join(atom(str(a), atoms) for a in arguments) + ')'
            facts.setdefault(term, tag)

        web_ports = {h['id']: {(s['protocol'], int(s['port'])) for s in h['services'] if s.get('category') == 'web'}
                     for h in self.hosts if h.get('is_web_server')}
        nfs_ports = {tuple(p) for p in self.spec['share']['nfs_ports']}
        share_servers = {e[0] for e in self.exports}
        for (src, dst, proto, port), origin in sorted(allowed.items()):
            add('hacl', [src, dst, proto, port], 'reach:' + origin)
            if proto == 'tcp' and port in (80, 443) and (dst == 'internet' or (proto, port) in web_ports.get(dst, set())):
                add('hacl', [src, dst, 'httpProtocol', 'httpPort'], 'derived:http')
            if (proto, port) in nfs_ports and dst in share_servers:
                add('hacl', [src, dst, 'nfsProtocol', 'nfsPort'], 'A5' if self.spec.get('smb_as_nfs') else 'derived:nfs')
        proxy = self.spec.get('web_proxy')
        if proxy and ((self.firewall['id'], 'internet', 'tcp', 80) in allowed):
            for host in self.hosts:
                if host is not self.firewall and (host['id'], self.firewall['id'], 'tcp', int(proxy['port'])) in allowed:
                    add('hacl', [host['id'], 'internet', 'httpProtocol', 'httpPort'], 'A8')
        for host in self.hosts:
            tag = 'A7' if host['role'] == 'database' else 'template'
            for s in host['services']:
                add('networkServiceInfo', [host['id'], s['program'], s['protocol'], int(s['port']), s['run_as']], tag)
        probability = self.config['vulnerabilities']['candidate_inclusion_probability']
        seed = self.config['vulnerabilities']['candidate_inclusion_seed']
        vulnerabilities = []
        for host in self.hosts:
            programs = [(s['program'], s['package']) for s in host['services'] if s.get('package')]
            programs += [(c['program'], c['package']) for c in host['clients']] + [(c['program'], c['package']) for c in host['local']]
            candidates = set()
            for program, package in sorted(set(programs)):
                version = host['packages'].get(package)
                for cve, _priority in vdb.matches(host['os'], package, version, self.ctx.drop):
                    candidates.add((package, cve))
                    if not selected(candidate_id(f'{network_id}/{host["id"]}', program, version, cve), probability, seed):
                        continue
                    effects = vdb.effects(cve, package, catalog)
                    if not effects:
                        continue
                    add('vulExists', [host['id'], cve, program], 'B3')
                    for range_, consequence in effects:
                        add('vulProperty', [cve, range_, consequence], 'A1' if range_ == 'remoteClient' else 'nvd')
                    vulnerabilities.append([host['id'], cve, program, package, version])
            host['vulnerability_candidates'] = len({c for _, c in candidates})
        for principal, host, account in self.accounts:
            add('hasAccount', [principal, host, account], 'template')
        for person in self.principals:
            add('inCompetent' if person['incompetent'] else 'competent', [person['id']], 'A2')
        for host in self.hosts:
            if host.get('is_web_server'):
                add('isWebServer', [host['id']], 'A3')
        for row in self.file_protection:
            add('localFileProtection', row, 'A4')
        share_tag = 'A5' if self.spec.get('smb_as_nfs') else 'template'
        for row in self.exports:
            add('nfsExportInfo', row, share_tag)
        for row in self.mounts:
            add('nfsMounted', row, share_tag)
        text = ''.join(term + '.\n' for term in sorted(facts))
        return text, facts, vulnerabilities, {k: v for k, v in atoms.items()}

    # ---------------------------------------------------------- 主流程
    def build(self, network_id: str) -> dict:
        """目标：生成一个完整网络；输入网络编号；输出 {'network', 'reachability', 'facts', 'provenance', 'summary'}。"""
        params = self.sample_parameters()
        roles = self.composition(params)
        self.build_hosts(roles, params)
        self.address_plan()
        self.build_principals(params)
        self.build_files_and_shares(params)
        documented = self.add_exceptions(self.instantiate_rules())
        actual = self.inject_misconfigs(documented)
        reach = self.reach(actual)
        firewall_ports = {(s['protocol'], int(s['port'])) for s in self.firewall['services']}
        clash = {(p, port) for p, port in firewall_ports if reach.dnat_hit('internet', p, port)}
        if clash:
            raise ValueError(f'防火墙本机服务与 DNAT 端口冲突：{sorted(clash)}（NetworkModel 会把它们判成放行）')
        endpoints = self.endpoints()
        sources = [h['id'] for h in self.hosts] + ['internet']
        allowed, reasons = reach.table(sources, endpoints)
        workstations = self.hosts_of(self.spec['workstation_roles'])
        foothold = workstations[int(self.rng.integers(len(workstations)))]['id']
        text, provenance, vulnerabilities, atoms = self.build_facts(network_id, allowed)
        for host in self.hosts:
            host.pop('order', None)
        network = {
            'id': network_id, 'family': self.config['family'], 'template': self.name, 'mode': self.mode,
            'tier': self.size if self.mode == 'tier' else None, 'size': self.size, 'index': self.index, 'split': self.split,
            'parameter_mode': self.config['parameter_mode'],
            'reference': {'testbed': self.testbed['testbed'] if self.testbed else None,
                          'collection_date': self.testbed['collection_date'] if self.testbed else None},
            'parameters': params, 'zones': self.zones, 'firewall': self.firewall['id'],
            'firewall_interfaces': self.firewall_interfaces, 'hosts': self.hosts, 'internet': self.internet,
            'principals': self.principals, 'accounts': self.accounts, 'file_protection': self.file_protection,
            'nfs_exports': self.exports, 'nfs_mounts': self.mounts, 'vulnerabilities': vulnerabilities,
            'policies': self.tpl['policies'], 'rules_documented': documented, 'rules_actual': actual,
            'exceptions': self.exceptions, 'misconfigs': self.misconfigs,
            'shorewall': render_shorewall({'hosts': self.hosts, 'internet': self.internet, 'zones': self.zones,
                                           'policies': self.tpl['policies']}, actual),
            'scenarios': {'external': 'internet', 'internal_foothold': foothold},
            'targets': [h['id'] for h in self.hosts if h['role'] == self.config['target']['role']],
            'endpoints': [list(e) for e in endpoints], 'atoms': atoms}
        reachability = [[s, d, p, port, origin] for (s, d, p, port), origin in sorted(allowed.items())]
        provenance_counts = Counter(tag for tag in provenance.values())
        summary = {'id': network_id, 'template': self.name, 'mode': self.mode, 'tier': network['tier'], 'size': self.size,
                   'index': self.index, 'split': self.split, 'n_hosts': len(self.hosts),
                   'roles': dict(Counter(h['role'] for h in self.hosts)), 'n_principals': len(self.principals),
                   'n_facts': len(provenance), 'n_hacl_raw': len(allowed), 'n_vulnerabilities': len(vulnerabilities),
                   'misconfigs': dict(Counter(m['type'] for m in self.misconfigs)), 'n_exceptions': len(self.exceptions),
                   'reasons': dict(reasons), 'provenance': dict(provenance_counts), 'targets': network['targets']}
        return {'network': network, 'reachability': reachability, 'facts': text, 'provenance': provenance, 'summary': summary}
