"""Extract reusable MulVAL prerequisites from the packaged AIT evidence.

No downloads, resampling, inference or writes happen on import. Account existence
is never converted into compromise. Deployment permissions remain declarations,
and no user-competence, malicious-browsing, NFS or package-dependency facts are guessed.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re

import yaml

from .common import reference, sha256, stable_hash
from .services import config_directory, program_name


def read_accounts(document: dict, config: Path, source: dict) -> dict[str, dict]:
    """目标：读取原主机账户；输入快照dict、配置Path、来源dict；输出用户名→安全字段dict，不读取密码。"""
    accounts = {}
    for container, pointer in ((document, 'ohai_etc.passwd'),
                               (document.get('ansible_facts', {}), 'ansible_facts.ohai_etc.passwd')):
        for name, row in container.get('ohai_etc', {}).get('passwd', {}).items():
            accounts[str(name)] = {'uid': row.get('uid'), 'home': row.get('dir'),
                                  'shell': row.get('shell'),
                                  'source_refs': [{**source, 'field': pointer + '.' + str(name)}]}
    path = config / 'passwd'
    if path.is_file():
        ref = {'source': str(path), 'sha256': sha256(path)}
        for number, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
            parts = line.split(':')
            if len(parts) != 7 or not parts[2].isdigit():
                continue
            # Only name, UID, home and shell are retained; never the password column.
            accounts[parts[0]] = {'uid': int(parts[2]), 'home': parts[5], 'shell': parts[6],
                                 'source_refs': [{**ref, 'line': number}]}
    return accounts


def employee_permission_task(project: Path) -> dict | None:
    """目标：定位部署中的显式SSH文件权限；输入项目Path；输出任务及位置dict|None，不执行Ansible/Jinja。"""
    path = project / 'data/ait/raw/logs/environment/provisioning/ansible/playbooks/deploy/employees/main.yml'
    if not path.is_file():
        return None
    text = path.read_text()
    plays, tree = yaml.safe_load(text), yaml.compose(text)
    for play, play_node in zip(plays or [], tree.value if tree else []):
        if play.get('hosts') != 'employee':
            continue
        role_nodes = next((v.value for k, v in play_node.value if k.value == 'roles'), [])
        account_line = None
        for role, node in zip(play.get('roles', []), role_nodes):
            if (isinstance(role, dict) and role.get('role') == 'grog.user'
                    and role.get('vars', {}).get('user_list') == '{{ [ employee_user ] }}'):
                account_line = node.start_mark.line + 1
        task_nodes = next((v.value for k, v in play_node.value if k.value == 'tasks'), [])
        for task, node in zip(play.get('tasks', []), task_nodes):
            item = task.get('copy', {})
            if (item.get('dest') == '/home/{{ employee_user.name }}/.ssh/id_rsa'
                    and item.get('owner') == '{{ employee_user.name }}'
                    and str(item.get('mode')) == '0600'
                    and task.get('when') == 'employee.ssh_key is defined and employee.ssh_key|bool'):
                return {'source': reference(path, project), 'sha256': sha256(path),
                        'line': node.start_mark.line + 1, 'account_role_line': account_line,
                        'mode': '0600', 'task': task.get('name')}
    return None


def collect_ait_evidence(project: Path) -> dict:
    """目标：补提取有来源的账户/监听/文件声明；输入项目Path；输出可跨模型复用的bundle dict，不写文件。"""
    raw = project / 'data/ait/raw'
    bundle = {'schema_version': 1, 'accounts': [], 'network_services': [],
              'file_permissions': [], 'client_applications': [], 'sources': {},
              'unresolved': [], 'time_policy': 'initial_retrospective_configuration',
              'forbidden_inferences': ['account_exists_implies_compromised', 'samba_implies_nfs',
                                       'ordinary_flow_implies_malicious_input', 'invented_CVE_or_dependency']}
    permission = employee_permission_task(project)
    if permission:
        bundle['sources'][permission['source']] = permission['sha256']
    identities = {}
    paths = sorted((raw / 'logs/gather').glob('*/facts.json'))
    if not paths:
        raise FileNotFoundError('AIT raw host snapshots are missing')
    for path in paths:
        document = json.loads(path.read_text())
        host, facts = path.parent.name, document.get('ansible_facts', {})
        source = {'source': reference(path, project), 'sha256': sha256(path)}
        bundle['sources'][source['source']] = source['sha256']
        local = read_accounts(document, config_directory(raw, host), source)
        employee = document.get('employee', {})
        username = document.get('employee_user', {}).get('name')
        if (permission and permission['account_role_line'] is not None
                and 'employee' in document.get('group_names', [])
                and username and username == employee.get('username') and username not in local):
            # Employee machines do not contain passwd snapshots in this AIT pack.
            # Use the explicit targeted user-creation declaration, labelled as such.
            local[username] = {'basis': 'deployment_account_declaration', 'source_refs': [
                {k: permission[k] for k in ('source', 'sha256')}
                | {'line': permission['account_role_line'], 'field': 'roles.grog.user.vars.user_list'},
                {**source, 'field': 'employee_user.name'}]}
        for account in local.values():
            for ref in account['source_refs']:
                ref['source'] = reference(project / ref['source'], project)
                bundle['sources'][ref['source']] = ref['sha256']
        declared = document.get('game_users', {})
        if not declared:
            declared = document.get('employees', {})
        for key, person in sorted(declared.items()):
            name = str(person.get('username') or '')
            if not name or name not in local:
                continue
            if key in identities and identities[key] != name:
                raise ValueError('Conflicting packaged AIT identity: ' + str(key))
            identities[key] = name
            pointer = ('game_users' if document.get('game_users') else 'employees') + '.' + str(key)
            bundle['accounts'].append({'host': host, 'account': name,
                'principal_id': 'ait_identity:' + str(key),
                'basis': ('identity_and_deployment_account_declaration' if local[name].get('basis') == 'deployment_account_declaration'
                          else 'declared_identity_and_snapshot_account'),
                'source_refs': [{**source, 'field': pointer + '.username'}] + local[name]['source_refs']})
        apache_user = None
        env = config_directory(raw, host) / 'apache2/envvars'
        if env.is_file():
            text = env.read_text(errors='replace')
            match = re.search(r'^\s*export\s+APACHE_RUN_USER=([A-Za-z0-9_-]+)\s*$', text, re.M)
            if match:
                apache_user = match[1]
                apache_ref = {'source': reference(env, project), 'sha256': sha256(env),
                              'line': text[:match.start()].count('\n') + 1}
                bundle['sources'][apache_ref['source']] = apache_ref['sha256']
        for protocol in ('tcp', 'udp'):
            for index, item in enumerate(facts.get(protocol + '_listen', [])):
                try:
                    address = ipaddress.ip_address(str(item.get('address', '')))
                    port = int(item['port'])
                except (ValueError, KeyError, TypeError):
                    continue
                if address.is_loopback or not 0 <= port <= 65535:
                    continue
                process, user = str(item.get('name') or ''), str(item.get('user') or '')
                if not process or not user or user.isdecimal():
                    continue
                program = program_name(process)
                if process == 'mysqld':
                    packages = facts.get('packages', {})
                    program = 'mariadb' if any(k.startswith('mariadb-server') for k in packages) else (
                              'mysql' if any(k.startswith('mysql-server') for k in packages) else process)
                # MulVAL's last NSI argument models the service process privilege.
                # A root listener is evidence of that process, not proof of root login.
                refs = [{**source, 'field': f'ansible_facts.{protocol}_listen[{index}]'}]
                basis = 'snapshot_listener_privilege_in_original_mulval_abstraction'
                if program == 'apache':
                    if not apache_user:
                        bundle['unresolved'].append({'host': host, 'kind': 'apache_worker_identity_missing'})
                        continue
                    user, basis = apache_user, 'apache_worker_configuration'
                    refs.append(apache_ref)
                # The stock rules call an OpenVPN login endpoint vpnService.
                row = {'host': host, 'program': program,
                    'protocol': protocol, 'port': port, 'account': user, 'bind_address': str(address),
                    'basis': basis, 'source_refs': refs}
                bundle['network_services'].append(row)
                if program == 'openvpn':
                    bundle['network_services'].append({**row, 'program': 'vpnService',
                        'basis': basis + '; stock_rule_login_alias_for_openvpn'})
        if (permission and 'employee' in document.get('group_names', [])
                and str(employee.get('ssh_key', '')).lower() in ('yes', 'true', '1')
                and username in local):
            refs = [permission, {**source, 'field': 'employee.ssh_key'},
                    {**source, 'field': 'employee_user.name'}] + local[username]['source_refs']
            for access in ('read', 'write'):
                bundle['file_permissions'].append({'host': host, 'account': username, 'access': access,
                    'path': '/home/' + username + '/.ssh/id_rsa', 'mode': '0600',
                    'basis': 'packaged_deployment_declaration_not_runtime_file_stat', 'source_refs': refs})
    for name in ('accounts', 'network_services', 'file_permissions', 'client_applications'):
        rows = {stable_hash(row): row for row in bundle[name]}
        bundle[name] = [rows[key] for key in sorted(rows)]
    bundle['missing_evidence'] = {
        'accessMaliciousInput': 'No competence or malicious-browsing assumptions are synthesized.',
        'library_vulnerability_propagation': 'No package dependency facts are inferred from product names.',
        'NFS': 'SMB/CIFS shares are not exported as NFS mounts or exports.'}
    bundle['sha256'] = stable_hash(bundle)
    return bundle


def bind_ait_evidence(snapshot: dict, bundle: dict) -> dict:
    """目标：绑定原始证据到当前CNS主机ID；输入窗口/bundle dict；输出新dict，仅替换证据视图，不改原快照。"""
    names = {h['name']: h['host_id'] for h in snapshot['hosts'] if h.get('known_host') and h.get('name')}
    views = {}
    for name in ('accounts', 'network_services', 'file_permissions', 'client_applications'):
        views[name] = [{**row, 'host_id': names[row['host']]} for row in bundle[name] if row['host'] in names]
    return {**snapshot, 'evidence_bindings': views, 'raw_evidence_sha256': bundle['sha256']}
