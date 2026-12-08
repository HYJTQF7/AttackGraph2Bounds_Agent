"""服务端点和应用路由；区分监听进程身份与规则使用的执行身份。"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .common import reference

PROGRAMS = {'apache2': 'apache', 'httpd': 'apache',
            'mariadbd': 'mariadb', 'exim4': 'exim', 'openssh-server': 'sshd',
            'openssh': 'sshd', 'dnsmasq-base': 'dnsmasq', 'mariadb-10.1': 'mariadb', 'mysql-5.7':'mysql'}


def program_name(value: str) -> str:
    """目标：统一包/进程名称；输入str；输出str，不将库强行绑定服务。"""
    return PROGRAMS.get(value, value)


def config_directory(raw: Path, host: str) -> Path:
    """目标：兼容两种配置采集布局；输入raw Path、主机str；输出配置Path。"""
    path = raw/'logs/gather'/host/'configs'
    return path/'etc' if (path/'etc').is_dir() else path


def build_services(raw: Path, project: Path) -> tuple[list[dict], list[dict]]:
    """目标：读取真实监听并建立应用绑定；输入raw/项目Path；输出端点list、应用路由list。"""
    endpoints, snapshots = [], {}
    for path in sorted((raw/'logs/gather').glob('*/facts.json')):
        document = json.loads(path.read_text(encoding='utf-8'))
        asset, host = document.get('ansible_facts', {}), path.parent.name
        snapshots[host] = document
        config = config_directory(raw, host)
        worker, worker_ref = None, None
        env = config/'apache2/envvars'
        if env.is_file():
            match = re.search(r'^\s*export\s+APACHE_RUN_USER=([A-Za-z0-9_-]+)\s*$', env.read_text(), re.M)
            if match:
                worker, worker_ref = match[1], reference(env, project)
        apps = [str(p['name']) for p in document.get('wp_plugins', []) if p.get('activate') and p.get('name')]
        if document.get('owncloud_version'):
            apps.append('owncloud')
        for protocol in ('tcp', 'udp'):
            for number, record in enumerate(asset.get(protocol+'_listen', [])):
                address = str(record.get('address', ''))
                try:
                    parsed = ipaddress.ip_address(address)
                    scope = 'loopback' if parsed.is_loopback else ('wildcard' if parsed.is_unspecified else 'interface')
                except ValueError:
                    scope = 'unknown'
                process, listener_user = str(record.get('name', '')), str(record.get('user', ''))
                program = program_name(process)
                if process=='mysqld':
                    packages=asset.get('packages',{})
                    # mysqld可能属于MySQL或MariaDB，必须结合本机包清单。
                    if any(n.startswith('mariadb-server') for n in packages):
                        program='mariadb'
                    elif any(n.startswith('mysql-server') for n in packages):
                        program='mysql'
                # sshd/root是监听父进程，不能在官方SSH规则下直接变成root登录能力。
                execution_user = worker if program == 'apache' else (listener_user if listener_user not in ('', 'root') and program != 'sshd' else None)
                evidence = {'source': reference(path, project), 'field': f'ansible_facts.{protocol}_listen[{number}]',
                            'worker_user_config': worker_ref if program == 'apache' else None}
                row = {'host': host, 'program': program, 'process_name': process,
                       'protocol': protocol, 'port': int(record['port']), 'bind_address': address,
                       'bind_scope': scope, 'listener_process_user': listener_user,
                       'execution_user': execution_user,
                       'execution_user_basis': 'apache_worker_config' if program == 'apache' and worker else 'nonroot_listener_model_assumption',
                       'snapshot': asset.get('date_time', {}).get('iso8601', ''), 'evidence': evidence,
                       'application_binding': 'native_process'}
                if execution_user is None:
                    row['execution_user_basis'] = 'unknown_worker_or_login_identity'
                endpoints.append(row)
                if program == 'apache':
                    for application in sorted(set(apps)):
                        endpoints.append({**row, 'program': application, 'application_binding': 'declared_application_on_apache',
                                          'runtime_application_confirmed': False})
    routes = proxy_routes(raw, project, snapshots)
    return endpoints, routes


def proxy_routes(raw: Path, project: Path, snapshots: dict) -> list[dict]:
    """目标：解析实际VirtualHost/ProxyPass；输入raw/项目Path、快照dict；输出路由list，不创建hacl。"""
    servers = yaml.safe_load((raw/'logs/processing/config/servers.yaml').read_text())
    names = {}
    for host, row in servers.items():
        for name in [host, row.get('hostname', ''), *row.get('fqdns', []), *row.get('ipv4_addresses', [])]:
            if name:
                names[str(name).lower().rstrip('.')] = host
    for host, document in snapshots.items():
        asset = document.get('ansible_facts', {})
        for value in [asset.get('fqdn', ''), *asset.get('all_ipv4_addresses', [])]:
            if value:
                names[str(value).lower().rstrip('.')] = host
        for value in document.get('dns', {}).values():
            if isinstance(value, dict) and value.get('fqdn'):
                names[value['fqdn'].lower().rstrip('.')] = host
        if document.get('owncloud_fqdn'):
            names[document['owncloud_fqdn'].lower().rstrip('.')] = host
    result = []
    for host in snapshots:
        folder = config_directory(raw, host)/'apache2/sites-enabled'
        for path in sorted(folder.glob('*.conf')):
            text = path.read_text(errors='replace')
            for block in re.finditer(r'<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>', text, re.S|re.I):
                body = block[2]
                server = re.search(r'^\s*ServerName\s+(\S+)', body, re.M)
                for route in re.finditer(r'^\s*ProxyPass\s+(\S+)\s+[\"\']?(https?://[^\s\"\']+)', body, re.M):
                    target = urlsplit(route[2])
                    if not target.hostname:
                        continue
                    result.append({'frontend_host': host, 'virtual_host': server[1] if server else None,
                                   'frontend_bind': block[1], 'path_prefix': route[1], 'backend_url': route[2],
                                   'backend_host': names.get(target.hostname.lower().rstrip('.')),
                                   'backend_protocol': 'tcp', 'backend_port': target.port or (443 if target.scheme == 'https' else 80),
                                   'evidence': {'source': reference(path, project), 'line': text[:block.start(2)+route.start()].count('\n')+1},
                                   'meaning': 'application_request_forwarding_not_arbitrary_backend_network_access'})
    return result
