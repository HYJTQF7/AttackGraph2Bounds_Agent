"""Decoder 的类型/参数绑定接口；只构造候选，不执行 MulVAL、不产生真值标签。

CSV 是人可读词表，derived_fact_schema.yaml 是机器规范；每个窗口直接读取 CNS 构造候选视图。
空候选表示当前缺少可绑定证据，不能当负样本。调用者负责训练、打分和独立标签对齐。
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from pathlib import Path

import yaml

from .common import PROJECT, stable_hash


def load_binding_schema(path: Path, *, project_root: Path = PROJECT) -> dict:
    """目标：读取并核对CSV/YAML；输入YAML Path、可选项目根Path；输出dict，兼容旧绝对路径，不写文件。"""
    schema = yaml.safe_load(path.read_text(encoding='utf-8'))
    if schema.get('schema_version') != 2:
        raise ValueError('需要第2版参数绑定规范')

    def resolve_path(value: str) -> Path:
        """目标：解析规范中的文件引用；输入str；输出Path，项目相对路径须有显式path_base。"""
        source_path = Path(value)
        if source_path.is_absolute():
            return source_path
        if schema.get('path_base') != 'project_root':
            raise ValueError('相对文件引用缺少path_base: project_root')
        return project_root.resolve() / source_path

    source = resolve_path(schema['source_rules']['path'])
    if hashlib.sha256(source.read_bytes()).hexdigest() != schema['source_rules']['sha256']:
        raise ValueError('原始规则已变化，请重新生成规则头与绑定规范')
    csv_path = resolve_path(schema['csv']['path'])
    data = csv_path.read_bytes()
    if hashlib.sha256(data).hexdigest() != schema['csv']['sha256']:
        raise ValueError('规则CSV与绑定规范不属于同一版本，请重新执行derived-fact')
    with csv_path.open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != len(schema['derived_facts']):
        raise ValueError('CSV与YAML谓词数量不一致')
    for row, definition in zip(rows, schema['derived_facts']):
        if row['derived_fact'] != definition['derived_fact'] or int(row['arity']) != definition['arity']:
            raise ValueError('CSV与YAML参数顺序不一致')
        for key in schema['csv']['json_columns']:
            if json.loads(row[key]) != definition[key]:
                raise ValueError('CSV与YAML参数语义不一致：' + key)
    return schema


def _unique(rows: list[dict]) -> list[dict]:
    """目标：稳定去重视图记录；输入 list[dict]；输出按内容哈希排序的 list[dict]。"""
    keyed = {stable_hash(row): row for row in rows}
    return [keyed[key] for key in sorted(keyed)]


def build_binding_views(snapshot: dict, schema: dict) -> dict[str, list[dict]]:
    """目标：按当前CNS构造候选视图；输入完整窗口 dict、绑定规范 dict；输出视图名→记录 list 的 dict。

    服务、观测及策略按端点键联合，保留三种不同证据；文件/主体/客户端只从有来源的可选配置补充。
    config 的人工记录使用 CNS 的稳定 host_id，而不是未经映射的主机名/IP。
    """
    config = schema['config']
    bindings = snapshot.get('evidence_bindings', {})
    hosts = {h['host_id']: h for h in snapshot['hosts']
             if h.get('entity_kind') in config['allowed_host_entity_kinds']}
    result = {name: [] for name in schema['binding_views']}
    result['accounts'] = []
    result['vulnerability_service_conditions'] = []
    endpoints = {}

    def add_endpoint(host_id: str, protocol: str, port: int, evidence: dict,
                     *, service_verified: bool = False, observed: bool = False, policy: dict | None = None) -> None:
        """目标：合并同一端点的证据；输入端点str/int、证据dict、状态bool/dict；输出None，不把状态互相推断。"""
        if host_id not in hosts or not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            return
        key = (host_id, protocol, port)
        item = endpoints.setdefault(key, {'endpoint_id': 'endpoint:' + stable_hash(key), 'host_id': host_id,
                    'protocol': protocol, 'port': port, 'evidence': [], 'policy_status': [],
                    'policy_contexts': [], 'service_verified': False, 'observed': False})
        item['evidence'].append(evidence)
        item['service_verified'] |= service_verified
        item['observed'] |= observed
        if policy is not None:
            item['policy_status'].append(policy['status'])
            item['policy_contexts'].append(policy)

    # 主机和权限仅提供候选域；root/user不是已推断出的执行权限。
    for hid, host in sorted(hosts.items()):
        refs = host.get('source_refs', []) or [{'source': 'CNS.hosts', 'host_id': hid}]
        result['candidate_hosts'].append({'host_id': hid, 'source_refs': refs})
        privileges = {value: [{'source': 'config.privilege_levels', 'value': value}]
                      for value in config['privilege_levels']}
        for service in host.get('services', []):
            if config['include_service_run_as'] and service.get('verified') and service.get('run_as'):
                privileges.setdefault(service['run_as'], []).extend(service.get('source_refs', []))
            if not service.get('verified') or service.get('bind_scope') in ('loopback', 'unknown'):
                continue
            evidence = {'kind': 'verified_service', 'service_id': service['service_id'],
                        'program': service['program'], 'source_refs': service.get('source_refs', [])}
            add_endpoint(hid, service['protocol'], service['port'], evidence, service_verified=True)
            if service['program'] in config['login_programs']:
                result['login_endpoints'].append({'host_id': hid, 'protocol': service['protocol'], 'port': service['port'],
                        'service_verified': True, 'program': service['program'], 'source_refs': service.get('source_refs', [])})
        # Evidence-backed accounts enlarge the parameter domain, not the set of
        # compromised accounts. Keep Task 2 bindings aligned with the new inputs.
        for row in bindings.get('accounts', []) + bindings.get('network_services', []):
            if row.get('host_id') == hid and row.get('account') and row.get('source_refs'):
                privileges.setdefault(row['account'], []).extend(row['source_refs'])
        for row in bindings.get('network_services', []):
            if row.get('host_id') != hid:
                continue
            add_endpoint(hid, row['protocol'], row['port'],
                         {'kind': 'raw_listener', 'source_refs': row['source_refs']}, service_verified=True)
            if row['program'] in config['login_programs']:
                result['login_endpoints'].append({'host_id': hid, 'protocol': row['protocol'], 'port': row['port'],
                    'program': row['program'], 'service_verified': True, 'source_refs': row['source_refs']})
        for privilege, privilege_refs in sorted(privileges.items()):
            result['execution_candidates'].append({'host_id': hid, 'privilege': privilege,
                                                   'source_refs': refs + privilege_refs})
    for flow in snapshot['observed_flows']:
        add_endpoint(flow['dst_host_id'], flow['protocol'], flow['dst_port'],
                     {'kind': 'observed', 'flow_id': flow['flow_id'], 'source_record_ids': flow['raw_refs']}, observed=True)
    for access in snapshot['accessibility']:
        add_endpoint(access['dst_host_id'], access['protocol'], access['dst_port'],
                     {'kind': 'configuration_decision', 'accessibility_id': access['accessibility_id'], 'evidence': access['evidence']},
                     policy={'status': access['status'], 'src_host_id': access['src_host_id'],
                             'dst_host_id': access['dst_host_id'], 'basis': access['basis'],
                             'accessibility_id': access['accessibility_id']})
    for key in sorted(endpoints):
        item = endpoints[key]
        item['policy_status'] = sorted(set(item['policy_status'])) or ['unknown']
        item['evidence'] = _unique(item['evidence'])
        item['policy_contexts'] = _unique(item['policy_contexts'])
        result['candidate_endpoints'].append(item)
    for vuln in snapshot['vulnerabilities']:
        hid = vuln['host_id']
        if hid not in hosts:
            continue
        item = {k: vuln[k] for k in ('host_id', 'cve_id', 'program', 'exploit_method', 'impact_type')}
        result['vulnerability_records'].append({**item, 'source_refs': vuln['source_refs'],
                       'vuln_id': vuln['vuln_id'], 'matched_service': vuln['matched_service']})
        for service in hosts[hid]['services']:
            if service['program'] == vuln['program']:
                result['vulnerability_service_conditions'].append({**item,
                    'service_id': service['service_id'], 'protocol': service['protocol'], 'port': service['port'],
                    'run_as': service['run_as'], 'service_verified': service['verified'],
                    'source_refs': vuln['source_refs'] + service.get('source_refs', [])})
    # 原始AIT证据由公共提取器显式绑定；与人工配置一样必须有来源，不从模型预测反填。
    for row in config.get('accounts', []) + bindings.get('accounts', []):
        if row.get('source_refs') and row.get('host_id') in hosts and row.get('account') and row.get('principal_id'):
            result['accounts'].append(dict(row))
    for row in config.get('file_permissions', []) + bindings.get('file_permissions', []):
        if row.get('source_refs') and row.get('host_id') in hosts and row.get('account') and row.get('path') and row.get('access') in config['access_modes']:
            result['file_permissions'].append(dict(row))
    for row in config.get('file_access_targets', []) + result['file_permissions']:
        if row.get('source_refs') and row.get('host_id') in hosts and row.get('path') and row.get('access') in config['access_modes']:
            result['file_access_targets'].append({k: row[k] for k in ('host_id', 'access', 'path', 'source_refs')})
    for row in config.get('client_applications', []) + bindings.get('client_applications', []):
        if row.get('source_refs') and row.get('host_id') in hosts and row.get('principal_id') and row.get('program'):
            result['client_applications'].append(dict(row))
    for row in config.get('principals', []) + result['accounts'] + result['client_applications']:
        if row.get('source_refs') and row.get('principal_id'):
            result['principals'].append({'principal_id': row['principal_id'], 'source_refs': row['source_refs']})
    return {name: _unique(rows) for name, rows in result.items()}


def _bound_fields(definition: dict) -> list[str]:
    """目标：安全解析声明式字段路径；输入谓词规范 dict；输出有序字段 list[str]，不使用eval或执行YAML表达式。"""
    result = []
    for name in definition['arg_names']:
        value = definition['data_bindings'][name]
        match = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\[\]\.([A-Za-z_][A-Za-z0-9_]*)', value)
        if match is None or match[1] != definition['candidate_view']:
            raise ValueError('绑定必须指向同一已注册视图记录：' + value)
        result.append(match[2])
    return result


def validate_arguments(definition: dict, arguments: list, views: dict, schema: dict,
                       *, domain_index: set[tuple] | None = None) -> list[str]:
    """目标：核对元数/类型/域及同记录约束；输入规范dict、参数list、视图/schema dict、可选tuple集合；输出错误 list[str]。"""
    if len(arguments) != definition['arity']:
        return ['arity_mismatch']
    errors = []
    for kind, value in zip(definition['arg_types'], arguments):
        if kind == 'Port':
            valid = isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535
        else:
            valid = isinstance(value, str) and bool(value.strip())
        if kind == 'CVEID' and valid:
            valid = re.fullmatch(r'CVE-\d{4}-\d{4,}', value) is not None
        if kind == 'AccessMode' and valid:
            valid = value in schema['config']['access_modes']
        if not valid:
            errors.append('invalid_type_or_value:' + kind)
    fields = _bound_fields(definition)
    matched = tuple(arguments) in domain_index if domain_index is not None and all(isinstance(v, (str, int, float, bool, type(None))) for v in arguments) else any([row.get(key) for key in fields] == arguments for row in views[definition['candidate_view']])
    if not matched:
        errors.append('not_a_qualified_same_record_binding')
    return errors


def iter_candidate_facts(schema: dict, views: dict):
    """目标：枚举有限的合法谓词候选；输入schema dict、视图dict；输出候选dict生成器，candidate_status始终unknown，无标签和打分。"""
    for definition in schema['derived_facts']:
        fields = _bound_fields(definition)
        domain_index = {tuple(row.get(key) for key in fields) for row in views[definition['candidate_view']]}
        candidates = {}
        for row in views[definition['candidate_view']]:
            arguments = [row.get(key) for key in fields]
            errors = validate_arguments(definition, arguments, views, schema, domain_index=domain_index)
            if errors:
                raise ValueError('候选视图违反参数规范：' + str(errors))
            candidate_id = 'candidate:' + stable_hash([definition['derived_fact'], arguments])
            item = {'candidate_id': candidate_id, 'label_id': definition['label_id'],
                   'predicate': definition['derived_fact'], 'ordered_arguments': arguments,
                   'source_refs': row.get('source_refs', row.get('evidence', [])),
                   'input_policy_status': row.get('policy_status', []),
                   'service_verified': row.get('service_verified'),
                   'observed': row.get('observed'), 'candidate_status': 'unknown',
                   'grounding_status': 'ground', 'rule_body_verified': False}
            if candidate_id not in candidates:
                candidates[candidate_id] = item
            else:
                candidates[candidate_id]['source_refs'] = _unique(candidates[candidate_id]['source_refs'] + item['source_refs'])
        for key in sorted(candidates):
            yield candidates[key]


def instantiate_rule_head(rule_id: str, substitution: dict, schema: dict, views: dict) -> dict:
    """目标：从模型给出的规则上下文变量填规则头；输入rule_id str、变量→值dict、规范/视图dict；输出ground或partial候选dict。

    例如规则头 execCode(Host,root) 的第二槽固定为root，不能被模型覆盖。
    此函数只检查头部绑定；不验证规则体已成立，不替代推理引擎或监督标签。
    """
    rule = next((r for r in schema['active_rules'] if r['rule_id'] == rule_id), None)
    if rule is None:
        raise KeyError(rule_id)
    definition = next(d for d in schema['derived_facts'] if (d['derived_fact'], d['arity']) == (rule['head']['predicate'], rule['head']['arity']))
    arguments = [term['value'] if term['kind'] == 'constant' else substitution.get(term['name']) if term['kind'] == 'variable' else None
                 for term in rule['head']['arguments']]
    missing = [name for name, value in zip(definition['arg_names'], arguments) if value is None]
    errors = validate_arguments(definition, arguments, views, schema) if not missing else []
    return {'predicate': definition['derived_fact'], 'ordered_arguments': arguments, 'rule_id': rule_id,
            'candidate_status': 'unknown', 'grounding_status': 'partial' if missing else 'invalid' if errors else 'ground',
            'unbound_arguments': missing, 'binding_errors': errors, 'rule_body_verified': False}
