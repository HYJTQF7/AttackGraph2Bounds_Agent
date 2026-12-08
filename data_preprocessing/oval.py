"""离线匹配 AIT 快照与 Ubuntu OVAL；不扫描运行脚本的本机。

使用三值逻辑：True=条件满足，False=条件不满足，None=证据或实现不足。
本模块支持所提供文件的常见包版本、运行内核、发行版条件；其他条件明确记 unknown。
这是针对快照的匹配器，不冒充完整 OpenSCAP 扫描器。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from xml.etree import ElementTree as ET

from .common import local_name, sha256


@dataclass
class Verdict:
    """匹配结果：value为bool|None；evidence为list[dict]；issues为list[str]。"""
    value: bool | None
    evidence: list[dict]
    issues: list[str]


def combine(values: list[bool | None], operator: str = 'AND') -> bool | None:
    """目标：计算三值逻辑；输入list[bool|None]、AND/OR str；输出bool|None。"""
    if not values:
        return None
    if operator == 'AND':
        return False if False in values else (None if None in values else True)
    if operator == 'OR':
        return True if True in values else (None if None in values else False)
    return None


def _part_compare(left: str, right: str) -> int:
    """目标：按Debian规则比较版本片段；输入两个str；输出-1/0/1 int。"""
    def order(char: str) -> int:
        """目标：排列tilde/结尾/字母/其他字符；输入str；输出排序int。"""
        if char == '~':
            return -1
        if not char or char.isdigit():
            return 0
        return ord(char) if char.isascii() and char.isalpha() else ord(char) + 256
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            a = left[i] if i < len(left) else ''
            b = right[j] if j < len(right) else ''
            delta = order(a) - order(b)
            if delta:
                return 1 if delta > 0 else -1
            i += int(i < len(left))
            j += int(j < len(right))
        while i < len(left) and left[i] == '0':
            i += 1
        while j < len(right) and right[j] == '0':
            j += 1
        a, b = i, j
        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1
        lnum, rnum = left[a:i], right[b:j]
        if len(lnum) != len(rnum):
            return 1 if len(lnum) > len(rnum) else -1
        if lnum != rnum:
            return 1 if lnum > rnum else -1
    return 0


@lru_cache(maxsize=100000)
def debian_compare(left: str, right: str) -> int:
    """目标：保留epoch、Ubuntu修订号和回移补丁；输入两个完整版本str；输出比较int。"""
    def split(value: str) -> tuple[int, str, str]:
        """目标：拆分epoch/upstream/revision；输入str；输出tuple[int,str,str]。"""
        epoch = 0
        if ':' in value:
            prefix, value = value.split(':', 1)
            epoch = int(prefix)
        upstream, separator, revision = value.rpartition('-')
        return epoch, upstream if separator else value, revision if separator else '0'
    le, lu, lr = split(left)
    re_, ru, rr = split(right)
    if le != re_:
        return 1 if le > re_ else -1
    return _part_compare(lu, ru) or _part_compare(lr, rr)


def compare(actual: str, wanted: str, operation: str, version: bool = False) -> bool | None:
    """目标：执行受支持的OVAL比较；输入实际值/要求/操作str和版本bool；输出bool|None。"""
    if operation == 'pattern match':
        try:
            return bool(re.search(wanted, actual))
        except re.error:
            return None
    try:
        delta = debian_compare(actual, wanted) if version else ((actual > wanted) - (actual < wanted))
    except ValueError:
        return None
    return {'equals': delta == 0, 'not equal': delta != 0, 'less than': delta < 0,
            'less than or equal': delta <= 0, 'greater than': delta > 0,
            'greater than or equal': delta >= 0}.get(operation)


def input_documents(source: Path) -> tuple[list[Path], list[dict]]:
    """目标：使用用户已解压的XML，不复制或重复解压；输入目录Path；输出路径和摘要列表。"""
    paths, manifest = [], []
    for kind in ('cve', 'usn'):
        name = f'com.ubuntu.bionic.{kind}.oval.xml'
        path = source / name
        if not path.is_file():
            raise FileNotFoundError(f'缺少已解压文件：{path}')
        paths.append(path)
        manifest.append({'kind': kind, 'xml': str(path), 'xml_sha256': sha256(path), 'public_date_filter': False})
    return paths, manifest


class OvalDocument:
    """保存一份OVAL的定义/测试/对象/状态/变量索引；输入XML Path。"""
    def __init__(self, path: Path):
        """目标：建立只读索引；输入Path；输出初始化后的OvalDocument。"""
        self.path = path
        root = ET.parse(path).getroot()
        if local_name(root.tag) != 'oval_definitions':
            raise ValueError(f'不是OVAL definitions文档：{path}')
        self.sections = {local_name(x.tag): {e.get('id'): e for e in x if e.get('id')} for x in root}
        self.definitions = self.sections.get('definitions', {})

    def metadata(self, definition) -> dict:
        """目标：读取单一定义的CVE/USN及描述；输入XML Element；输出dict。"""
        result = {'cves': [], 'usns': [], 'description': '', 'title': '', 'vectors': {}}
        for e in definition.iter():
            name = local_name(e.tag)
            if name == 'reference':
                if e.get('source') == 'CVE': result['cves'].append(e.get('ref_id'))
                if e.get('source') == 'USN': result['usns'].append(e.get('ref_id'))
            elif name in ('description', 'title'):
                result[name] = ''.join(e.itertext())
            elif name == 'cve' and e.text:
                result['vectors'][e.text.strip()] = e.get('cvss_vector', '')
        result['cves'] = sorted(set(result['cves']))
        result['usns'] = sorted(set(result['usns']))
        return result


class HostEvaluator:
    """只使用一台AIT主机的已安装包、运行内核与配置，求值一份OVAL。"""
    def __init__(self, document: OvalDocument, asset: dict):
        """目标：绑定文档和主机快照；输入OvalDocument、dict；输出求值器实例。"""
        self.document, self.asset = document, asset
        self.cache = {}
        self.visiting = set()

    def variable(self, identifier: str) -> list[str] | None:
        """目标：求值常量或运行内核变量；输入变量ID str；输出list[str]|None。"""
        node = self.document.sections.get('variables', {}).get(identifier)
        if node is None: return None
        if local_name(node.tag) == 'constant_variable':
            return [e.text or '' for e in node if local_name(e.tag) == 'value']
        # 只识别实际文件中定义的kernel EVR表达式，不猜测其他local_variable。
        text = ET.tostring(node, encoding='unicode')
        if 'os_release' in text and 'kernel version' in node.get('comment', ''):
            match = re.match(r'^([\d.]+-\d+)', self.asset.get('kernel', ''))
            return ['0:' + match[1]] if match else None
        return None

    def definition(self, identifier: str) -> Verdict:
        """目标：递归求值定义并缓存；输入定义ID str；输出Verdict。"""
        if identifier in self.cache: return self.cache[identifier]
        if identifier in self.visiting: return Verdict(None, [], ['recursive_definition'])
        definition = self.document.definitions.get(identifier)
        if definition is None: return Verdict(None, [], ['missing_definition:' + identifier])
        self.visiting.add(identifier)
        criteria = next((e for e in definition if local_name(e.tag) == 'criteria'), None)
        result = self.criteria(criteria) if criteria is not None else Verdict(None, [], ['missing_criteria'])
        self.visiting.remove(identifier)
        self.cache[identifier] = result
        return result

    def criteria(self, node) -> Verdict:
        """目标：保留AND/OR/否定及定义引用；输入Element；输出含成立分支证据的Verdict。"""
        kind = local_name(node.tag)
        if kind == 'criterion': result = self.test(node.get('test_ref', ''))
        elif kind == 'extend_definition': result = self.definition(node.get('definition_ref', ''))
        elif kind == 'criteria':
            children = [self.criteria(e) for e in node]
            op = node.get('operator', 'AND')
            value = combine([x.value for x in children], op)
            relevant = [x for x in children if x.value is True] if op == 'OR' else children
            result = Verdict(value, [w for x in relevant for w in x.evidence], [w for x in children for w in x.issues])
        else: result = Verdict(None, [], ['unsupported_criteria:' + kind])
        if node.get('negate', 'false') == 'true':
            return Verdict(None if result.value is None else not result.value, [], result.issues)
        return result

    def test(self, identifier: str) -> Verdict:
        """目标：求值包、发行版、内核测试；输入测试ID str；输出Verdict，未知不当作成立。"""
        key = 'test:' + identifier
        if key in self.cache: return self.cache[key]
        node = self.document.sections.get('tests', {}).get(identifier)
        if node is None: return Verdict(None, [], ['missing_test:' + identifier])
        obj_ref = next((e.get('object_ref') for e in node if local_name(e.tag) == 'object'), '')
        obj = self.document.sections.get('objects', {}).get(obj_ref)
        states = [self.document.sections.get('states', {}).get(e.get('state_ref'))
                  for e in node if local_name(e.tag) == 'state']
        if obj is None or any(s is None for s in states):
            return Verdict(None, [], ['missing_object_or_state:' + identifier])
        kind = local_name(node.tag)
        items = []
        if kind == 'dpkginfo_test':
            field = next((x for x in obj if local_name(x.tag) == 'name'), None)
            if field is None: return Verdict(None, [], ['missing_package_object'])
            names = self.variable(field.get('var_ref')) if field.get('var_ref') else [field.text or '']
            if names is None: return Verdict(None, [], ['unknown_package_variable'])
            for name in names:
                for package in self.asset['packages'].get(name, []):
                    items.append({'name': name, 'evr': package.get('version', ''),
                                  'arch': package.get('arch', ''), 'evidence_kind': 'installed_package'})
        elif kind == 'family_test': items = [{'family': 'unix'}]
        elif kind == 'uname_test':
            if not self.asset.get('kernel'): return Verdict(None, [], ['missing_running_kernel'])
            items = [{'os_release': self.asset['kernel']}]
        elif kind == 'variable_test':
            var = next((e.text for e in obj if local_name(e.tag) == 'var_ref'), None)
            values = self.variable(var) if var else None
            if values is None: return Verdict(None, [], ['unknown_test_variable'])
            items = [{'value': v} for v in values]
        elif kind == 'textfilecontent54_test':
            filepath = next((x.text for x in obj if local_name(x.tag) == 'filepath'), '')
            if filepath == '/etc/lsb-release':
                items = [{'subexpression': self.asset['release']}]
            else:
                return Verdict(None, [], ['not_evaluated_snapshot_textfile:' + str(filepath)])
        else:
            return Verdict(None, [], ['unsupported_test:' + kind])
        existence = node.get('check_existence', 'at_least_one_exists')
        if existence == 'none_exist':
            result = Verdict(not items, [], [])
        elif not items:
            result = Verdict(False, [], [])
        elif existence == 'only_one_exists' and len(items) != 1:
            result = Verdict(False, [], [])
        else:
            decisions, evidence = [], []
            for item in items:
                state_results = []
                for state in states:
                    values = [compare(str(item.get(local_name(f.tag), '')), f.text or '',
                                      f.get('operation', 'equals'), f.get('datatype') == 'debian_evr_string')
                              if local_name(f.tag) in item else None for f in state]
                    state_results.append(combine(values, state.get('operator', 'AND')))
                passed = combine(state_results, node.get('state_operator', 'AND')) if states else True
                decisions.append(passed)
                if passed is True and kind == 'dpkginfo_test':
                    source_match = re.search(r"The '([^']+)' package binaries", obj.get('comment', ''))
                    evidence.append({**item, 'test': identifier, 'object': obj_ref,
                                     'source_package': source_match[1] if source_match else item['name'],
                                     'states': [s.get('id') for s in states],
                                     'version_conditions': [{'operation': f.get('operation', 'equals'), 'value': f.text}
                                                            for s in states for f in s]})
                elif passed is True and kind in ('uname_test', 'variable_test'):
                    evidence.append({'name':'linux', 'evr':self.asset['kernel'], 'source_package':'linux',
                                     'test':identifier, 'object':obj_ref, 'basis':'observed_running_kernel',
                                     'comparison_item':item, 'states':[s.get('id') for s in states]})
            check = node.get('check', 'all')
            if check == 'at least one': value = combine(decisions, 'OR')
            elif check == 'all': value = combine(decisions, 'AND')
            elif check == 'none satisfy':
                aggregate = combine(decisions, 'OR')
                value = None if aggregate is None else not aggregate
                evidence = []
            elif check == 'only one': value = None if None in decisions else decisions.count(True) == 1
            else: value = None
            result = Verdict(value, evidence, [] if value is not None else ['unknown_state_or_check:' + identifier])
        self.cache[key] = result
        return result
