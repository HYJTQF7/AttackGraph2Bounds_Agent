"""提取有效 MulVAL 规则头，导出参数 schema 与 CNS data bindings；不运行推理。"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from pathlib import Path

import yaml

from .common import PROJECT, stable_hash


def _quoted_end(text: str, start: int) -> int:
    """目标：跳过引号内容；输入文本str、引号起点int；输出结束位置int（不含），不闭合时报错。"""
    quote, index = text[start], start + 1
    while index < len(text):
        if text[index] == '\\':
            index += 2
        elif text[index] == quote:
            if index + 1 < len(text) and text[index + 1] == quote:
                index += 2
            else:
                return index + 1
        else:
            index += 1
    raise ValueError('规则文件中有未闭合的引号')


def _mask_non_code(text: str) -> tuple[str, str]:
    """目标：排除注释和字符串中的伪规则；输入源文本str；输出保留引号文本/仅代码文本两个str。"""
    code, searchable = list(text), list(text)
    index = 0
    # 逐段跳过引号、行注释和块注释；保留换行和字符位置以报告原始行号。
    while index < len(text):
        start = index
        comment = False
        if text[index] in "'\"":
            index = _quoted_end(text, index)
        elif text.startswith('/*', index):
            comment = True
            depth, index = 1, index + 2
            while index < len(text) and depth:
                if text.startswith('/*', index):
                    depth += 1
                    index += 2
                elif text.startswith('*/', index):
                    depth -= 1
                    index += 2
                else:
                    index += 1
            if depth:
                raise ValueError('规则文件中有未闭合的块注释')
        elif text[index] == '%':
            comment = True
            end = text.find('\n', index)
            index = len(text) if end < 0 else end
        else:
            index += 1
            continue
        for position in range(start, index):
            if text[position] != '\n':
                searchable[position] = ' '
                if comment:
                    code[position] = ' '
    return ''.join(code), ''.join(searchable)


def _head_arity(text: str, opening: int) -> tuple[int, int]:
    """目标：计算头部参数数目；输入str、左括号位置int；输出(参数个数,右括号位置)，均为int。"""
    stack, commas, has_argument = ['('], 0, False
    pairs = {')': '(', ']': '[', '}': '{'}
    index = opening + 1
    # 只数最外层逗号；字符串或嵌套项内部的逗号不增加谓词参数个数。
    while index < len(text):
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char in "'\"":
            index = _quoted_end(text, index)
            has_argument = True
            continue
        if char in '([{':
            stack.append(char)
            has_argument = True
        elif char in ')]}':
            if not stack or stack[-1] != pairs[char]:
                raise ValueError('规则头中括号不匹配')
            if len(stack) == 1:
                if commas and not has_argument:
                    raise ValueError('规则头的末尾参数为空')
                return (commas + 1 if has_argument else 0), index
            stack.pop()
        elif char == ',' and len(stack) == 1:
            if not has_argument:
                raise ValueError('规则头包含空参数')
            commas += 1
            has_argument = False
        else:
            has_argument = True
        index += 1
    raise ValueError('规则头缺少右括号')


def split_arguments(text: str) -> list[str]:
    """目标：按最外层逗号切分参数/规则体；输入 str；输出 list[str]，跳过嵌套项和引号内逗号。"""
    result, stack, start, index = [], [], 0, 0
    pairs = {')': '(', ']': '[', '}': '{'}
    while index < len(text):
        char = text[index]
        if char in "'\"":
            index = _quoted_end(text, index)
            continue
        if char in '([{':
            stack.append(char)
        elif char in ')]}':
            if not stack or stack.pop() != pairs[char]:
                raise ValueError('参数括号不匹配')
        elif char == ',' and not stack:
            result.append(text[start:index].strip())
            start = index + 1
        index += 1
    if stack:
        raise ValueError('参数缺少闭括号')
    if text.strip():
        result.append(text[start:].strip())
    if any(not value for value in result):
        raise ValueError('参数为空')
    return result


def parse_term(value: str) -> dict:
    """目标：区分变量、匿名变量和常量；输入 Prolog 参数 str；输出 term dict，不执行 Prolog。"""
    if value == '_':
        return {'kind': 'anonymous', 'text': value}
    if re.fullmatch(r'[A-Z_][A-Za-z0-9_]*', value):
        return {'kind': 'variable', 'name': value, 'text': value}
    if re.fullmatch(r'[a-z][A-Za-z0-9_]*', value):
        return {'kind': 'constant', 'value': value, 'text': value}
    if re.fullmatch(r'-?\d+', value):
        return {'kind': 'constant', 'value': int(value), 'text': value}
    if re.fullmatch(r'-?\d+\.\d+', value):
        return {'kind': 'constant', 'value': float(value), 'text': value}
    if value and value[0] in "'\"" and _quoted_end(value, 0) == len(value):
        quote = value[0]
        decoded = value[1:-1].replace(quote + quote, quote)
        decoded = re.sub(r'\\([\\\'\"])', lambda m: m[1], decoded)
        return {'kind': 'constant', 'value': decoded, 'text': value}
    raise ValueError('当前绑定器仅支持平面谓词参数，请为新结构补充解析器：' + value)


def parse_literal(text: str) -> dict:
    """目标：解析一个正向谓词调用；输入 str；输出 predicate/arity/arguments dict，保留参数顺序。"""
    match = re.match(r'\s*([a-z][A-Za-z0-9_]*)\s*\(', text)
    if match is None:
        raise ValueError('当前仅支持正向谓词调用：' + text)
    arity, end = _head_arity(text, match.end() - 1)
    if text[end + 1:].strip():
        raise ValueError('谓词调用后存在未支持的表达式：' + text)
    terms = [parse_term(value) for value in split_arguments(text[match.end():end])]
    if len(terms) != arity:
        raise ValueError('解析参数数目不一致')
    return {'predicate': match[1], 'arity': arity, 'arguments': terms}


def extract_rule_records(text: str) -> list[dict]:
    """目标：保留每条有效规则的头/体及参数关系；输入源 str；输出 list[dict]，相同规则头的不同路径分别保留。"""
    code, searchable = _mask_non_code(text)
    wrapper = re.compile(r'(?m)^[ \t]*interaction_rule\s*\(')
    head = re.compile(r'\s*\(\s*([a-z][A-Za-z0-9_]*)\s*\(')
    records = []
    # 每个有效interaction_rule只取首个头部，不读取规则体或derived(...)声明。
    for match in wrapper.finditer(searchable):
        found = head.match(searchable, match.end())
        line = text.count('\n', 0, match.start()) + 1
        if found is None:
            raise ValueError(f'第{line}行的interaction_rule不是当前支持的((head :- body), description)格式')
        arity, end = _head_arity(code, found.end() - 1)
        inner_open = code.index('(', match.end(), found.end())
        _, clause_end = _head_arity(code, inner_open)
        remainder = code[end + 1:clause_end].strip()
        if remainder and not remainder.startswith(':-'):
            raise ValueError(f'第{line}行的规则头后没有找到规则体或子句结束括号')
        head_literal = parse_literal(code[inner_open + 1:end + 1].strip())
        body = [parse_literal(part) for part in split_arguments(remainder[2:].strip())] if remainder else []
        body_vars = {term['name'] for literal in body for term in literal['arguments'] if term['kind'] == 'variable'}
        unbound = [i for i, term in enumerate(head_literal['arguments'], 1)
                   if term['kind'] == 'anonymous' or term['kind'] == 'variable' and term['name'] not in body_vars]
        _, wrapper_end = _head_arity(code, match.end() - 1)
        parts = split_arguments(code[match.end():wrapper_end])
        description = parse_literal(parts[1]) if len(parts) == 2 else None
        record = {'head': head_literal, 'body': body}
        records.append({'rule_id': 'rule:' + stable_hash(record), **record,
                        'source_line': line, 'source_end_line': text.count('\n', 0, wrapper_end) + 1,
                        'description': description['arguments'][0]['value'] if description else None,
                        'head_only_positions': unbound,
                        'head_constants': {str(i): term['value'] for i, term in enumerate(head_literal['arguments'], 1) if term['kind'] == 'constant'}})
    if not records:
        raise ValueError('没有找到有效的MulVAL规则头，请检查输入文件')
    return records


def extract_rule_heads(text: str) -> list[tuple[str, int]]:
    """目标：兼容原标签接口；输入源 str；输出(谓词 str,元数 int)列表，保留不同规则的重复头。"""
    return [(rule['head']['predicate'], rule['head']['arity']) for rule in extract_rule_records(text)]


def generate_derived_fact_csv(rules_path: Path, output_path: Path, *, spec_path: Path | None = None,
                              binding_path: Path | None = None, project_root: Path = PROJECT) -> dict:
    """目标：更新CSV及绑定YAML；输入规则/输出Path、可选规范/绑定/项目Path；输出统计dict，不更新CNS或运行推理。"""
    rules_path, output_path = rules_path.resolve(), output_path.resolve()
    project_root = project_root.resolve()

    def metadata_path(path: Path) -> str:
        """目标：用项目相对路径记录来源；输入Path；输出str，项目外文件仍保留真实绝对路径。"""
        try:
            return path.relative_to(project_root).as_posix()
        except ValueError:
            return str(path)
    if rules_path == output_path or output_path.suffix.lower() != '.csv':
        raise ValueError('输出须为独立的.csv文件，不能覆盖原始规则')
    source = rules_path.read_bytes()
    text = source.decode('utf-8-sig')
    rules = extract_rule_records(text)
    heads = [(row['head']['predicate'], row['head']['arity']) for row in rules]
    # 固定按名称和元数排序；同一签名只占一行，不把root/user取值作为不同标签。
    signatures = sorted(set(heads))
    buffer = io.StringIO(newline='')
    columns = ['derived_fact', 'arity', 'arg_names', 'arg_types', 'arg_domains', 'arg_constraints', 'data_bindings']
    spec_path = (spec_path or Path(__file__).with_name('mulval_binding_spec.yaml')).resolve()
    binding_path = (binding_path or output_path.with_name(output_path.stem + '_schema.yaml')).resolve()
    if binding_path in (rules_path, output_path, spec_path) or binding_path.suffix.lower() not in ('.yaml', '.yml'):
        raise ValueError('绑定输出必须为独立的YAML，不能覆盖规则、CSV或输入规范')
    spec_source = spec_path.read_bytes()
    spec = yaml.safe_load(spec_source)
    registry = {(row['derived_fact'], row['arity']): row for row in spec['derived_facts']}
    if len(registry) != len(spec['derived_facts']):
        raise ValueError('参数规范中存在重复谓词/元数')
    rows = []
    for name, arity in signatures:
        if (name, arity) not in registry:
            raise ValueError(f'新规则头{name}/{arity}缺少参数语义；请补充{spec_path.name}，不会猜测参数含义')
        row = {key: registry[(name, arity)][key] for key in columns}
        if arity != len(row['arg_names']) or arity != len(row['arg_types']) or len(set(row['arg_names'])) != arity:
            raise ValueError('元数、参数名及参数类型不一致：' + name)
        if set(row['arg_names']) != set(row['arg_domains']) or set(row['arg_names']) != set(row['data_bindings']):
            raise ValueError('参数值域/绑定字段不完整：' + name)
        rows.append(row)
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator='\n')
    writer.writeheader()
    for row in rows:
        writer.writerow({key: json_value if key in ('derived_fact', 'arity') else json.dumps(json_value, ensure_ascii=False, separators=(',', ':'))
                         for key, json_value in row.items()})
    content = buffer.getvalue()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    declarations = re.findall(r'\bderived\s*\(\s*([a-z][A-Za-z0-9_]*)\s*\(', _mask_non_code(text)[1])
    binding = {'schema_version': 2, 'scope': 'typed candidate binding; no ground-truth labels or automatic attack conclusions',
               'path_base': 'project_root',
               'filter_semantics': spec.get('filter_semantics', 'Filter and construction strings are documentation; selection logic is implemented in build_binding_views().'),
               'source_rules': {'path': metadata_path(rules_path), 'sha256': hashlib.sha256(source).hexdigest()},
               'source_spec': {'path': metadata_path(spec_path), 'sha256': hashlib.sha256(spec_source).hexdigest()},
               'csv': {'path': metadata_path(output_path), 'sha256': hashlib.sha256(content.encode('utf-8')).hexdigest(), 'json_columns': columns[2:]},
               'config': spec['config'], 'binding_views': spec['binding_views'],
               'decoder_contract': spec['decoder_contract'], 'derived_facts': [], 'active_rules': rules,
               'declared_without_active_head': sorted(set(declarations) - {name for name, _ in signatures})}
    for index, row in enumerate(rows):
        binding['derived_facts'].append({'label_id': index, **row,
            'candidate_view': registry[(row['derived_fact'], row['arity'])]['candidate_view'],
            'meaning': registry[(row['derived_fact'], row['arity'])]['meaning'],
            'example': registry[(row['derived_fact'], row['arity'])]['example'],
            'rule_ids': [r['rule_id'] for r in rules if (r['head']['predicate'], r['head']['arity']) == (row['derived_fact'], row['arity'])]})
    # 只替换词表与机器绑定规范；不备份，不实例化192个窗口或运行任何推理。
    output_path.write_text(content, encoding='utf-8')
    binding_path.parent.mkdir(parents=True, exist_ok=True)
    binding_path.write_text(yaml.safe_dump(binding, allow_unicode=True, sort_keys=False), encoding='utf-8')
    return {'status': 'generated', 'output': str(output_path), 'label_count': len(signatures),
            'active_rules': len(heads), 'columns': columns, 'source': str(rules_path),
            'source_sha256': hashlib.sha256(source).hexdigest(),
            'csv_sha256': hashlib.sha256(content.encode('utf-8')).hexdigest(), 'binding_file': str(binding_path),
            'declared_without_active_head': binding['declared_without_active_head'],
            'rules_with_head_only_arguments': sum(bool(r['head_only_positions']) for r in rules)}
