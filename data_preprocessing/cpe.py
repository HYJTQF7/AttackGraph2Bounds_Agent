"""离线产品/版本候选比较；CPE是匹配证据，不是攻击结论。"""
import re


def version_key(value: str) -> tuple | None:
    """目标：保守比较常见上游版本；输入 str；输出 tuple 或 None（未知格式）。"""
    match = re.fullmatch(r'(\d+(?:\.\d+)*)([a-z]?)(?:p(\d+))?', value.lower())
    if not match:
        return None
    numbers = [int(v) for v in match[1].split('.')]
    if len(numbers) > 5:
        return None
    return tuple(numbers + [0] * (5 - len(numbers))) + (match[2], int(match[3] or 0))


def cpe_matches(cve: dict, software: dict) -> tuple[str, list[dict]]:
    """目标：检查 NVD 的产品/版本边界；输入两个 dict；输出 (状态 str,匹配 CPE 列表)。"""
    found, unknown, matches = False, False, []
    def visit(node: dict, inherited_negation: bool = False) -> None:
        """目标：递归读取 CPE 逻辑树；输入节点 dict/否定 bool；输出 None，累积候选证据。"""
        nonlocal found, unknown
        negated = inherited_negation or bool(node.get('negate'))
        for item in node.get('cpeMatch', []):
            pieces = item.get('criteria', '').split(':')
            if len(pieces) < 6 or pieces[3:5] != [software['cpe_vendor'], software['cpe_product']]:
                continue
            if not item.get('vulnerable'):
                continue
            found = True
            if negated:
                unknown = True
                continue
            version = software['upstream_version']
            state = True
            if pieces[5] not in ('*', '-'):
                state = pieces[5].replace('\\', '') == version
            key = version_key(version)
            for field, op in [('versionStartIncluding', 'ge'), ('versionStartExcluding', 'gt'),
                              ('versionEndIncluding', 'le'), ('versionEndExcluding', 'lt')]:
                if field in item:
                    bound = version_key(item[field])
                    if key is None or bound is None:
                        unknown = True
                        state = False
                        break
                    state = state and {'ge': key >= bound, 'gt': key > bound,
                                       'le': key <= bound, 'lt': key < bound}[op]
            if state:
                matches.append(item)
        for child in node.get('nodes', []) + node.get('children', []):
            visit(child, negated)
    for configuration in cve.get('configurations', []):
        visit(configuration)
    if matches:
        return 'upstream_version_candidate', matches
    if unknown or not found:
        return 'unknown_version_or_cpe', []
    return 'version_outside_range', []


def has_extra_cpe_conditions(record: dict) -> bool:
    """目标：识别不能自动证实的 NVD 条件树；输入 dict；输出 bool，复杂条件留人工审核。"""
    def complex_node(node: dict) -> bool:
        """目标：递归检查 AND/否定/非漏洞平台条件；输入 dict；输出 bool。"""
        children = node.get('nodes', []) + node.get('children', [])
        matches = node.get('cpeMatch', [])
        return bool(node.get('negate') or any(not m.get('vulnerable') for m in matches)
                    or (node.get('operator') == 'AND' and len(children) + len(matches) > 1)
                    or any(complex_node(c) for c in children))
    return any(complex_node(c) for c in record.get('configurations', []))
