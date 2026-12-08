"""Stage 5 (derivation engine), Python back end: least model of the MulVAL rules R.

Semi-naive bottom-up evaluation of the 25 active MulVAL Horn rules (no negation, so the least
model is unique and monotone in the input facts).  Faster than XSB and complete; S1 uses it as
the reference M(F*) and a2b/derivation/engine.py wraps it for all experiment loops.
(Old path: S1/lib_fixpoint.py.)

MulVAL 规则的独立最小模型计算：不经 XSB，用自底向上的半朴素迭代，求 25 条生效规则在一个场景的事实上推出的全部结论。

用途：核对并补全第 4 步 MulVAL 的结果。XSB 5.0.0 的表格化求值对这组规则不完整，而且与调用顺序有关（见 step4b_check_fixpoint.py），
所以 S1 的 M(F*) 取这里算出的最小模型；XSB 的原生攻击图照常保存，用于最短攻击步数和规则实例数。
规则取自 schema 的 active_rules，即项目解析器直接读 MulVAL/upstream/kb/interaction_rules.P 得到的规则，不用 XSB 翻译后的版本。
advances(X, Y) 恒真，与 mulval_xsb.infer 加载的 advances_notrim.P 相同。
这些规则都是不含否定、不含 cut 的 Horn 子句，最小模型唯一；正确的表格化求值应得到同一组结论。
规则头里没在规则体出现的变量（accessMaliciousInput 的软件参数）记为通配，比较时按查询里的 gt_client 展开，与 S1 的查询一致。
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from a2b.derivation.mulval_xsb import canonical_fact

FACT_LINE = re.compile(r'^([a-zA-Z][A-Za-z0-9_]*)\((.*)\)\.$')
WILD = None


def parse_facts(text: str) -> list[tuple[tuple[str, int], tuple]]:
    """目标：读入平面事实；输入 .P 文本（每行一个 pred(a,b,...). 形式的事实，参数是原子或数字）；输出 [((谓词, 元数), 参数元组)]。

    非此形式的行（查询规则、注释）不在这里出现；遇到时报错，避免悄悄漏读。
    """
    facts = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('%'):
            continue
        match = FACT_LINE.match(line)
        if match is None or '(' in match.group(2) or "'" in line:
            raise ValueError('不是平面事实：' + line[:120])
        args = tuple(a.strip() for a in match.group(2).split(','))
        facts.append(((match.group(1), len(args)), args))
    return facts


def compile_rules(active_rules: list[dict]) -> list[tuple]:
    """目标：把 schema 的规则转成内部形式；输入 active_rules；输出 [(头谓词键, 头参数, [(体谓词键, 体参数)])]。

    参数表示：变量为 ('v', 名字)，常量为 ('c', 值的字符串)；匿名变量各自换成不重复的变量名。
    """
    compiled = []
    for index, rule in enumerate(active_rules):
        fresh = 0

        def term(arg: dict):
            nonlocal fresh
            if arg['kind'] == 'constant':
                return ('c', str(arg['value']))
            if arg['kind'] == 'anonymous' or arg.get('name', '_') == '_':
                fresh += 1
                return ('v', f'_anon{index}_{fresh}')
            return ('v', arg['name'])

        head = rule['head']
        body = [((b['predicate'], b['arity']), tuple(term(a) for a in b['arguments'])) for b in rule['body']]
        compiled.append(((head['predicate'], head['arity']), tuple(term(a) for a in head['arguments']), body))
    return compiled


class FactStore:
    """目标：按谓词保存事实并按需建索引；通配参数（None）的事实单独存放，任何查找都会带上它们。"""

    def __init__(self) -> None:
        self.facts: dict[tuple[str, int], set] = defaultdict(set)
        self._index: dict[tuple[str, int], dict] = defaultdict(dict)

    def add(self, pred: tuple[str, int], tup: tuple) -> bool:
        """目标：加入一条事实；输入谓词键、参数元组；输出是否为新事实。"""
        if tup in self.facts[pred]:
            return False
        self.facts[pred].add(tup)
        for positions, table in self._index[pred].items():
            key = tuple(tup[p] for p in positions)
            table.setdefault('*' if WILD in key else key, []).append(tup)
        return True

    def lookup(self, pred: tuple[str, int], positions: tuple, key: tuple):
        """目标：取出在给定位置取给定值（或为通配）的事实；输入谓词键、位置元组、值元组；输出可迭代的事实。"""
        if not positions:
            return list(self.facts.get(pred, ()))
        table = self._index[pred].get(positions)
        if table is None:
            table = {}
            for tup in self.facts.get(pred, ()):
                k = tuple(tup[p] for p in positions)
                table.setdefault('*' if WILD in k else k, []).append(tup)
            self._index[pred][positions] = table
        return table.get(key, []) + table.get('*', [])


def _match(args: tuple, tup: tuple, env: dict) -> dict | None:
    """目标：把规则体的一个原子和一条事实合一；输入参数、事实、当前绑定；输出新绑定或 None。"""
    new = None
    for (kind, value), fact_value in zip(args, tup):
        if kind == 'c':
            if fact_value is not WILD and fact_value != value:
                return None
            continue
        bound = (new or env).get(value, WILD)
        if bound is WILD:
            if fact_value is not WILD:
                if new is None:
                    new = dict(env)
                new[value] = fact_value
        elif fact_value is not WILD and fact_value != bound:
            return None
    return new if new is not None else env


def _solve(body: list, k: int, env: dict, sources: list):
    """目标：按顺序逐个满足规则体原子；输入规则体、位置、绑定、每个位置使用的事实库；输出所有满足的绑定。"""
    if k == len(body):
        yield env
        return
    pred, args = body[k]
    positions, key = [], []
    for p, (kind, value) in enumerate(args):
        v = value if kind == 'c' else env.get(value, WILD)
        if v is not WILD:
            positions.append(p)
            key.append(v)
    for tup in sources[k].lookup(pred, tuple(positions), tuple(key)):
        bound = _match(args, tup, env)
        if bound is not None:
            yield from _solve(body, k + 1, bound, sources)


def least_model(facts: list, rules: list) -> FactStore:
    """目标：求最小模型；输入事实列表、compile_rules 的结果；输出包含原始事实和全部推出事实的 FactStore。

    半朴素迭代：第一轮对所有规则做完整连接；之后每一轮只计算至少用到一条上一轮新事实的规则实例，直到没有新事实。
    """
    store = FactStore()
    for pred, tup in facts:
        store.add(pred, tup)
    store.add(('advances', 2), (WILD, WILD))
    heads = {head for head, _, _ in rules}

    def fire(rule, sources, out):
        head, head_args, body = rule
        for env in _solve(body, 0, {}, sources):
            out.append((head, tuple(value if kind == 'c' else env.get(value, WILD) for kind, value in head_args)))

    pending = []
    for rule in rules:
        fire(rule, [store] * len(rule[2]), pending)
    while True:
        delta = FactStore()
        for pred, tup in pending:
            if store.add(pred, tup):
                delta.add(pred, tup)
        if not any(delta.facts.values()):
            return store
        pending = []
        for rule in rules:
            for i, (pred, _) in enumerate(rule[2]):
                if pred in heads and delta.facts.get(pred):
                    sources = [store] * len(rule[2])
                    sources[i] = delta
                    fire(rule, sources, pending)


QUERY_BINDINGS = {'gt_endpoint': ('netAccess', 3), 'gt_client': ('accessMaliciousInput', 3)}


def query_bindings(query_text: str) -> dict[tuple[str, int], set[tuple]]:
    """目标：读出查询里绑定参数用的事实；输入 queries.P 文本；输出 {派生谓词键: 参数元组集合}（gt_endpoint → netAccess，gt_client → accessMaliciousInput）。"""
    bindings = {pred: set() for pred in QUERY_BINDINGS.values()}
    for line in query_text.splitlines():
        match = FACT_LINE.match(line.strip())
        if match and match.group(1) in QUERY_BINDINGS:
            bindings[QUERY_BINDINGS[match.group(1)]].add(tuple(a.strip() for a in match.group(2).split(',')))
    return bindings


def model_terms(store: FactStore, derived: set, bindings: dict) -> set[str]:
    """目标：取出与 S1 查询口径一致的结论；输入最小模型、派生谓词键集合、query_bindings 的结果；输出规范化的事实字符串集合。

    口径与 XSB 查询相同：派生谓词的全部 ground 结论；含通配的结论按查询绑定展开，
    即 netAccess 按 gt_endpoint（攻击者所在主机的 netAccess(H, _, _)），accessMaliciousInput 按 gt_client；
    其余含通配的结论不计，因为 XSB 查询也只收 ground 答案。
    """
    terms = set()
    for pred in derived:
        for tup in store.facts.get(pred, ()):
            if WILD not in tup:
                terms.add(canonical_fact(f"{pred[0]}({','.join(tup)})"))
                continue
            for bound in bindings.get(pred, ()):
                if all(t is WILD or t == b for t, b in zip(tup, bound)):
                    terms.add(canonical_fact(f"{pred[0]}({','.join(bound)})"))
    return terms


def reconcile(record: dict, model: set[str], network: dict) -> dict:
    """目标：把一次推理的结果和最小模型对照，并在没有多出结论时改用最小模型作为 M(F*)；输入第 4 步的记录、最小模型、network；输出对照统计。

    record['answers'] 原为 XSB findall 答案与攻击图结论的并集；改写后为最小模型，XSB 漏掉的结论另存在 fixpoint_only_answers，
    并据此重算被拿下的主机和目标。XSB 推出、最小模型里却没有的结论（union_extra）不应出现；出现时不改写，留给报告。
    最短攻击步数仍取自 XSB 的攻击图。重复调用结果不变。
    """
    from a2b.derivation.mulval_inputs import fact_parts
    previous = set(record.get('fixpoint_only_answers', []))
    union = set(record['answers']) - previous
    findall = union - set(record.get('trace_only_answers', []))
    missing, extra = sorted(model - union), sorted(union - model)
    stats = {'n_model': len(model), 'n_union': len(union), 'findall_missing': len(model - findall),
             'union_missing': len(missing), 'union_extra': len(extra),
             'union_missing_by_predicate': dict(Counter(t.split('(')[0] for t in missing)),
             'union_missing_examples': missing[:5], 'union_extra_examples': extra[:5]}
    if extra:
        record['answers_source'] = 'xsb_union'
        return stats
    answers = sorted(model)
    record['answers'] = answers
    record['fixpoint_only_answers'] = missing
    record['answers_source'] = 'least_model'
    record['compromised_hosts'] = sorted({fact_parts(a)[1][0] for a in answers if a.startswith('execCode(')})
    record['targets'] = {db: f'execCode({db},root)' in model for db in network['targets']}
    record['target_reached'] = any(record['targets'].values())
    return stats
