"""Stage 5 (derivation engine): fact set  ->  attack graph / attack conclusions.

Plain-language summary for ML readers
-------------------------------------
Given a set of facts F (reachability, vulnerabilities, services, ...), the MulVAL rules R
derive everything an attacker could achieve, e.g. `execCode(h17, root)` = "the attacker can run
code as root on host 17".  The set of derived conclusions is the least fixed point (the
"closure") closure_R(F); the derivation steps form the attack graph.

Two properties matter for the bounds in this project:
  * Deterministic: the same F always gives the same graph; R is fixed, nothing is learned here.
  * Monotone: F1 ⊆ F2  =>  closure_R(F1) ⊆ closure_R(F2).  Hence if
        F_low ⊆ T ⊆ F_up   then   G_low = closure_R(F_low) ⊆ G_true ⊆ G_up = closure_R(F_up).
    Stage 4 (calibration) only has to bound the *fact sets*; the engine carries the bound over to
    the graphs.

The engine is pluggable: anything implementing `DerivationEngine.run` can be used.  Two back ends:
  * `Closure` (default here): fast pure-Python least-model solver (a2b/derivation/fixpoint.py)
    over the 25 active MulVAL rules.  Used inside all experiment loops.
  * `a2b.derivation.mulval_xsb.infer`: the unmodified upstream MulVAL/XSB runtime.  Used for the
    ground truth in S1; S1 step 4b checks that both back ends agree on every network.

Graph drawing is not part of the engine (see a2b/visualization.py).
(Old location: S2a/lib_observe.py:Closure.)
"""
from __future__ import annotations

from typing import Protocol

from a2b.observation.observe import arguments


class DerivationEngine(Protocol):
    """Interface every derivation back end implements."""

    def run(self, network: dict, facts: set[str], scenario: str) -> dict:
        """Derive conclusions of `facts` on `network` for one attacker `scenario`.

        Returns {'terms': set of derived facts, 'compromised': sorted list of internal hosts where
        the attacker gets code execution, 'targets': {target host: whether root is reached}}.
        """
        ...


class Closure:
    """目标：在一个工作进程里复用 schema 和编译后的规则，求事实集合的最小模型（与 S1 第 4b 步口径相同）。

    Default `DerivationEngine`: Python least-model solver with the MulVAL rules compiled once per
    process.
    """

    def __init__(self) -> None:
        """目标：载入 schema、编译 25 条生效规则；输入无；输出实例。"""
        from a2b.derivation.fixpoint import compile_rules
        from a2b.derivation.mulval_inputs import load_schema
        self.schema = load_schema()
        self.rules = compile_rules(self.schema['active_rules'])
        self.derived = {(d['derived_fact'], d['arity']) for d in self.schema['derived_facts']}

    def run(self, network: dict, facts: set[str], scenario: str) -> dict:
        """目标：求一个场景的攻击图结论；输入 network、事实集合、场景名；输出 {'terms','compromised','targets'}。

        compromised 为被拿下（execCode 任意权限）的内部主机；targets 为 {数据库主机: 是否拿到 root}。
        """
        from a2b.derivation.fixpoint import least_model, model_terms, parse_facts, query_bindings
        from a2b.derivation.mulval_inputs import build_inputs
        text = ''.join(t + '.\n' for t in sorted(facts))
        input_text, query_text = build_inputs(network, text, scenario, self.schema)
        store = least_model(parse_facts(input_text), self.rules)
        terms = model_terms(store, self.derived, query_bindings(query_text))
        inside = {h['id'] for h in network['hosts']}
        compromised = sorted({arguments(t)[0] for t in terms if t.startswith('execCode(') and arguments(t)[0] in inside})
        targets = {db: f'execCode({db},root)' in terms for db in network['targets']}
        return {'terms': terms, 'compromised': compromised, 'targets': targets}
