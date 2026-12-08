"""Unit and smoke tests that need no datasets (run: python -m pytest tests -q).

They check the stage modules' contracts on toy inputs and that every experiment script imports.
End-to-end runs need the datasets listed in DATA.md.
"""
from __future__ import annotations

import importlib.util
import math
import pickle
import sys
import zlib
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from a2b.calibration.bounds import hidden_bound_sets  # noqa: E402
from a2b.calibration.crc import crc_lower, crc_upper, split_calibration, wsr_upper_bound  # noqa: E402
from a2b.calibration.thresholds import (admitted, build_grids, from_jsonable, taus_from_json, taus_json,  # noqa: E402
                                        to_jsonable, upper_tail_threshold)
from a2b.observation.observe import arguments, predicate  # noqa: E402
from a2b.verification.loop import IntervalOracle, gap_hosts, is_valid, width  # noqa: E402
from a2b.verification.policies import (frontier_rank, hosts_of, lookahead_extend, order_interval_host,  # noqa: E402
                                       order_random, order_uncertainty)


# ------------------------------------------------------------------ stage 2 helpers
def test_fact_parsing():
    assert predicate('hacl(h1,h2,tcp,22)') == 'hacl'
    assert arguments('hacl(h1,h2,tcp,22)') == ['h1', 'h2', 'tcp', '22']
    assert hosts_of('hacl(h1,h2,tcp,22)') == {'h1', 'h2'}
    assert hosts_of('vulExists(h3,cve1,sshd)') == {'h3'}


# ------------------------------------------------------------------ stage 4: thresholds, CRC, bounds
def test_thresholds_and_grids():
    s = np.linspace(0, 1, 101)
    assert upper_tail_threshold(s, 0) == math.inf and upper_tail_threshold(s, 1) == -math.inf
    assert upper_tail_threshold(s, 0.1) == pytest.approx(0.9)
    cfg = {'upper_fractions': [0, 0.5, 1], 'lower_d_fractions': [0, 1], 'lower_c_fractions': [0.5]}
    g = build_grids(cfg, {'gbdt': {'C': s, 'D': s}})['gbdt']
    assert [f for f, _ in g['upper']] == [0, 0.5, 1]
    assert [lam for lam, _, _ in g['lower']] == [0, 1, 1.5]
    assert from_jsonable(to_jsonable(-math.inf)) == -math.inf
    assert taus_from_json(taus_json({'hacl': math.inf})) == {'hacl': math.inf}
    df = pd.DataFrame({'term': ['a', 'b', 'c'], 'source': ['C', 'C', 'D']})
    assert admitted(df, np.array([0.9, 0.1, 0.9]), 'C', 0.5) == {'a'}


def test_crc_choices():
    # upper: loss non-increasing in k; choose the first k with (sum + 1)/(n + 1) <= eps
    up = np.array([[1, 1, 0, 0]] * 5 + [[1, 0, 0, 0]] * 15)
    assert crc_upper(up, 0.3) == 1 and crc_upper(up, 0.25) == 2 and crc_upper(up, 0.01) is None
    # lower: loss non-decreasing in j; choose the last j before the bound is exceeded
    low = np.array([[0, 0, 1, 1]] * 2 + [[0, 0, 0, 1]] * 18)
    assert crc_lower(low, 0.2) == 2 and crc_lower(low, 0.01) is None
    x = np.random.default_rng(0).uniform(0, 0.2, 200)
    assert x.mean() <= wsr_upper_bound(x, 0.05) <= 1
    a, b = split_calibration(list(range(10)), 0.7, 1)
    assert len(a) == 7 and sorted(a + b) == list(range(10))


def test_bound_fact_sets_scalar_and_per_class():
    facts = {'O': {'o'}, 'D': {'hacl(a,b,tcp,1)', 'vulExists(a,c,p)'}, 'C': {'hacl(a,c,tcp,1)', 'vulExists(b,c,p)'}}
    s = {'hacl(a,b,tcp,1)': 0.9, 'vulExists(a,c,p)': 0.2, 'hacl(a,c,tcp,1)': 0.6, 'vulExists(b,c,p)': 0.3}
    up, low = hidden_bound_sets(facts, s, 0.5, 0.8, 0.95)
    assert up == facts['D'] | {'hacl(a,c,tcp,1)'} and low == {'hacl(a,b,tcp,1)'}
    up, low = hidden_bound_sets(facts, s, {'hacl': 0.7}, {}, {'vulExists': 0.1})
    assert up == facts['D'] | {'vulExists(b,c,p)'}          # class without threshold: admit all for the upper bound
    assert low == {'vulExists(b,c,p)'}                        # ... and nothing for the lower bound
    assert low <= up


# ------------------------------------------------------------------ stage 5 + 7: probe loop with a toy monotone engine
class ToyEngine:
    """Monotone toy engine: a host is compromised if some fact touching it 'fires' in that scenario."""

    def run(self, network, facts, scenario):
        inside = {h['id'] for h in network['hosts']}
        comp = {x for f in facts if zlib.crc32((f + scenario).encode()) % 3 == 0 for x in arguments(f) if x in inside}
        return {'compromised': sorted(comp), 'terms': set(facts), 'targets': {}}


def toy_case(seed=0):
    rng = np.random.default_rng(seed)
    hosts = [f'h{i}' for i in range(8)]
    allf = sorted({f'hacl({a},{b},tcp,22)' for a, b in (rng.choice(hosts + ['internet'], 2, replace=False)
                                                        for _ in range(40))})
    truth = {f for f in allf if rng.random() < 0.4}
    observed = {f for f in truth if rng.random() < 0.3}
    hidden = [f for f in allf if f not in observed]
    s = {f: float(rng.random()) for f in hidden}
    up = set(hidden)                              # upper bound admits every hidden fact
    low = {f for f in hidden if f in truth and s[f] > 0.8}   # lower bound admits a few true facts
    net = {'id': 'toy', 'hosts': [{'id': h} for h in hosts], 'scenarios': ['external', 'internal']}
    return net, truth, observed, up, low, s


def test_interval_oracle_and_policies():
    net, truth, observed, up, low, s = toy_case()
    eng = ToyEngine()
    oracle = IntervalOracle(eng, net, observed, up, low, truth)
    truth_hosts = {sc: set(eng.run(net, truth, sc)['compromised']) for sc in net['scenarios']}
    first = oracle.bounds(())
    assert is_valid(first, truth_hosts)            # low ⊆ truth ⊆ up by construction + monotonicity
    verify = sorted(up - low)
    # probing every fact collapses the interval onto the truth
    assert width(oracle.bounds(verify), len(net['hosts'])) == 0
    assert is_valid(oracle.bounds(verify[:5]), truth_hosts)
    gap0 = gap_hosts(first)
    for order in (order_random(verify, np.random.default_rng(0)), order_uncertainty(verify, s),
                  order_interval_host(verify, s, gap0)):
        assert sorted(order) == verify
    inside = {h['id'] for h in net['hosts']}
    ranked = frontier_rank(verify, s, gap0, inside)
    assert sorted(ranked) == verify
    picked = lookahead_extend([], first, 4, verify, s, oracle, inside, len(net['hosts']), k=4, max_lookahead=20)
    assert len(picked) == min(4, len(verify)) and len(set(picked)) == len(picked)


# ------------------------------------------------------------------ compat: pre-v0.2 scorer pickles still load
def test_old_pickle_module_names():
    from a2b.compat import load_pickle
    from a2b.scoring.scorers import TemplateScorer
    raw = pickle.dumps(TemplateScorer(2.0), protocol=0).replace(b'a2b.scoring.scorers', b'lib_s2b')
    path = ROOT / 'tests' / '_old.pkl'
    try:
        path.write_bytes(raw)
        obj = load_pickle(path)
    finally:
        path.unlink(missing_ok=True)
    assert isinstance(obj, TemplateScorer) and obj.prior_weight == 2.0


# ------------------------------------------------------------------ smoke: every module and experiment script imports
MODULES = ['a2b.common', 'a2b.compat', 'a2b.visualization', 'a2b.generation.network', 'a2b.generation.reach',
           'a2b.generation.vuln', 'a2b.generation.netmodel', 'a2b.observation.observe', 'a2b.observation.stress',
           'a2b.scoring.features', 'a2b.scoring.scorers', 'a2b.scoring.witness', 'a2b.scoring.metrics',
           'a2b.calibration.thresholds', 'a2b.calibration.crc', 'a2b.calibration.bounds', 'a2b.derivation.engine',
           'a2b.derivation.fixpoint', 'a2b.derivation.mulval_inputs', 'a2b.derivation.mulval_xsb',
           'a2b.decision', 'a2b.verification.loop', 'a2b.verification.policies']


@pytest.mark.parametrize('name', MODULES)
def test_module_imports(name):
    importlib.import_module(name)


@pytest.mark.parametrize('path', sorted(str(p.relative_to(ROOT)) for p in (ROOT / 'experiments').glob('*/*.py')))
def test_experiment_script_imports(path, monkeypatch):
    script = ROOT / path
    monkeypatch.syspath_prepend(str(script.parent))
    spec = importlib.util.spec_from_file_location(f'_smoke_{script.stem}', script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)          # top level only defines things; main() is not run
    assert hasattr(module, 'main') or script.stem.startswith('lib_')
