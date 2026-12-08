"""Load pickles written before the v0.2 restructure.

Scorer pickles (`models/scorers.pkl`) store classes by module name.  Before v0.2 those modules were
the flat files lib_s2b.py / lib_bench.py / lib_observe.py; they now live in the `a2b` package.
`load_pickle` maps the old names to the new ones so existing trained scorers keep working.
"""
from __future__ import annotations

import pickle
from pathlib import Path

OLD_MODULES = {
    'lib_s2b': ('a2b.scoring.scorers', 'a2b.scoring.features', 'a2b.calibration.thresholds'),
    'lib_bench': ('a2b.scoring.witness', 'a2b.observation.stress', 'a2b.calibration.thresholds'),
    'lib_observe': ('a2b.observation.observe', 'a2b.derivation.engine'),
}


class _Unpickler(pickle.Unpickler):
    def find_class(self, module: str, name: str):
        if module in OLD_MODULES:
            import importlib
            for candidate in OLD_MODULES[module]:
                mod = importlib.import_module(candidate)
                if hasattr(mod, name):
                    return getattr(mod, name)
        return super().find_class(module, name)


def load_pickle(path: Path):
    """Unpickle `path`, translating pre-v0.2 module names (lib_s2b, lib_bench, lib_observe)."""
    with Path(path).open('rb') as stream:
        return _Unpickler(stream).load()
