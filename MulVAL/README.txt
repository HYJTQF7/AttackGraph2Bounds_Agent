MulVAL runtime and inference wrapper

upstream/            git submodule: https://github.com/risksense/mulval.git @ 07d279f (GPL-3.0-or-later).
                     Clone with --recurse-submodules or run `git submodule update --init`.
                     Upstream sources and rules are not modified.
source_info.json     Provenance and integrity record of the upstream checkout.
setup_runtime.py     Builds a local runtime in .tools/mulval-runtime/ (local XSB, build tools, analyzer
                     and native graph builder; no global env vars, no Java/XML/PDF export chain).
                     Two compatibility fixes are applied to the build copy only: a non-null pointer
                     comparison and an extern declaration for a shared lexer variable.
                     First-time setup from the repository root:
                       python -B -u MulVAL/setup_runtime.py
The MulVAL/XSB inference wrapper moved to a2b/derivation/mulval_xsb.py in v0.2 (stage 5,
derivation engine): infer, decode_trace, canonical_fact, self_test.  It is used by
experiments/S1_generation/step4_run_mulval.py and a2b/derivation/fixpoint.py; S1 step 4 first runs
the upstream three-host example as a self-test.  It can also be run directly on AIT 30-minute CNS
windows:  python -m a2b.derivation.mulval_xsb --database data/ait_gnn/cns.sqlite
(--self-test-only checks the upstream example only).
