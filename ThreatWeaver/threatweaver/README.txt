ThreatWeaver E0 - official sample reproduction

Run from the project root:
  /home/hongyi/下载/.venv/bin/python -u experiment/run_threatweaver_e0.py

VS Code task/debug configuration: ThreatWeaver：E0官方示例
The default build task is E0. The existing CAGE2 tasks remain available by name.

Official files are stored unchanged in upstream/ and pinned to commit:
  8b51f8df93e2944096b9aef5701dad79409a3cb5
Every run checks all four SHA256 hashes before executing the sample.
To check files only:
  /home/hongyi/下载/.venv/bin/python experiment/threatweaver_upstream.py
To download missing official files:
  /home/hongyi/下载/.venv/bin/python experiment/threatweaver_upstream.py --download-missing
Modified existing files are rejected, not overwritten.

Graphviz is isolated in .tools/graphviz. The runner adds its bin directory to
its own PATH automatically. No global Conda activation is needed.
To recreate the Graphviz environment if needed, run from the project root:
  XDG_CACHE_HOME="$PWD/.cache" CONDA_PKGS_DIRS="$PWD/.cache/conda-pkgs" CONDA_REGISTER_ENVS=false /home/hongyi/下载/.miniconda/bin/conda create --prefix "$PWD/.tools/graphviz" --override-channels -c conda-forge --no-default-packages graphviz=14.1.2 -y

Each run creates logs/threatweaver_e0_<UTC timestamp>/ and
results/threatweaver_e0_<UTC timestamp>/. Earlier results are preserved.

logs: console.log, integrity.json, trace.jsonl, upstream_original/
results: summary.json, validation.json, updates.csv, facts.csv, nodes.csv,
         edges.csv, attack_graph.gml, attack_graph.graphml, attack_graph.dot,
         attack_graph.png, attack_graph.svg, attack_graph.pdf

The original main.py is executed in upstream_original/ without code changes.
Its stdout, stderr, execution status and original output files are preserved.
The E0 runner separately loads the same facts in sorted order for deterministic
inspection. Its canonical graph must match the unmodified original entrypoint.
The installed reasoning engine and official inference rules are not modified.

Upstream export naming note: MulVALGraph.to_gml() actually writes GraphML XML
with a .gml extension. Its original file is preserved under upstream_original/.
This runner additionally exports correctly named GraphML and genuine GML files.

Expected scope for this pinned example: 12 input facts (attackGoal is metadata),
7 derived facts, 8 unique derivation steps, 27 nodes and 27 edges. It verifies
code execution on pc1, pc2 and goal, file access at goal, and support through
both pc1 and pc2 branches. These checks concern this small logical example;
they are not a MulVAL equivalence test, scale benchmark or real attack execution.

Graph nodes: LEAF = input fact; OR = derived fact; AND = a rule application.
Edges are dependencies between facts and rule applications, not physical links.

updates.csv stores one row per input fact. update_seconds times only
analyzer.update(); it excludes CSV writing, progress output and graph rendering.
E0 is a functional check, not a statistically controlled performance benchmark.
