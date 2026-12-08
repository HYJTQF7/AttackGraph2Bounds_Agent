import json
import shutil
from pathlib import Path

import networkx as nx

from experiment.run_threatweaver_e0 import canonical_graph
from experiment.threatweaver_upstream import EXPECTED_FILES, verify_files


PROJECT = Path(__file__).resolve().parents[1]


def copy_official_case(destination):
    destination.mkdir()
    for name in [*EXPECTED_FILES, "manifest.json"]:
        shutil.copy2(PROJECT / "baselines/threatweaver/upstream" / name, destination / name)


def test_official_file_checks_detect_modified_input(tmp_path):
    destination = tmp_path / "case"
    copy_official_case(destination)
    assert verify_files(destination)["passed"]
    path = destination / "3H1G.P"
    path.write_bytes(path.read_bytes() + b"\nattackerLocated(extra).\n")
    report = verify_files(destination)
    assert not report["passed"]
    failed = [item["file"] for item in report["files"] if not item["passed"]]
    assert failed == ["3H1G.P"]


def test_official_file_checks_detect_missing_rule_file(tmp_path):
    destination = tmp_path / "case"
    copy_official_case(destination)
    (destination / "interaction.yaml").unlink()
    assert not verify_files(destination)["passed"]


def test_official_file_checks_detect_wrong_repository_commit(tmp_path):
    destination = tmp_path / "case"
    copy_official_case(destination)
    path = destination / "manifest.json"
    record = json.loads(path.read_text())
    record["commit"] = "wrong-commit"
    path.write_text(json.dumps(record))
    assert not verify_files(destination)["passed"]


def example_graph():
    graph = nx.DiGraph()
    graph.add_node("a", dtype="LEAF", fact="attackerLocated(a)")
    graph.add_node("b", dtype="LEAF", fact="hacl(a,pc1,tcp,80)")
    graph.add_node("r", dtype="AND", fact="direct network access")
    graph.add_node("c", dtype="OR", fact="netAccess(pc1,tcp,80)")
    graph.add_edges_from([("a", "r"), ("b", "r"), ("r", "c")])
    return graph


def test_graph_comparison_ignores_generated_node_ids():
    original = example_graph()
    renamed = nx.relabel_nodes(original, {"a": "42", "b": "10", "r": "99", "c": "7"})
    assert canonical_graph(original) == canonical_graph(renamed)


def test_graph_comparison_detects_missing_rule_condition():
    original = example_graph()
    incomplete = original.copy()
    incomplete.remove_edge("b", "r")
    assert canonical_graph(original) != canonical_graph(incomplete)
