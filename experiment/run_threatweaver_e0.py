"""复现并验证 ThreatWeaver E0 官方小型逻辑攻击图示例。

流程：校验官方文件 → 在副本上运行作者入口 → 逐条输入事实 → 导出攻击图并验证。
使用作者规则和推理引擎；不训练模型，不运行 CybORG，也不从 CybORG 观测自动提取事实。
输出保存在项目 logs/ 和 results/ 的 threatweaver_e0 时间戳目录中。
E0 通过仅说明这个固定案例正常，不代表 MulVAL 等价、大规模性能或完整论文复现。"""

# E0 复现作者的小型逻辑攻击图示例，不是模型训练，也不运行 CybORG。
# 流程：校验官方文件 → 执行原始入口 → 逐条输入事实 → 导出并验证攻击图。
# 事实、规则和生成结果都需要核对，仅能导入包还不足以完成 E0 验收。

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import textwrap
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from time import perf_counter

import graphviz
import networkx as nx
import yaml
from threat_weaver import analyze, data, graph
from tqdm import tqdm

# 支持直接运行本文件，以及 python -m experiment.run_threatweaver_e0。
# COMMIT 和 EXPECTED_FILES 固定作者示例的提交版本与文件哈希。
if __package__:
    from .threatweaver_upstream import COMMIT, EXPECTED_FILES, verify_files
else:
    from threatweaver_upstream import COMMIT, EXPECTED_FILES, verify_files

# 针对官方 3H1G.P 人工核对的 7 条预期结论，不是任意网络的通用答案。
# 包括 3 条网络可达、3 条代码执行和 1 条文件访问事实。
# a 是攻击者起点；pc1、pc2 是中间主机；goal 是目标主机。
# 此集合只用于运行后的验证，不会作为输入事实交给推理引擎。
EXPECTED_DERIVED = {
    "netAccess(pc1,tcp,80)", "netAccess(pc2,tcp,80)", "netAccess(goal,tcp,80)",
    "execCode(pc1,serviceaccount)", "execCode(pc2,serviceaccount)",
    "execCode(goal,serviceaccount)", r"accessFile(goal,read,'C:\Program Files')",
}


def write_json(path, record):
    # 保存可读的 JSON，保留中文，并拒绝 NaN 等非标准数值。
    """保存 E0 的配置、校验报告或运行摘要。

    输入：path (pathlib.Path) 文件路径；record (dict 等 JSON 兼容数据)。
    返回：None；输出 UTF-8 JSON 文件。此版本不转换 numpy 等特殊对象。"""
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
                    encoding="utf-8")


def literal(predicate, arguments):
    # 把谓词与参数还原成事实字符串，例如 hacl(a,pc1,tcp,80)。
    """把结构化事实转换成便于阅读和比较的字符串。

    输入：predicate (str) 谓词名；arguments (tuple[str, ...]) 参数字符串元组。
    返回：str，例如 hacl(a,pc1,tcp,80)。这里只拼接文本，不执行推理或判断事实真伪。"""
    return f"{predicate}({','.join(arguments)})"


def trace_key(trace):
    # 使用作者入口的去重方式，保留原始推理规则。
    # trace 是 [前提事实列表, 规则说明, 结论事实列表]。
    # 同一条推理可能再次触发；去重可避免重复插入规则节点。
    """生成推理记录的去重键，保持与作者入口相同的处理方式。

    输入：trace (list)，固定为 [前提列表 list[str], 规则说明 str, 结论列表 list[str]]。
    返回：str，由前提、规则和结论拼接；它不是密码学哈希。
    目的：同一记录再次出现时不重复插入规则节点；不同规则应用仍可支持同一结论。"""
    return ",".join(trace[0]) + "-" + trace[1] + "->" + ",".join(trace[2])


def canonical_graph(network):
    """用节点内容和依赖关系生成可比较的图表示。

    输入：network (networkx.DiGraph)，节点须含 dtype、fact 属性，类型为 LEAF、OR 或 AND。
    返回：dict；nodes 为 list[str]，edges 为 list[list[str]]，均经过排序。
    逻辑：遍历节点生成身份；AND 使用规则说明和前后事实，再遍历边转换端点身份。
    目的：避免自动生成的节点编号影响 E0 比较；这是本案例的比较方式，不是通用图同构算法。"""
    # 节点编号可能随输入顺序变化，因此用事实内容及规则的前提和结论比较图。
    # 同名规则在不同主机上应用时，仍会被识别为不同的规则实例。
    identities = {}
    # 为每个节点生成基于内容的身份，避免依赖自动编号。
    for node, attributes in network.nodes(data=True):
        if attributes["dtype"] == "AND":
            sources = sorted(network.nodes[parent]["fact"] for parent in network.predecessors(node))
            targets = sorted(network.nodes[child]["fact"] for child in network.successors(node))
            identities[node] = json.dumps(["rule", attributes["fact"], sources, targets], ensure_ascii=False)
        else:
            identities[node] = json.dumps(["fact", attributes["dtype"], attributes["fact"]], ensure_ascii=False)
    return {"nodes": sorted(identities.values()),
            "edges": sorted([identities[source], identities[target]]
                            for source, target in network.edges())}


def configure_graphviz(project):
    # 优先找到项目内的 dot；只调整当前进程及其子进程的 PATH，不改全局配置。
    """找到 Graphviz dot，并记录其位置和版本。

    输入：project (pathlib.Path) 项目根目录。
    返回：dict[str, str]，包含 executable 与 version。
    副作用：优先把项目 .tools/graphviz/bin 加入当前进程 PATH，并调用 dot -V。
    注意：Python graphviz 包负责接口，dot 是实际绘图程序；缺少 dot 时抛出 RuntimeError。"""
    candidate = project / ".tools/graphviz/bin/dot"
    if candidate.is_file():
        os.environ["PATH"] = str(candidate.parent) + os.pathsep + os.environ.get("PATH", "")
    dot = shutil.which("dot")
    if dot is None:
        raise RuntimeError("Graphviz dot is missing; see baselines/threatweaver/README.txt")
    # 默认把缓存放在项目中，已有的用户缓存设置则继续保留。
    os.environ.setdefault("XDG_CACHE_HOME", str(project / ".cache"))
    response = subprocess.run([dot, "-V"], capture_output=True, text=True, check=True)
    return {"executable": dot, "version": (response.stdout + response.stderr).strip()}


def run_original(upstream, log_directory):
    # 在日志目录中的副本上运行未经修改的作者入口，保留原始输出作为对照。
    # 运行结果不会混进保存官方文件的 upstream 目录。
    """在日志目录的副本上执行未经修改的官方 main.py，取得对照图。

    输入：upstream、log_directory (pathlib.Path) 官方文件目录和本次日志目录。
    返回：tuple[networkx.DiGraph, dict]，依次为原始图和执行报告。
    逻辑：循环复制四个官方文件，再以同一 Python 解释器启动子进程，最多等待 60 秒。
    输出：upstream_original/ 中的原始图、PDF、stdout.log、stderr.log 和 execution.json。
    注意：作者名为 .gml 的文件实际是 GraphML XML；此函数按 GraphML 读取。"""
    probe = log_directory / "upstream_original"
    probe.mkdir()
    for name in EXPECTED_FILES:
        shutil.copy2(upstream / name, probe / name)
    # 作者加载器用集合保存事实，固定哈希种子可稳定原入口的集合迭代顺序。
    environment = dict(os.environ, PYTHONHASHSEED="0", PYTHONIOENCODING="utf-8",
                       PYTHONDONTWRITEBYTECODE="1")
    started = perf_counter()
    # sys.executable 保证使用相同 Python 环境；-u 关闭输出缓冲。
    # 标准输出和报错分别保存，便于失败时定位问题。
    process = subprocess.run([sys.executable, "-u", str(probe / "main.py")],
                             cwd=probe, env=environment, capture_output=True,
                             text=True, timeout=60)
    (probe / "stdout.log").write_text(process.stdout, encoding="utf-8")
    (probe / "stderr.log").write_text(process.stderr, encoding="utf-8")
    report = {"return_code": process.returncode, "elapsed_seconds": perf_counter() - started,
              "working_directory": str(probe), "graph_output_format": "GraphML XML named ThreatWeaver.gml"}
    write_json(probe / "execution.json", report)
    if process.returncode:
        raise RuntimeError(f"Original main.py failed; see {probe / 'stderr.log'}")
    # 作者的 .gml 文件实际是 GraphML XML，必须按实际格式读取。
    original_graph = nx.read_graphml(probe / "ThreatWeaver.gml")
    if not (probe / "ThreatWeaver.pdf").read_bytes().startswith(b"%PDF"):
        raise ValueError("Original PDF output is invalid")
    return original_graph, report


def export_visual(network, result_directory):
    # LEAF 矩形表示输入事实；OR 菱形表示推导事实；AND 椭圆表示规则应用实例。
    # 图的边是逻辑依赖，不是物理网络连接。此函数仅绘图，不参与事实推理。
    """把已有逻辑图导出为 DOT、PNG、SVG 和 PDF。

    输入：network (networkx.DiGraph) 含 dtype、fact 节点属性的图；result_directory (pathlib.Path)。
    返回：None；输出 attack_graph.dot/png/svg/pdf，不修改推理结论。
    逻辑：先遍历节点设置形状和标签，再遍历边建立依赖，最后按三种图像格式导出。
    图意：LEAF 是输入事实，OR 是推导事实，AND 是规则应用；边是逻辑依赖，不是物理网络连接。"""
    styles = {"LEAF": ("box", "#EFF2F5"), "OR": ("diamond", "#FFF0CC"),
              "AND": ("ellipse", "#DCECF8")}
    drawing = graphviz.Digraph(
        graph_attr={"rankdir": "TB", "bgcolor": "white", "pad": "0.25",
                    "label": "ThreatWeaver E0 - official 3H1G.P logical derivation graph",
                    "labelloc": "t", "fontsize": "18"},
        node_attr={"fontname": "DejaVu Sans", "fontsize": "10"},
        edge_attr={"fontname": "DejaVu Sans", "fontsize": "9"})
    # 为每个逻辑节点设置形状、颜色和显示标签。
    for node, attributes in network.nodes(data=True):
        shape, color = styles[attributes["dtype"]]
        # 仅在图像中为长标签换行，不改变保存的事实内容。
        display = textwrap.fill(attributes["fact"], width=38,
                                break_long_words=False, break_on_hyphens=False)
        # 转义保留路径中的反斜杠，避免被 Graphviz 当成控制字符。
        drawing.node(str(node), label=graphviz.escape(f"{node}\n{display}"), shape=shape,
                     style="filled", fillcolor=color)
    for source, target in network.edges():
        destination_type = network.nodes[target]["dtype"]
        drawing.edge(str(source), str(target), label="and" if destination_type == "AND" else "or")
    (result_directory / "attack_graph.dot").write_text(drawing.source, encoding="utf-8")
    # 同一张图输出三种格式，不是重复进行推理。
    for format_name in ["png", "svg", "pdf"]:
        (result_directory / f"attack_graph.{format_name}").write_bytes(drawing.pipe(format=format_name))


def validate_case(analyzer, viewer, input_facts, traces, original_graph, result_directory):
    # 最终已知事实包括输入和推导事实；集合差提取真正新增的结论。
    """核对 E0 预期结论、作者原始图及导出文件。

    输入：analyzer (LogicalAGAnalyzer)、viewer (MulVALGraph) 为已完成推理的引擎与图对象。
          input_facts (list[tuple[str, tuple[str, ...]]]) 输入事实；traces (list[list]) 去重后的推理记录。
          original_graph (networkx.DiGraph) 作者对照图；result_directory (pathlib.Path) 导出目录。
    返回：dict；passed (bool)、checks (dict[str, bool])、预期/实际/缺失/多余结论 (list[str])、图摘要 (str)。
    逻辑：已知事实减去输入事实得到推导结论；循环检查 pc1、pc2 两条分支，并重读导出图进行比较。
    范围：12 条输入、7 条结论、27 节点、27 边和 13 项检查仅适用于固定官方 E0 案例。"""
    all_facts = {literal(predicate, arguments) for predicate, arguments in analyzer.id2prop.values()}
    original_literals = {literal(predicate, arguments) for predicate, arguments in input_facts}
    derived = all_facts - original_literals
    branches = []
    # 分别核对 pc1、pc2 两个分支支持访问 goal 的推理前提和结论。
    for host in ["pc1", "pc2"]:
        conditions = {f"execCode({host},serviceaccount)", f"hacl({host},goal,tcp,80)"}
        branches.append(any(trace[1] == "multi-hop access" and set(trace[0]) == conditions
                            and trace[2] == ["netAccess(goal,tcp,80)"] for trace in traces))
    # 重新读取导出的图，检查节点、边和类型是否在保存过程中丢失。
    exported_gml = nx.read_gml(result_directory / "attack_graph.gml")
    exported_graphml = nx.read_graphml(result_directory / "attack_graph.graphml")
    canonical = canonical_graph(viewer.graph)
    # 12 条输入、27 个节点和 27 条边只适用于这个固定版本的小案例。
    # 图还包含规则实例，所以 27 个节点不表示 27 台主机。
    checks = {
        "input_fact_count_is_12": len(input_facts) == 12,
        "graph_is_nonempty": viewer.graph.number_of_nodes() > 0 and viewer.graph.number_of_edges() > 0,
        "expected_derived_facts_exact": derived == EXPECTED_DERIVED,
        "goal_execCode_derived": "execCode(goal,serviceaccount)" in derived,
        "goal_file_access_derived": r"accessFile(goal,read,'C:\Program Files')" in derived,
        "both_pc1_and_pc2_support_goal_access": all(branches),
        "expected_node_count_is_27": viewer.graph.number_of_nodes() == 27,
        "expected_edge_count_is_27": viewer.graph.number_of_edges() == 27,
        "matches_original_entrypoint_graph": canonical == canonical_graph(original_graph),
        "gml_roundtrip_preserves_graph": canonical == canonical_graph(exported_gml),
        "graphml_roundtrip_preserves_graph": canonical == canonical_graph(exported_graphml),
        "pdf_signature_valid": (result_directory / "attack_graph.pdf").read_bytes().startswith(b"%PDF"),
        "png_signature_valid": (result_directory / "attack_graph.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"),
    }
    return {"passed": all(checks.values()), "checks": checks,
            "expected_derived_facts": sorted(EXPECTED_DERIVED), "actual_derived_facts": sorted(derived),
            "missing_derived_facts": sorted(EXPECTED_DERIVED - derived),
            "unexpected_derived_facts": sorted(derived - EXPECTED_DERIVED),
            "canonical_graph_sha256": hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()}


def main():
    # 主函数组织四个阶段，并记录结果、实时进度和失败状态。
    """组织 E0 四阶段流程，显示事实进度并保存结果。

    输入：无函数参数；从命令行读取 --project-root (路径) 与 --no-progress (开关)。
    返回：正常结束为 None；验证失败或用户中断会保存状态并继续抛出异常。
    输出：逐事实更新、事实/节点/边清单、推理日志、图像、validation.json 和 summary.json。
    逻辑：外层逐条输入事实；内层遍历 update 返回的记录，用 set 去重后插入图、写日志。
    后续遍历最终事实/节点/边是导出清单；finally 保存最终状态并关闭日志。
    计时：inference_seconds 只累计 analyzer.update，total_elapsed_seconds 包含整个流程。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--no-progress", action="store_true")
    args = parser.parse_args()
    # 默认按脚本位置定位项目，减少终端当前目录不同引起的路径问题。
    project = args.project_root.resolve()
    upstream = project / "baselines/threatweaver/upstream"
    # 每次运行创建独立的 UTC 编号目录，仍写入原项目的 logs/results。
    run_id = "threatweaver_e0_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%fZ")
    logs = project / "logs" / run_id
    results = project / "results" / run_id
    logs.mkdir(parents=True, exist_ok=False)
    results.mkdir(parents=True, exist_ok=False)
    # 摘要保存软件版本与来源；先标记 running，全部验证通过后才标记 passed。
    summary = {"experiment": "E0", "run_id": run_id, "status": "running",
               "repository_commit": COMMIT, "python_executable": sys.executable,
               "python_version": sys.version.split()[0],
               "packages": {name: version(name) for name in ["threat-weaver", "networkx", "PyYAML", "graphviz", "tqdm"]},
               "log_directory": str(logs), "result_directory": str(results),
               "reasoning_engine_modified": False,
               "fact_order": "Sorted literal order; official entrypoint checked separately with PYTHONHASHSEED=0",
               "export_note": "Official to_gml writes GraphML XML; genuine GML and GraphML are exported separately."}
    write_json(results / "summary.json", summary)
    console = (logs / "console.log").open("w", encoding="utf-8")

    def log(message):
        # 同时保留终端日志和 console.log，并避免破坏 tqdm 的实时进度条。
        """同时更新终端和 E0 日志的内部辅助函数。

        输入：message (str) 信息；console 来自外层 main 已打开的 TextIO 文件。
        返回：None；显示一行并写入 console.log。它是嵌套函数，只在 main 内使用。"""
        tqdm.write(message, file=sys.stdout)
        console.write(message + "\n")
        console.flush()

    started = perf_counter()
    try:
        log(f"E0 results: {results}")
        log("[1/4] Verify the four immutable official files")
        # 阶段 1：检查官方四个文件的哈希和提交版本；缺失或被修改则停止。
        integrity = verify_files(upstream)
        write_json(logs / "integrity.json", integrity)
        if not integrity["passed"]:
            raise ValueError("Official files missing or modified; run experiment/threatweaver_upstream.py --download-missing")
        if version("threat-weaver") != "1.0.0":
            raise ValueError("This E0 runner requires threat-weaver==1.0.0")
        summary["graphviz"] = configure_graphviz(project)
        log("[2/4] Execute the original main.py without changing its files")
        # 阶段 2：执行作者入口，取得用于比较的原始图输出。
        original_graph, original_report = run_original(upstream, logs)
        summary["original_entrypoint"] = original_report
        log("[3/4] Replay the official facts and record each inference update")
        # 阶段 3：按作者的事实加载器、规则和推理引擎逐条重放事实。
        # 加载器跳过 attackGoal 元数据；它不是普通推理输入事实。
        rules = yaml.safe_load((upstream / "interaction.yaml").read_text(encoding="utf-8"))
        # 排序便于重复检查，最后仍要与原始入口的图结果比较。
        input_facts = sorted(data.MulVALInputLoader(str(upstream / "3H1G.P")).next_fact(),
                             key=lambda item: literal(*item))
        # analyzer 负责推理；viewer 负责将推理记录组织成逻辑图。
        analyzer = analyze.LogicalAGAnalyzer(yaml_path=str(upstream / "interaction.yaml"))
        viewer = graph.MulVALGraph(name="ThreatWeaver E0")
        traces, unique = [], set()
        total_inference = 0.0
        # updates.csv 每行是一条输入事实及其触发的更新。
        # known_fact_count 包括输入与推导事实，不等于图节点数。
        # emitted_traces 是原始返回记录数，unique_traces_added 是去重后的新增数。
        # graph_nodes/graph_edges 是累计图规模；两个时间字段均以秒计。
        fields = ["fact_index", "predicate", "arguments_json", "input_fact", "known_fact_count",
                  "emitted_traces", "unique_traces_added", "graph_nodes", "graph_edges",
                  "update_seconds", "cumulative_inference_seconds"]
        with ((results / "updates.csv").open("w", newline="", encoding="utf-8") as updates,
              (logs / "trace.jsonl").open("w", encoding="utf-8") as trace_stream,
              tqdm(total=len(input_facts), desc="E0 facts", unit="fact", file=sys.stdout,
                   dynamic_ncols=True, mininterval=0, miniters=1,
                   bar_format="{desc} {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt}{postfix}",
                   disable=args.no_progress or not sys.stdout.isatty()) as progress):
            writer = csv.DictWriter(updates, fieldnames=fields)
            writer.writeheader()
            # 每次只输入一条事实，观察它如何触发新增推理。
            for index, (predicate, arguments) in enumerate(input_facts, 1):
                # 只计时 analyzer.update()，图插入、写文件和进度刷新在计时区间外。
                inference_started = perf_counter()
                emitted = analyzer.update(predicate, arguments)
                duration = perf_counter() - inference_started
                total_inference += duration
                added = 0
                # 一条事实可能触发多条记录；逐条去重并保存推理依据。
                for trace in emitted:
                    key = trace_key(trace)
                    if key not in unique:
                        # 多条规则应用可支持同一结论，推理记录数与不同事实数并不相同。
                        viewer.insert(trace)
                        unique.add(key)
                        traces.append(trace)
                        added += 1
                        # 保存“前提 → 规则 → 结论”，用于解释攻击图的生成依据。
                        trace_stream.write(json.dumps({"index": len(traces), "conditions": trace[0],
                                                       "rule": trace[1], "conclusions": trace[2]},
                                                      ensure_ascii=False) + "\n")
                # 及时写入，运行中断后仍能保留已完成的推理记录。
                trace_stream.flush()
                writer.writerow({"fact_index": index, "predicate": predicate,
                                 "arguments_json": json.dumps(arguments, ensure_ascii=False),
                                 "input_fact": literal(predicate, arguments),
                                 "known_fact_count": len(analyzer.id2prop), "emitted_traces": len(emitted),
                                 "unique_traces_added": added, "graph_nodes": viewer.graph.number_of_nodes(),
                                 "graph_edges": viewer.graph.number_of_edges(), "update_seconds": duration,
                                 "cumulative_inference_seconds": total_inference})
                updates.flush()
                progress.set_postfix(nodes=viewer.graph.number_of_nodes(), edges=viewer.graph.number_of_edges(), refresh=False)
                progress.update(1)
                log(f"Fact {index:02d}/{len(input_facts)}: {predicate} | "
                    f"new derivations={added} | inference={duration * 1000:.3f}ms")
        # facts.csv 的 is_input 区分输入事实和推导事实。
        # fact_id 是内部编号，不能直接作为跨运行的语义比较依据。
        input_set = set(input_facts)
        with (results / "facts.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["fact_id", "predicate", "arguments_json", "literal", "is_input"])
            for fact_id, (predicate, arguments) in sorted(analyzer.id2prop.items()):
                writer.writerow([fact_id, predicate, json.dumps(arguments, ensure_ascii=False),
                                 literal(predicate, arguments), (predicate, arguments) in input_set])
        # nodes.csv 保存节点类型和内容；edges.csv 保存有向逻辑依赖边。
        with (results / "nodes.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["node_id", "node_type", "fact_or_rule"])
            writer.writerows((node, attributes["dtype"], attributes["fact"])
                             for node, attributes in viewer.graph.nodes(data=True))
        with (results / "edges.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["source", "target"])
            writer.writerows(viewer.graph.edges())
        # 分别保存格式正确的 GML/GraphML；绘图在推理完成之后进行。
        nx.write_gml(viewer.graph, results / "attack_graph.gml")
        nx.write_graphml(viewer.graph, results / "attack_graph.graphml")
        export_visual(viewer.graph, results)
        log("[4/4] Check expected derivations, original output and graph round trips")
        # 阶段 4：验证人工预期、原始图对照与导出文件。
        # E0 只覆盖这个官方小例子，尚未验证 MulVAL 等价性或大规模性能。
        validation = validate_case(analyzer, viewer, input_facts, traces, original_graph, results)
        write_json(results / "validation.json", validation)
        if not validation["passed"]:
            failed = [name for name, passed in validation["checks"].items() if not passed]
            raise ValueError(f"E0 validation failed: {failed}")
        # 全部验收项通过后，才记录 passed 状态与最终统计。
        summary.update({"status": "passed", "input_fact_count": len(input_facts),
                        "declared_rule_count": len(rules["interaction"]),
                        "known_fact_count": len(analyzer.id2prop),
                        "derived_fact_count": len(validation["actual_derived_facts"]),
                        "unique_derivation_count": len(traces),
                        "node_count": viewer.graph.number_of_nodes(),
                        "edge_count": viewer.graph.number_of_edges(),
                        "node_types": dict(Counter(attributes["dtype"] for _, attributes in viewer.graph.nodes(data=True))),
                        "inference_seconds": total_inference, "validation_passed": True,
                        "canonical_graph_sha256": validation["canonical_graph_sha256"]})
        log(f"E0 PASSED: inputs={len(input_facts)}, derived={summary['derived_fact_count']}, "
            f"nodes={summary['node_count']}, edges={summary['edge_count']}")
        log(f"Open graph in VS Code: {results / 'attack_graph.png'}")
    except BaseException as error:
        # 区分用户中断和程序错误，避免未完成的运行被误标为成功。
        summary.update({"status": "interrupted" if isinstance(error, KeyboardInterrupt) else "failed",
                        "error": f"{type(error).__name__}: {error}", "validation_passed": False})
        log(f"E0 {summary['status']}: {summary['error']}")
        raise
    finally:
        # 成功、失败或中断都保存最终状态，并关闭日志。
        # total_elapsed_seconds 包括整个流程；inference_seconds 只累计推理调用。
        summary["total_elapsed_seconds"] = perf_counter() - started
        write_json(results / "summary.json", summary)
        console.close()


if __name__ == "__main__":
    main()
