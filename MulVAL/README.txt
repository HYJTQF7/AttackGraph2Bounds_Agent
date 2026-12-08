MulVAL 复现目录

按拓扑区间检查全候选覆盖（2026-11-12）
  新入口generate_topology_graphs.py使用全部已有漏洞候选，不执行10%抽样、不改写冻结分配。
  公共数据分区方法在data_preprocessing/topology_partitions.py。
  默认按已记录的物理拓扑/策略状态划分；当前AIT仅有一份物理配置快照。
  --topology vpn可额外按原始VPN租用会话边界划分；VPN地址租用不自动授予LAN访问权限。
  普通流量活跃度、首次观测到未知地址都不被当成物理拓扑变更。
  读取全部tcp_complete、tcp_nocomplete、udp_complete；未完成TCP按访问尝试保留。
  只有独立配置模型判定allow的关系进入hacl，观测/无响应本身不改变防火墙策略。
  默认每类目标n=10，计数为不同的完整OR事实，排除重复路径和未绑定支持节点。
  为真实统计vulExists/5推导，将全候选五元组无损拆为/3+vulProperty；
  先检查属性投影不会产生额外组合，再核对原始规则推导的/5集合完全一致。
  结果仅在data/derived_facts_check/graphml与svg中保存，不创建CSV、报告或日志副本。
  每个SVG标题列出九类数量。GraphML的derived_fact_counts_json保存详细计数；
  其中ground_answers与图中ground OR节点分别保存；原生未绑定支持节点不展开成任意新值。
  minimum_deficits_json保存距n的差额，minimum_met表示该张图是否达标。
  flow_partition_json保存原始CSV路径、摘要及闭区间行号索引，可精确重放数据分区；
  原始CSV/CNS及旧GroundTruth不改写，不为了新分区复制大份流量数据。
  dataset_union_counts_json是跨区间去重覆盖数量，不是混合不同拓扑生成的新推理图。
  final_graph_target_met单独检查最后一个真实状态的图；不足时如实报告，不自动补造前提。
  原始三主机对照、原生图语义核对、GraphML读回及SVG节点/边数检查均保留。
  超过20000节点时，SVG默认改为谓词/规则聚合概览；完整细粒度图始终保留在GraphML。
  聚合图节点/边标注原始数量，聚合路径不能代替具体攻击路径。
  --svg-view full可强制绘制完整SVG；大图使用固定起点sfdp，耗时及文件体积会明显增加。
  --resume-render可重绘已有GraphML的概览、补全导出元数据，不重复推理；保留原目标n。
  render_topology_overview.py提供流式聚合与计数核对，避免为了重画概览重新载入整个大图。
  2026-11-12全流量/全候选实测：377704行，精确重复2行，保留377702行；
  物理拓扑状态1个、VPN租用66段；生成1份完整GraphML和同名SVG概览。
  原生转换图407070节点、708164边；直接查询排除1条未证实execCode及134个依赖证明，
  正式验收图406935节点、707759边；覆盖7/9类，满足每类至少10个的类别为4/9。
  accessFile=0，accessMaliciousInput=0，canAccessFile=4，canAccessHost=9，execCode=30，
  logInService=24，netAccess=74354，principalCompromised=7，vulExists=10839。
  新主入口在原生转换后以引擎答案集合过滤trace结论；原始规则不更改。
  verify_topology_results.py可针对已有图直接重查execCode并清理未证实的依赖证明，
  不重扫流量；核验记录保存在GraphML的ground_answer_validation_json等属性中。

  VS Code终端：
  cd "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame"
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u MulVAL/generate_topology_graphs.py --min-per-type 10
  重跑追加--replace，只替换这个入口生成的SVG/GraphML；不做备份。
  --require-min可使最后一张图不足每类n个时返回退出码2，诊断图仍保留。

源码来源：https://github.com/risksense/mulval
下载日期：2026-11-05
分支：master
提交：07d279ff03ab86fc14442e56a7e5c045f47a7bbc
提交日期：2015-12-18T10:54:22-07:00
许可证：GPL-3.0-or-later，见 upstream/LICENSE。

当前入口（2026-11-11）
  setup_runtime.py：编译项目内的 XSB 5.0 和 MulVAL 原生建图程序。
  generate_groundtruth.py：读取现有 CNS，以原始 MulVAL 规则逐窗口推理，导出 GraphML/SVG。
  upstream/：原始 Git 源码与规则保持不变。
  source_info.json：首次下载时的来源与环境记录，不代表当前运行时状态。
  .tools/mulval-runtime/runtime.json：当前版本、来源摘要和构建兼容修复记录。

原始证据补全与vulExists验证（2026-11-12）
  新入口validate_ait_coverage.py：默认复用冻结10%漏洞，只运行补全前/后与漏洞重建三次推理。
  "/home/hongyi/下载/.venv/bin/python" -B -u MulVAL/validate_ait_coverage.py
  默认合并全部已有窗口做覆盖诊断，不把这个合并结果当作逐时刻训练标签。
  结果在data/ait/inference_coverage/，只有evidence_facts.jsonl、report.json、README.txt。
  重复运行使用--replace；可用--windows 0缩小范围。
  --vulnerabilities candidates检查原全候选库，不改变已冻结分配。
  使用公共data_preprocessing/ait_evidence.py；账户、监听身份和明确文件权限声明均有原始出处。
  原始规则与上游源码不修改；不添加bugHyp、猜测dependsOn或注入攻击结论来凑齐九类。
  vulExists检查重放已选记录的本地OVAL/CPE依据，再将原五元组拆为/3与vulProperty，
  用原始规则重建/5并比较完整集合；不会扫描真实部署或纳入新漏洞。
  漏洞类别、已触发生成路径、输入事实和真正推导结论分别计数。
  2026-11-12已实际运行冻结10%配置的全时段合并诊断，结果passed。
  原始来源/版本支持重放2468项通过；1134条漏洞涉及534个CVE、19台主机。
  利用方式×影响共3种：本地提权224、远程拒绝服务592、远程权限提升318。
  /3+vulProperty经原始规则重建/5共1134条，缺失0、新增0；三条生成路径实际支持1条。
  补全后主覆盖诊断触发6类谓词；vulExists单独重建验证，accessFile/accessMaliciousInput尚未触发。
  逐条核对账户30、去重服务120、文件权限4全部进入实际推理输入。
  修正了绑定视图的局部变量覆盖，以及重复证明导致的原生图数量误报。
  原生对照按同一语义去重，继续核对全部事实、不同规则实例和依赖边；不是跳过建图检查。

  generate_groundtruth.py下一次显式运行时默认--evidence raw，使用同一公共补全方法。
  --evidence none复现之前CNS-only输入；已有GroundTruth文件不会因编辑代码自动改变。
  补全读取真实监听进程权限（Apache使用worker配置），属于原始MulVAL的服务权限抽象，
  不表示实际成功登录或已验证漏洞利用。文件权限是带来源的部署声明。

VS Code 终端从项目根目录启动：
  "/home/hongyi/下载/.venv/bin/python" -B -u MulVAL/generate_groundtruth.py
结果存在时，明确重建可追加 --replace；不会创建备份。
仅检查原始三主机示例可追加 --self-test-only；不写实验结果。
只生成特定窗口可追加 --windows 0 1，内部窗口编号从0开始。

默认输入与实验口径
  输入为 data/ait_gnn/cns.sqlite，必须为 UTC、左闭右开、30分钟窗口。
  每个窗口独立推理；不累计此前窗口的观测。
  固定 attacker_0 为攻击起点，复用 data/vulnerability_facts.jsonl 的冻结10%分配。
  --reachability configured：所有配置判为allow的关系进入hacl；观测关系记录窗口证据。
  --reachability observed-allowed：仅当前窗口观测且配置判为allow的关系进入hacl。
  观测本身不被当作许可、代码执行或攻击成功。
  服务采用 CNS 中已核实且执行身份明确、非回环的记录；--evidence raw再补充原始监听及账户/文件证据。
  查询全部当前规则头的ground答案；netAccess额外以CNS候选端点进行有限grounding。
  使用原始分析器的 completeTrace2，并调用原生C++建图程序核对转换。

最终目录（只保留两类结果，不设置更深子目录）
  data/GroundTruth/graphml/window_000_20220121T000000Z_20220121T003000Z.graphml
  data/GroundTruth/svg/window_000_20220121T000000Z_20220121T003000Z.svg
  其余窗口使用相同命名方式，共192对文件。
  GraphML保存LEAF/OR/AND、逻辑依赖边、参数、规则ID、窗口时间、已使用事实的
  来源、观测flow_id、参数的CNS主机ID及数据/规则/代码摘要。
  完整输入、观测、可达性、规则和漏洞数据通过路径/摘要/窗口ID引用，不重复复制。
  边统一为“前提→AND规则实例→结论”，与原生文本输出的回溯方向相反。
  SVG画完整同一张逻辑图；橙色边框表示有当前窗口观测支持的hacl事实。
  NONE不是MulVAL谓词，不添加虚构的none图节点。
  输入.P、trace、CSV、DOT及推理日志仅存在临时目录/内存中，结束后清除。
  训练代码可以使用networkx.read_graphml读取，JSON后缀字段用json.loads解析。
  当前输出是固定输入/规则下的参考推理图，不是AIT真实攻击成功事件标注。

运行时
  .tools/mulval-runtime/保存本地XSB、编译工具及构建产物，不需要全局环境变量。
  只编译/调用分析器和原生建图程序，不使用Java/XML/PDF导出链。
  两项兼容修复仅作用于构建副本：指针非空比较、lexer共享变量extern声明。
  首次安装入口："/home/hongyi/下载/.venv/bin/python" -B -u MulVAL/setup_runtime.py
  原始三主机示例通过后才执行AIT窗口；GraphML读回与SVG节点/边数量逐窗核验。
