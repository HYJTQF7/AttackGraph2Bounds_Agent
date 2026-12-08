AIT_Graph_Check：10台主机，2/4/8窗口，逐窗累计攻击图

只生成代码后，由你在VS Code终端启动。安装源码命令不执行实验，不拷贝实验结果。
本目录独立于AIT_reproduce和AIT_time1。默认结果保存在：
  /home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_Graph_Check/results/<运行时间>/

首次安装新源码（当前会话无法直接写桌面项目目录）：
  "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/Documents/Codex/2026-10-05/new-chat/AIT_Graph_Check/Ait_graph_check.py" --install-only

在VS Code终端启动实验：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_Graph_Check/Ait_graph_check.py" --window-counts 2 4 8 --source-run "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_reproduce/results/20261021T112617_426448Z"

默认主机（共10台）
  attacker_0, webserver, cloud_share, intranet_server, internal_share,
  vpn, inet-dns, inet-firewall, internal_employee_0, monitoring
第一项为原实验攻击起点。可用 --hosts 后接10个真实主机名替换整个列表。
只保留这10台主机的主机事实和两端均属于它们的通信，不把外部IP算入第11台主机。
保留所选主机已有的全部匹配漏洞，不每台只取一条，不加入10%随机分配。
漏洞可能仍为自动语义映射假设；这里不重新匹配、扫描或确认漏洞可利用性。

窗口定义（默认 --window-policy graph-events）
  同一份冻结输入分别划分为2、4、8个窗口，共生成14张图。
  所有方案覆盖同一动态时间范围，时间顺序不变，初始Facts完全相同。
  先按真实时间预扫描官方引擎，记录实际新增唯一推导的不同时间点，再按变化时间点数量分组。
  每组含至少一个变化时间点，窗口时长不相等，不是固定1小时；同一时间戳的输入不会拆到两窗。
  若真实变化时间点少于指定窗口数，直接报出不足，不补造Facts、不篡改时间、不强行拆规则推导。
  这是离线、图变化驱动的增量展示，用于逐步查看攻击图，不可当作固定周期/在线性能实验。
  单个输入可能一次触发很多推导，保证每窗有变化不等于每窗新增节点数相同。
  可用 --window-policy equal-time 保留原来的等时长对照：
  从动态Facts最早时间至最晚时间加1微秒近似等分，允许空窗口和有新输入但无图变化的窗口。
  静态配置、攻击起点、CVE放共同初始快照，只加载一次；动态Facts按真实首次时间进入窗口。
  快照/CVE是离线回顾性假设，不声称它们在当时已知。重复日志不反复创建同一Facts。
  每张图是截至当前窗结束的累计推理图；引擎在窗口间不重置。
  equal-time模式的空增量窗口仍保存累计图；graph-events模式运行时逐窗检查实际图增长。
  不伪造filesWithAccess/illegalLogIn等缺证据的输入，不强行把10台主机全部连成攻击路径。
  10台是输入子集范围，实际参与图推理的主机见每窗snapshot.json的visible_hosts。

颜色与可读性
  第一窗是初始图，不使用新增颜色。
  后续每窗：绿色节点=相对上一窗新增；红色边=相对上一窗新增。
  紫色节点=已有事实的类型发生变化；已有/初始节点统一灰色，参考论文示例。
  新增颜色只保留一窗，不累计保留。按语义稳定编号比较，不按引擎计数或图形位置比较。
  GraphML内置yEd标签、矩形LEAF/椭圆AND/菱形OR、坐标和颜色，无需再次映射属性。
  节点文字仅为“编号::事实文本”或“编号::完整规则说明”，不显示NEW、LEAF、AND/OR等头部前缀。
  and写在事实到规则的边上，or写在规则到结论的边上，参考提供的图2。
  NEW原意为比上一窗新增；LEAF原意为输入前提，不是漏洞状态或主机类型。
  dtype/change属性仍在GraphML数据中，CVE假设仍在selected_facts/summary中，简化文字不改变推理。
  显示编号在所有窗口/分窗方案间一致，只用于定位，不代表攻击顺序；默认布局方向TB（从上向下）。
  图片上方不绘制标题和颜色说明；这些说明保留在本文件及GraphML元数据中。
  绿色指新进入推理图的节点，不一定是本窗首次采集的输入；早先Facts可能到本窗才被规则利用。
  各窗布局可能移动，位置移动不代表事实改变；应看颜色和snapshot.json。
  PNG是尺寸受限的总览，完整标签用SVG或yEd放大查看。

必要输出
  hosts.json                  10台主机及其基础/漏洞事实覆盖
  selected_facts.jsonl         共享输入及来源；CVE引用原文件和行号，不复制原始数据库
  initial_facts.P             三种分窗方案共用的初始输入，只保存一份
  atom_mapping.json           事实中的编码与原始主机、用户、CVE编号对应关系
  graph_change_events.json    图变化时间点及触发输入（仅graph-events模式），供核对分窗依据
  windows_02/window_01/       2窗方案的第1张累计图
  windows_02/window_02/       2窗方案的第2张累计图
  windows_04/window_01..04/   4窗方案各窗口
  windows_08/window_01..08/   8窗方案各窗口
  每个窗口中包含：attack_graph.graphml、attack_graph.svg、attack_graph.png、
                  delta_facts.P、snapshot.json。
  每个方案有summary.json，整个运行也有summary.json，记录最终一致性检查。

代码及检查范围
  Ait_graph_check.py  读取冻结输入、主机过滤、分窗、官方引擎增量推理、逐窗保存及最终对照。
  graph_view.py       语义稳定编号、相邻差异、颜色、Graphviz及yEd导出、GraphML读回。
  test_graph_check.py 分窗边界、语义编号、颜色只保留一窗、已有节点间新增边等回归检查。
  每窗检查图和官方推导记录相符、LEAF有输入来源、边类型有效、图无异常删除及GraphML读回一致。
  完整重算仅执行一次，三种方案的最终状态都与它比较已知Facts、推导和语义图。
  不声称每个中间窗口都做了完整重算，也不是独立MulVAL验证或论文性能复现。

可选：仅由你手动运行检查代码（不启动AIT实验）：
  "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_Graph_Check/test_graph_check.py"

更新已有源码并仅重绘原有图（由你在终端执行）
  "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/Documents/Codex/2026-10-05/new-chat/AIT_Graph_Check/Ait_graph_check.py" --install-only --update-code
  "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_Graph_Check/Ait_graph_check.py" --redraw-only
  第一条仅更新本模块四个源码/说明文件，不触碰结果目录。
  第二条默认读取最近一个已有图的结果目录，在原窗口目录更新GraphML/SVG/PNG。
  可以追加 --results-run "/完整的既有结果目录" 指定某次结果；不会重读AIT/CVE或重新推理。
  不复制或备份旧图，不创建新的实验结果集；render_update.json记录本次展示代码和更新时间。
  仅重绘只能改外观，不能改变已有窗口的时间边界或新增分布。
  改用graph-events分窗必须重新从终端启动实验，保存到新的结果子目录，与旧等时长运行区分。
