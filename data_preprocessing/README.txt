公共数据前处理

拓扑驱动的NetFlow分区（2026-11-12）
topology_partitions.py核查已有配置状态、系统日志与VPN绑定，完整读取三份NetFlow源CSV。
物理拓扑默认只按有证据的结构/规则变化切分，流量变化不等于拓扑变化。
scan_partitioned_flows返回按流开始时间划分的左闭右开区间观测，以及每条原始行的分区归属。
完整来源行号索引和摘要嵌入MulVAL新入口生成的GraphML，不另存CSV或改写原30分钟CNS。
在读取GraphML后，可用以下方法重放任意一个新分区的原始数据：
  partition = json.loads(graph.graph['flow_partition_json'])
  rows = iter_partition_rows(project_path, partition)
iter_partition_rows(project: Path, partition: dict)返回(源文件str, 原行号int, 原记录dict)生成器，
先核对源文件SHA256，再按行号读取；不同时间区间不混用数据。
单元检查覆盖拓扑变更的精确边界、非拓扑更新不切分、VPN会话的左闭右开边界与来源重放。

原始AIT证据补全（2026-11-12）
ait_evidence.py从现有gather中的facts.json/passwd及配套员工部署任务提取账户绑定、
服务进程身份和明确的0600文件权限声明。每项保留原文件、字段/行号与SHA256；不复制密码或密钥。
账户关联原始game_users身份定义与本机账户快照；员工机缺少passwd快照时，
只接受配套employee部署组、employee_user与明确用户创建任务一致的账户声明，并单独标记来源级别。
不将账户存在当作账户失陷。
服务补全采用原始MulVAL的服务进程权限抽象；Apache优先使用worker配置。
root监听记录不表示已经root登录或证实漏洞利用成功。OpenVPN保留原程序名并增加规则所用vpnService别名。
员工SSH私钥路径的读写权限来自原部署任务的owner/mode=0600及when条件，标为部署声明，不冒充运行时stat。
不补造competent/inCompetent、恶意浏览、NFS、依赖关系或新CVE。
collect_ait_evidence(project)返回公共bundle；bind_ait_evidence(snapshot,bundle)绑定到稳定主机ID。
build_binding_views识别snapshot.evidence_bindings，原CNS数据库不因此被改写。

在VS Code终端执行证据补全、覆盖对比与vulExists验证：
cd "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame"
"/home/hongyi/下载/.venv/bin/python" -B -u MulVAL/validate_ait_coverage.py
默认使用现有冻结10%漏洞配置；只做整个时段的覆盖诊断，不生成192张图或训练。
结果仅写data/ait/inference_coverage/下的evidence_facts.jsonl、report.json和README.txt。
重复运行追加--replace，只替换这三个结果，不备份。可用--windows 0只检查第一个窗口。
--vulnerabilities candidates仅将已有全候选库作为独立分析输入，不修改或重抽冻结分配。
报告区分：vulExists/5这一种结构、利用方式×影响的语义组合、原规则中三条生成路径。
三条路径为CVE三元组+属性、bugHyp假设、dependsOn库传播；缺少原始证据的后两项不强行触发。
验证会逐项检查候选来源、主机快照摘要、包/应用版本或正在运行的内核版本，
对已选漏洞重放本地OVAL定义和版本见证或NVD/CPE匹配依据，不遍历纳入新CVE。
再用原始XSB规则独立重建/5集合，检查缺失与新增项；不声称已扫描确证实际可利用性。
推理结果计数与输入vulExists条数分别报告，避免将输入漏洞误当已触发攻击结论。
2026-11-12已运行验证入口并通过：原始证据补全后主诊断触发6类，vulExists另行重建验证。
账户30、去重服务120、文件权限4逐条确认已导出；冻结1134条漏洞未改变。
当前数量与验证口径见data/ait/inference_coverage/report.json和README.txt；已有逐窗图未重建。

一、正式位置
公共前处理代码统一在项目根目录data_preprocessing/，替代原ait_preprocessing/。
导入不执行处理、下载、抽样或实验。普通入口不需要ThreatWeaver或MulVAL运行时。
依赖清单为data_preprocessing/requirements.txt；本次迁移不安装依赖、不执行处理或测试。

二、共享漏洞配置（独立位于项目data下）
data/vulnerability_facts.jsonl：主格式，含主机、CVE、程序、利用/影响、版本证据和候选ID。
data/vulnerability_facts.P：同一集合的逻辑格式，编码映射沿用对应prepared中的atom_mapping.json。
data/vulnerability_bindings.jsonl：漏洞与同主机同程序监听服务的关联。
data/vulnerability_sampling.json：候选来源、纳入概率、种子和入选ID。
本次直接移动原文件，没有重抽；现有probability=0.1、seed=42和分配内容不变。
抽样单位是主机+统一程序名+版本+CVE；同一候选的不同影响一起选择。
10%是合格候选纳入概率，不是10%主机有漏洞，也不要求数量恰好为10%。
ThreatWeaver和MulVAL适配读取同一配置，不在每个模型或窗口重抽。
完整候选库仍在data/ait/vulnerabilities/candidates/，不要与已分配文件混用。

data/ait/processed/current/保留基础事实、事件数据库、服务/应用关联、配置和摘要。
其中原有漏洞文件和sampling.json仅保留相对软链接，指向data中的唯一真实文件。
preparation_config.json的vulnerability_artifacts记录共享文件路径和SHA256。
读取时核验该清单，避免旧prepared静默换用另一轮分配。

三、使用已有输入（此次迁移后无需重新prepare）
cd "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame"
"/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing verify

仅导出MulVAL输入，不启动推理：
"/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing export --engine mulval
输出data/ait/processed/current/mulval/input.P及必要适配说明。
hacl和漏洞集合相同；服务谓词、账户身份按目标引擎适配。
不默认把观测文件访问解释为静态权限，也不补造凭据或攻击结论。

四、确需重建输入时
PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing prepare \
  --reachability observed-allowed --probability 0.1 --seed 42 --include-host-logs
既有processed目录默认拒绝覆盖；明确重建同一目录时追加--replace，不备份。
--replace也允许更新共享漏洞配置；其他prepared摘要不匹配时将停止读取。
相同共享文件直接复用。临时组装文件退出时清除，不保留中间副本。
VS Code“终端→运行任务→AIT：公共预处理”已更新为data_preprocessing入口。

模式：configured为配置allow的已知IPv4服务端点投影；observed为观测通信投影；
observed-allowed保留通信事件，仅将配置allow的通信导出hacl，适合按时间发现事实。
configuration-time默认initial，是快照作初始配置的离线回顾假设；snapshot按快照时间加入。
--start/--end为左闭右开，默认不额外截断日志范围。

五、重新匹配与标签
软件版本、漏洞库或审核语义变化时，才重新匹配：
"/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing match
新候选写data/ait/vulnerabilities/matched/，不自动替换已分配配置。
之后prepare可用--vulnerability-source指定新候选；完整匹配明细用--detailed-output。

提取MulVAL有效规则头：
"/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing derived-fact
默认读MulVAL/upstream/kb/interaction_rules.P，写data/derived_fact.csv与data/derived_fact_schema.yaml。
CSV列为derived_fact、arity、arg_names、arg_types、arg_domains、arg_constraints、data_bindings；已删除signature。
复杂单元格是JSON，用json.loads读取；YAML是同一版本的schema与data binding机器规范。
按名称+参数个数去重排序，不固定数量、不使用随机数；新增谓词需补充参数语义规范，不能自动猜含义。
忽略注释和仅声明的谓词；root/user是参数取值，不拆为不同标签。
这是decoder类型词表，不代表具体主机已出现这些攻击事实。

六、代码模块
archives.py、organize.py：ZIP核验、解包、共享数据整理。
configuration.py、services.py、network.py：主机/拓扑/监听/代理索引、五元组、静态网络判定。
host_events.py、schema.py：Audit/认证事件与事实类型。
vulnerabilities.py、oval.py、cpe.py：版本候选匹配与来源核验。
sampling.py：固定候选身份的确定性概率选择。
allocation.py：共享分配文件的路径、摘要和发布。
pipeline.py、storage.py、verify.py、export.py：组装、存储、核验和引擎适配。
derived_fact.py：规则头参数数据集及逐条规则变量/常量关系提取。
mulval_binding_spec.yaml：人工维护参数语义、候选值域和绑定配置；不修改官方MulVAL规则。
derived_binding.py：decoder的视图构造、同记录参数校验及候选生成接口。
legacy_inventory.py、legacy_cves.py、legacy_facts.py：旧版清点、下载、事实转换。
legacy_host_adapter.py、legacy_prepare.py：历史A/B/S1输入适配，仅旧实验显式调用，保留历史依赖。
ThreatWeaver中对应旧文件只保留薄兼容入口；新实验使用公共入口。
test_pipeline.py、test_matching.py是回归检查代码，本次未执行。

七、范围
基础prepare及历史实验沿用原网络模型；新增CNS入口独立处理VPN时间绑定、接口名及IPv6文本标准化。
网络解释器仍是IPv4静态单Shorewall子集；未知条件不自动放行。
ProxyPass只记录应用转发，不展开为任意后端网络访问。
端口投影不完整表达URL、域名、监听地址差异；root监听父进程不代表利用后的root权限。
官方ThreatWeaver/MulVAL实现、规则、原始数据和历史实验结果不改动。

八、Canonical Network State 完整GNN输入数据库
依据项目根目录CNS_Workflow.docx；本次只编写代码，尚未运行生成器。
已有222827条TCP/UDP完成流，2022-01-21至01-25共96小时；UTC半小时切窗为192个，均有记录。
现有窗口最少201条、最多3242条；未包含tcp_nocomplete.csv，时间可切窗不等于攻击监督标签已经齐全。

在VS Code终端中启动（无需重新prepare/match）：
cd "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame"
"/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing gnn --window-minutes 30

输出仅在上述命令运行后保存到data/ait_gnn/：
cns.sqlite：完整主数据集；公共状态只存一份，每窗口保存当前观测，读取时关联成完整CNS。
window_metrics.csv：逐窗口行数、关系数、主机覆盖率、未知端点和快照策略冲突。
manifest.json：输入/代码摘要、时间范围、特征定义、冻结分配配置和运行验收结果。
README.txt：读取示例和解释；没有逐窗口重复文件，没有输入备份。
重复生成同一目录须显式追加--replace；只替换此生成器的结果，不备份、不更改原始数据。

代码职责：
ait_gnn.py：来源核验、窗口规划、数据库生成、逐窗口结构验收。
cns_state.py：主机/服务/子网、三值可达性、冻结漏洞、VPN时间区间及来源证据。
cns_flow.py：原始CSV按source+line与已处理事件逐条核对，规范化五元组、去除全字段完全相同的行、窗口聚合。
cns_graph.py：只读还原完整CNS、输出GNN所用x与edge_index等普通Python数组。
CLI：python -m data_preprocessing gnn；不直接用python data_preprocessing/ait_gnn.py启动。

数据库按[start,end)切窗，依据TCP first/UDP c_first_abs，整数微秒，UTC固定对齐半点。
同一(src_host,dst_host,protocol,dst_port)在每个窗口内聚合，保留源端口集合、计数、首次/末次记录时间和全部原始引用。
重复通信五元组不会被误删。raw_records保留完整原始字段和去重引用；原始label/role只作追溯，不进入GNN。
split和y均为None；不会提前执行文档中的train/validation/test划分。
静态配置沿用initial离线回顾假设；采集快照及后续CVE知识不能声称是2022年当时已知的完整真实状态。
IP—Host映射保留未知/广播/组播/回环端点；隧道快照地址不固化，依据VPN分配/超时日志还原时间区间。
服务只由已保存监听/应用配置提供，未知run_as为None；不将root父进程当利用后的权限。
漏洞复用data/vulnerability_facts.jsonl及其摘要，不重抽；Host+Program未绑定服务则matched_service=None。
观测通信、配置allow/deny/unknown分别表达；直接读配置判定，不使用observed模式的hacl代替许可。
routes保留快照中的直连网段和明确默认网关；无法还原完整端到端路径时path=None。
IPv4单防火墙子集之外的路由及VPN策略保持unknown。
服务绑定缺失、部署图角色未自动核实等限制在manifest及每项证据中保留；不编造角色、端口和路径。

GNN读取示例（后续训练代码中使用）：
from pathlib import Path
from data_preprocessing.cns_graph import load_canonical_window, load_gnn_window
path = Path("data/ait_gnn/cns.sqlite")
snapshot = load_canonical_window(path, 0)
graph = load_gnn_window(path, 0)
graph["nodes"]中的host/subnet/vulnerability保留node_ids、x、global_index。
服务作为host属性保留在snapshot，未拆为独立服务节点。
graph["edges"]分别提供observed、access_allow、access_deny、access_unknown、member_of、has_vulnerability等关系。
edge_index使用当前窗口各节点类型的局部索引；global_index只用于跨窗口追踪身份，不能作为连续数值输入。
没有需要拟合的全数据词表或scaler；仅固定协议语义、端口/65535、时间比例、log1p计数等。
程序/CVE文本及证据保留在CNS中，后续有train划分后再拟合其文本/类别编码器。
完整流量字节/包统计可能跨窗口，仅作附加统计，默认GNN特征不使用，避免当作窗口内实时统计。
这是网络状态输入图，并非已推导的攻击图；data/derived_fact.csv也不是每窗口的攻击标签。

运行时检查包括来源SHA256、SQLite完整性、原始/已处理逐条对齐、窗口记录数守恒、冻结漏洞数、
服务与漏洞引用、边索引范围和特征有限值；通过与否写在manifest.validation中。
这些检查验证数据结构和转换一致性，不能替代真实网络策略、漏洞扫描或攻击结果的独立确证。

九、Decoder使用规则头和Data Bindings
data/derived_fact.csv是谓词类型/参数表，不是MulVAL推理结果。
data/derived_fact_schema.yaml同时保存全部参数规范、CNS视图定义、25条原规则的头/体及常量和变量绑定关系。
源规范和生成YAML中的说明文字均为英文；文件引用使用path_base: project_root下的项目相对路径。
load_binding_schema默认按公共包所在项目解析，可通过project_root=Path(...)显式指定；旧版绝对路径仍可读。
filter表示候选视图的记录保留条件；当前filter/construction字符串是说明，不是会被eval的表达式。
真正的筛选在derived_binding.py的build_binding_views中实现；config中的允许类别、权限域、登录程序等值由代码实际读取。
例如login_endpoints只保留已确认、非回环、绑定范围明确且program属于config.login_programs的服务记录。
只修改filter英文说明不会改变候选；需要调整策略时应同步修改对应代码或其已支持的config参数。
所有example仅说明语法，不能作为AIT已确认攻击或训练标签。
dos/1只有声明没有有效生成规则，未纳入词表；canAccessFile/4与vulExists/5既可在输入中出现，也有有效规则头。

更新这两个小型元数据文件（不会重新生成CNS、分配漏洞、推理或训练）：
"/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing derived-fact

训练代码中按窗口构造候选（本接口不写候选文件）：
from pathlib import Path
from data_preprocessing.cns_graph import load_canonical_window
from data_preprocessing.derived_binding import load_binding_schema, build_binding_views, iter_candidate_facts
schema = load_binding_schema(Path("data/derived_fact_schema.yaml"))
snapshot = load_canonical_window(Path("data/ait_gnn/cns.sqlite"), 0)
views = build_binding_views(snapshot, schema)
candidates = list(iter_candidate_facts(schema, views))

1. decoder先预测谓词label_id，再在相应视图的合法候选上打分或选择指针；checkpoint应保存YAML/CSV摘要及label_id映射。
2. 按arg_names顺序组装ordered_arguments；netAccess的主机、协议、端口必须来自同一个candidate_endpoints记录。
3. endpoint证据分别保存observed、service_verified、policy_status和带源主机的policy_contexts。
   allow不是服务确证，已观测通信也不是许可；合并的policy_status不能解释成对所有源主机放行。
4. execution_candidates含显式user/root权限抽象及同主机已知服务run_as；均是候选值，不表示攻击者已获相应权限。
5. principal是跨主机身份主体；account/run_as是主机本地账户，不能相互猜测。
6. 文件权限、主体、账户及客户端应用用schema["config"]中的对应列表补充，每条要求source_refs，host_id使用CNS稳定ID。
   file_permissions示例结构：{host_id,account,access,path,source_refs}。
   accounts示例结构：{principal_id,host_id,account,source_refs}。
   client_applications示例结构：{host_id,principal_id,program,source_refs}。
   生产使用应维护mulval_binding_spec.yaml后重新导出；当前列表为空，对应候选为空不代表负例。
7. active_rules保存规则头与体；instantiate_rule_head(rule_id,substitution,schema,views)可按变量名填头，固定root不能覆盖。
   原始规则中的head_only_positions表示参数未在规则体出现，如direct on-host access的协议/端口、假设漏洞的_ID、恶意输入的Software。
   这些槽必须另由有证据的类型域选择；缺值返回partial，不补造CVE或程序。
8. candidate_status始终unknown；rule_body_verified=False；这只是结构/类型绑定合法，不表示已验证规则体或攻击成立。
   之后独立用MulVAL输出建立监督标签，不读取成功的derived facts回填候选，也不把未知候选一律当负样本。
9. 当前候选只覆盖CNS/显式扩展记录支持的有限域，不是对原始MulVAL规则的穷尽grounding；库依赖传播、NFS等需要额外事实。
   原规则里的httpProtocol/httpPort/nfsProtocol/nfsPort保持字面原子，不偷偷替换成tcp/80等。
10.内部HostID是CNS哈希身份；最终导出MulVAL前要显式映射回引擎常量并转义，不能直接照抄示例或拼接未经转义的字符串。

训练中的位置：CNS → GNN encoder → 当前窗口候选视图 → decoder对合法候选打分 → 独立标签上的loss。
YAML是外部结构规范和映射，不是需要逐行输入神经网络学习的文本，也不包含可训练权重。
把候选中的host_id与当前GNN图的nodes["host"]["node_ids"]对齐，取得对应节点向量；不要把哈希ID或global_index当连续特征。
谓词label_id只是输出类型编号，不是攻击成立的0/1标签；保存checkpoint时记录映射版本及CSV/YAML摘要。
参数选择要使用类型/同记录约束形成mask；一个图可能有多条成立的事实，不能强制整张图只保留一个候选。
模型预测值保存为prediction_score；candidate_status=unknown表示未标注，不应直接转换成负例。
只有独立核实或完整且明确的标签才参与对应监督loss；缺失身份、文件或客户端记录的候选不要编造为负样本。
当前模块尚未实现GNN/decoder训练循环，也未生成监督标签或train/validation/test划分；这些步骤在正式训练前另行完成。
