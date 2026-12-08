公共AIT前处理更新（2026-11-06）
新实验先使用根目录data_preprocessing/，入口：python -B -u -m data_preprocessing prepare。
完整说明：../data_preprocessing/README.txt。共享数据：../data/ait/。
已分配漏洞：../data/vulnerability_facts.jsonl；本模型读取共享配置，不单独重抽。
ait中的旧版inventory/cves/facts及baseline/host_adapter仅为兼容入口，实现已移至公共目录。
AIT_reproduce/run.py默认只读公共prepared；以下S1/A/B命令保留为历史实验复核入口。
官方ThreatWeaver实现和interaction.yaml未修改。

ThreatWeaver / AIT 代码与结果（2026-10-20精简版）

本次只修改代码及清理冗余文件，不运行实验。实际指标只在你启动后产生。
源代码在 ThreatWeaver/；新实验结果统一在项目根目录 result/AITtest/。
原始数据仍在 dataset/AIT、ThreatWeaver/data/ait/raw；CVE在data/cve。
官方规则仅保留 rules/interaction.yaml 作为引擎输入，不生成规则副本或合成规则案例。

1. 先启动A，再启动B

cd "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame"
PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u ThreatWeaver/Ait_ab_run.py A

A通过后：
PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u ThreatWeaver/Ait_ab_run.py B --cve-policy declared-candidate

A检查全部旧网络输入和facts，核对S1最终增量/完整重算、所有累计输入前缀，
并重新核查P1/P2/P3和已有10条日志。不会重新推理旧S1全部103个窗口。
B从Audit、认证和配置补充主机信息，核对来源，再比较无CVE和候选CVE条件。
B每个阶段均检查增量与完整重算的事实、推导、语义节点和边，输入差异只允许vulExists。
CVE声明版本候选不表示扫描确证；失败登录不直接成为illegalLogIn。

2. 默认结果

result/AITtest/A/<UTC时间戳>/
  summary.json、manifest.json、source.json、console.log
  input/coverage.json、provenance_summary.json：全部读取范围的审计摘要
  previous/：旧S1、三阶段和10条日志复核
  有异常时才导出input/flow_audit.csv、fact_provenance.csv的异常行。

result/AITtest/B/<UTC时间戳>/
  summary.json、manifest.json、experiment_design.json、console.log
  prepared/：唯一基础SQLite、编码映射、生成配置、事实覆盖
  host_*：读取范围、主机证据核查和分层人工检查样本
  cve_assessment.*、cve_overlay.jsonl：候选评估和单独漏洞增量
  network_audit/、input_provenance/：全部检查的摘要，异常时附明细
  replay/no_cve/、replay/cve_candidate/：指标、逐阶段检查、delta.P、图和官方推导
  comparison/：条件差异及可用的CVE局部图

默认图格式：GraphML供程序核查，PNG供VS Code查看与Word插图。
不再默认同时导出GML、SVG、DOT、节点/边CSV和相同图的JSON副本。
全部已知事实只在需要最终验收/条件比较的位置导出，不在每个图目录重复导出。
每次运行有独立时间戳目录，用于区分实验条件；不创建额外历史备份。

3. 其他入口

Ait_s1_run.py：从原始AIT提取事实并逐窗建图，结果在result/AITtest/S1/。
  默认保留最终图、metrics.csv、traces.jsonl、真实增量.P、摘要和唯一SQLite。
  仍逐窗执行完整重算对照；默认不导出103份累计.P、逐窗图快照和逐事实证据副本。
  --snapshot-every 0表示只保存最终图；正数表示额外快照。
  --detailed-output可显式导出逐行审计、累计.P、逐事实耗时和多种图格式。
  保留逐窗p50/p95/p99及总计时；性能重复实验不自动复制基础数据库。

S1_incremental/run_incremental.py：复用旧S1冻结输入，重放3个36小时阶段并画增量图。
  默认新结果在result/AITtest/S1_incremental/<时间戳>/。
  保存P1/P2/P3、两组局部图、三阶段指标和10条可追溯日志。
  原始10条日志统一保存在logs10/records.jsonl，不额外复制到raw_lines.txt。
  phase_totals.json已省去；指标保存在phase_metrics.csv和总summary.json。
S1_incremental/build_report.py：由你显式运行后生成Word，不重新建图。
  新结果使用 --directory 指定对应时间戳目录；旧结果默认位置仍可读取。

run_ait_experiments.py：共享冻结输入、独立进程重复测量，结果在result/AITtest/performance/。
  每次保留正式参数和指标，成功后删除临时worker启动配置。
prepare_ait.py：解包和完整性清单。find_ait_cves.py：软件/CVE清点入口。
ait/facts.py：事件转为带来源和时间的facts。ait/engine.py：官方推理与结果导出。
ait/outputs.py：统一结果路径。baseline/：A/B的数据适配、审计和增量对照。

4. 怎样看结果

先看summary.json的status和checks。passed只表示该范围的实现检查通过。
B缺文件能力、CVE对照或读取截断时标记completed_with_missing_evidence，不算完整B通过。
对比JSON中的match应为true、差异集合为空；CSV中的passed应为True。
摘要明确通过时，没有异常明细文件表示该类检查未发现异常；仍需核对检查数量。
失败或中断时，先看状态、failure.json和console.log。
原来的历史A报告仍在ThreatWeaver/results/baseline/A/；旧冻结数据库和3阶段证据保留。
代码变更后，需要重新运行A，B不会沿用旧代码版本的通过状态。

5. 为什么有10条日志

10条来自之前明确要求的人工追溯案例数量。所有原始输入仍参与建图。
样本在建图后选取，按新增结论和不同来源事实选择：P2一条、P3九条。
用途：核查原始行→hacl→官方规则→推导结论→节点/边，以及阶段出现时间。
样本用于logs10、两组局部对比图、Word报告，以及A的previous_logs10_recheck.csv。
这是目的性案例检查，不用于估计整个数据集的准确率。

实际L01：tcp_complete.csv第14行，2022-01-23 07:27:26.404958 UTC，
192.168.230.122:44962 → 91.189.91.39:80 / TCP。
角色映射得到hacl(attacker_0,ip_91_189_91_39,tcp,80)。
结合显式初始假设attackerLocated(attacker_0)，官方direct network access规则
推出netAccess(ip_91_189_91_39,tcp,80)。核查图中两前提、规则节点和结论的完整连接，
并核查P1没有、P2首次出现。此日志是普通通信示例，可达性不等于真实攻击成功。
