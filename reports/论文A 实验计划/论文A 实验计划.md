# 论文 A 实验计划：防守方暴露估计 Agent

2026-11-20。所有 baseline 都只取 CCF-A 论文；表中的代码仓库都确认过能打开，代码还没有运行。

## 1. 要做什么

防守方看不全自己的网络：不知道哪些主机互通，也不知道装了哪些有漏洞的软件。我们要做一个防守方 agent，它在核实成本有限的前提下，决定先核实哪条事实，从而把真实攻击图夹在两张图之间：

- 下界：只用已证实的事实推出来的图；
- 上界：再加上候选集 S 推出来的图。

这个夹住的关系以 1−α 的概率成立。agent 每核实一条事实，区间就收窄一些。等到修复决定不会再变，就停下来输出修复方案。换一个结构不同的网络，agent 也能照样用。

推导本身不学习，由 MulVAL 或增量引擎精确完成。所有核实都在模拟环境里查真值表完成，不涉及攻击方 agent，也不做真实扫描。

## 2. 解决什么问题

| 现有做法 | 问题 |
|---|---|
| 只用看到的事实（Gao 等，TDSC 2026） | 攻击图偏小，会漏掉攻击路径，修复方案看着够了其实不够 |
| 按防火墙策略假设全部放行（传统 MulVAL） | 攻击图偏大，修复成本虚高；策略本身也可能写错（Beyond the Horizon，S&P 2025） |
| 两者共同的问题 | 说不出错了多少，也不告诉防守方先去查什么 |

## 3. 目标

| 编号 | 目标 | 怎样算达到 |
|---|---|---|
| G1 | 区间有保证 | 在留出的网络上，"缺失的真实事实全部落在 S 里"的网络占比 ≥ 1−α，而且上界明显比全放行的 M(U) 窄 |
| G2 | 核实省钱 | 同样的预算下，比各个 baseline 更早得到正确的修复决定，也就是"成本–决策误差"曲线在最下方 |
| G3 | 修复正确 | 把修复方案应用到真实事实上以后，剩下的攻击路径和浪费的预算都比在 M(L)、M(U) 上算出的方案少 |
| G4 | 换网络能用 | 在留出的拓扑族和其他数据源上，保证仍然成立；成立不了时能检测出来，并退回 [M(L), M(U)] |

## 4. 创新点

| 创新 | 内容 | 和现有工作的区别 |
|---|---|---|
| C1 有保证的区间 | 以整个网络或时间窗为校准单位，保证"所有缺失的真实事实都在 S 里"；再借规则单调性，把保证传到攻击路径上。上界一侧也要校准 | 现有 conformal 方法只对单条边给边际保证，推导之后就没有保证了 |
| C2 按决策价值核实 | 按"查了会不会改变修复决定"来排序要核实的事实，AND 前提成组考虑；核实过程中保证一直成立。停止条件：上界上的修复方案已经和下界上的一样便宜 | 贪心策略在 AND 前提上失效；LQGCT（AAAI 2024）只处理 OR 连通，而且概率要事先已知；PAC Labels 等方法不利用结构 |
| C3 换网络可用 | 状态和动作都定义在与拓扑无关的 MulVAL 事实层上；迁移时用加权校准保住保证，保不住时报警并退回上下界 | ULTRA、HARP 能迁移精度，但迁移后没有保证 |

下面几项**不算创新**，只当作能力来写：
- 增量更新：DRed 类算法早已支持删除；
- 单调性本身：早年的"不确定图"攻击图工作已经用过；
- "LLM 提议、确定性模块推导"的 agent 架构：Explanations over Graphs（NeurIPS 2026）已经这样做。

## 5. 方法流程

1. 从日志、部分防火墙配置、资产清单出发，把 MulVAL 原始事实（hacl、vulExists、服务、账户）分成已证实、待验证、已排除三类。
2. 事实分类器给每条待验证事实打分。分类器直接用现有 SOTA，不是创新点。
3. 以网络为单位做 conformal 校准，得到候选集 S。
4. MulVAL 推出下界 M(L) 和上界 M(L∪S)。
5. agent 选一条事实和一个数据源去核实；模拟数据源返回 真 / 假 / 不知道，并扣除成本。
6. 增量引擎更新攻击图，区间收窄。
7. 修复决定稳定后停下，输出最小修复集和 choke point。

## 6. Baseline（只用 CCF-A）

"必做"是论文主表里一定要有的，"可选"视时间而定。

| 类别 | Baseline（会议） | 代码 | 在实验里的作用 | 优先级 |
|---|---|---|---|---|
| 攻击图生成 | MulVAL（USENIX Security 2005） | github.com/risksense/mulval（项目里已有） | 精确推导，生成 M(L)、M(U)、M(F\*) | 必做 |
| 攻击图生成 | Gao 等（TDSC 2026） | 没有公开代码，按论文复现 | 闭世界基线 M(L) | 必做 |
| 增量更新 | DRedMTL（AAAI 2026） | github.com/Horizon12275/DREDmtl-for-DatalogMTL（无许可证） | 增删维护的正确性和速度对照 | 可选 |
| 增量更新 | Soufflé（CAV 2016） | github.com/souffle-lang/souffle | 全量重算的速度对照 | 可选 |
| 部分观测估计 | PULL（AAAI 2025） | github.com/snudatalab/PULL | 在边不完整的图上做 PU 链接预测打分 | 必做 |
| 部分观测估计 | nnPU（NeurIPS 2017） | github.com/kiryor/nnPUlearning | 事实级表格特征的 PU 分类器 | 可选 |
| 部分观测估计 | Argus（S&P 2024） | github.com/C0ldstudy/Argus | 只用日志学习、不用推导的同信息量对照 | 必做 |
| 主动获取 | AFABench（KDD 2026），内含 DIME、GDFS、AACO、EDDI 等约 9 种方法 | github.com/MachineLearning-DecisionMaking/AFABench | 通用的主动特征获取策略 | 必做 |
| 主动获取 | LQGCT（AAAI 2024） | 没有代码，按 arXiv 2302.13036 复现 | 查询隐藏边、判定攻击路径是否存在（只有 OR） | 必做 |
| 主动获取 | PAC Labels（ICML 2026） | github.com/tijana-zrnic/pac-labels | 有保证但不看结构的核实选择 | 必做 |
| 主动获取 | Active Statistical Inference（ICML 2024） | github.com/tijana-zrnic/active-inference | 同上 | 可选 |
| 主动获取 | Active anytime-valid RCPS（NeurIPS 2024） | github.com/neilzxu/active-rcps | 逐步核实时随时有效的风险控制 | 可选 |
| 主动获取 | Forward Shapley（NeurIPS 2026） | 没有代码 | 不短视的强基线 | 可选 |
| 链接预测 | NCNC（ICLR 2024） | github.com/GraphPKU/NeuralCommonNeighbor | 同构图打分器 | 必做 |
| 链接预测 | NBFNet（NeurIPS 2021） | github.com/DeepGraphLearning/NBFNet | 多关系打分器，能直接接 MulVAL 事实层 | 必做 |
| 链接预测 | MPLP（NeurIPS 2024） | github.com/Barcavin/efficient-node-labelling | 同构图打分器 | 可选 |
| 链接预测 | LPFormer（KDD 2024） | github.com/HarryShomer/LPFormer | 同构图打分器 | 可选 |
| 链接预测 | PENCIL（ICML 2026） | github.com/quang-truong/pencil | 同构图打分器 | 可选 |
| 链接预测评测 | HeaRT（NeurIPS 2023） | github.com/juanhui28/HeaRT | 难负样本评测协议，避免指标虚高 | 必做 |
| conformal | Conformal Risk Control（ICLR 2024） | github.com/aangelopoulos/conformal-risk | 网络级校准的基础 | 必做 |
| conformal | CLP（KDD 2024） | 代码 404，按论文复现 | 逐边边际覆盖，用来演示推导后保证失效 | 必做 |
| conformal | Coherent Factuality（ICLR 2025） | github.com/maxrubintoles/Conformal_LM_Reasoning | 保证沿推导依赖传递的最近对照 | 必做 |
| conformal | Conformal Inductive GNN（ICLR 2024） | github.com/soroushzargar/conformal-node-classification（作者仓库，未与论文链接核对） | 事实陆续到达时的保证 | 可选 |
| conformal | CF-GNN（NeurIPS 2023） | github.com/snap-stanford/conformalized-gnn | 图上 conformal 对照 | 可选 |
| conformal | DAPS（ICML 2023） | github.com/soroushzargar/DAPS | 图上 conformal 对照 | 可选 |
| conformal | Conformal Structured Prediction（ICLR 2025） | github.com/botong516/Conformal-Structured-Prediction | 有向无环图上的集合输出 | 可选 |
| conformal | CERTRA（NeurIPS 2026） | 代码没有核实 | 按网络分块控制错误率 | 可选 |
| 跨拓扑 | ULTRA（ICLR 2024） | github.com/DeepGraphLearning/ULTRA | 零样本跨网络打分器 | 必做 |
| 跨拓扑 | Non-exchangeable CRC（ICLR 2024） | github.com/deep-spin/non-exchangeable-crc | 漂移下的加权校准 | 必做 |
| 跨拓扑 | TCC（ICML 2026） | gitlab.com/achref.d/tcc | 把校准从有真值的网络迁到没有真值的网络 | 可选 |
| 跨拓扑 | Flock（ICLR 2026） | github.com/jw9730/flock | 零样本跨网络打分器 | 可选 |
| 跨拓扑 | HARP（SIGCOMM 2024） | github.com/Purdue-ISL/HARP | 借用"训练和测试用不同拓扑"的切分方式 | 可选 |
| 跨拓扑 | LPShift（KDD 2025） | github.com/revolins/LPShift | 按结构属性切分，制造受控的拓扑漂移 | 可选 |

另外还有几种不来自论文的朴素对照，也要一起跑：
- 核实顺序：随机、按不确定性、按 CVSS / EPSS、按度中心性；
- 不做增量的静态预计算图；
- 知道真值的 oracle 上限。

## 7. 要复现的实验

### 7.1 复现别人的方法

原则：每个方法只在原论文的数据上对上一个数字，确认代码能跑通，然后移植到我们的环境里，不追原文的全表。

| 方法 | 复现到什么程度 |
|---|---|
| MulVAL | 已在 AIT 上跑通（`MulVAL/`），不用再做 |
| Gao 等的闭世界 M(L) | 按论文规则实现；先看项目里的 ThreatWeaver AIT 复现能不能直接给出闭世界 hacl |
| PULL | 跑论文里的一个数据集，对上表中的数字 |
| NBFNet、ULTRA | 用官方 checkpoint 跑一个公开知识图谱上的零样本结果 |
| NCNC | 跑论文里的一个数据集 |
| Conformal Risk Control | 跑仓库自带的一个例子 |
| CLP | 按论文实现，在一个公开图上对上边际覆盖率 |
| Coherent Factuality | 跑仓库自带的例子；如果要调用付费模型 API，就只移植校准部分 |
| AFABench | 在一个内置数据集上跑 2–3 个内置方法 |
| PAC Labels | 跑仓库里的 notebook |
| LQGCT | 实现论文的三个启发式，在小图上和穷举最优解对比 |
| Non-exchangeable CRC | 跑仓库里的 simulation notebook |
| Argus | 在 LANL 上跑一组结果 |

### 7.2 我们自己的实验

| 实验 | 回答什么问题 | 用到的 baseline |
|---|---|---|
| E1 动机 | 只用看到的事实，漏掉多少真实可达关系和攻击结论；全放行又多出多少 | Gao 的 M(L)、MulVAL 的 M(U)、真值 M(F\*) |
| E2 保证 | 覆盖率是否达到 1−α，区间有多窄 | 打分器：PULL、NCNC、NBFNet、ULTRA。校准方式：不校准、逐边的 CLP、Coherent Factuality、本方法（网络级 CRC） |
| E3 核实效率 | 同样的预算下，谁更快得到正确的修复决定 | 朴素顺序、AFABench 里的方法、LQGCT、PAC Labels，可选 Forward Shapley，以及 oracle 上限 |
| E4 时效 | 新暴露多久能反映到图里，修复确认要多久 | 静态预计算图，以及"只等更多日志"的策略 |
| E5 修复决策 | 修复方案应用到真实事实后，还剩多少暴露、浪费多少预算 | 分别在 M(L)、M(U)、本方法和 M(F\*) 上做 MaxSAT；按 CVSS / EPSS 排序 |
| E6 泛化 | 换拓扑族、换数据源（AIT → CAM-LDS、CybORG）后，保证和效率是否保持 | 不做迁移、直接用 conformal；Non-exchangeable CRC；TCC；ULTRA 零样本。切分方式参考 HARP 和 LPShift |

Argus 作为同信息量对照，放进 E2 和 E3。

## 8. 现成可用的东西

| 用途 | 可以直接用的 |
|---|---|
| 项目里已有的 | MulVAL/XSB 运行环境（`MulVAL/setup_runtime.py`）、AIT 全流量建图（`MulVAL/generate_topology_graphs.py`）、ThreatWeaver 的 AIT 复现、CybORG CAGE 2（`cage-challenge-2-main`） |
| 推导和增量 | MulVAL、Soufflé、DRedMTL 的 Delete/Rederive 算法 |
| 打分器 | PyTorch Geometric、NBFNet、ULTRA、PULL、NCNC |
| 校准 | conformal-risk、non-exchangeable-crc、tcc、pac-labels |
| 主动获取 | AFABench |
| 修复求解 | MaxSAT 求解器，例如 PySAT 自带的 RC2 |
| Agent | smolagents（主框架，Apache-2.0）；Codex CLI（Apache-2.0，换框架验证用）；MCP 工具协议 |
| 本地模型 | 用 vLLM 或 Ollama 在 RTX 5090 上跑，例如 gpt-oss-20b，或 4-bit 量化的 Qwen3-32B |
| 真值环境 | 自建的合成网络族（主）、CybORG、AIT-LDS、CAM-LDS |

**Agent 的搭法**：不改开源 agent 的源码，只加三样东西。

- **工具**：一个 MCP 工具服务，包含 `get_state`、`list_candidates`、`verify(fact, source)`、`propose_fix`、`submit` 五个工具。
  - 每种模拟数据源只能回答某几类事实，各有自己的成本、延迟和错误率。例如类 Batfish 只回答 hacl，CMDB 回答资产和服务，等待更多日志则免费但慢。
  - 所有答案都从真值 F\* 查表得到。
- **外层 harness**：每一轮抽一个网络，给定预算，由工具服务强制扣费，记录轨迹，然后按 G1–G3 打分。
- **补丁**：只改系统提示，并加一个步数上限。状态保存在工具服务里，agent 的上下文不会越撑越大。

LLM 组要比三组：纯算法策略、只用工具的纯 LLM、带算法提示的 LLM。测试环境里要有配置片段和日志文本这类异构证据，否则体现不出 LLM 的价值。

## 9. 分工

| 你来做 | 我可以帮你写代码 |
|---|---|
| 定设定：α、先做哪几类事实（建议先做 hacl 和 vulExists）、核实成本表、各数据源的错误率、合成网络族的参数 | 合成网络族生成器，以及模拟"日志只记录实际发生的连接"的遮挡模型 |
| 主导 C2 的核心设计：决策价值怎样定义，AND 前提怎样成组处理（这是论文的主创新） | 批量调用 MulVAL，算出 M(L)、M(U)、M(F\*) 并画对比图 |
| 在 VS Code 终端运行所有实验，并检查结果 | 分类器训练脚本、网络级校准、覆盖率统计 |
| 判断每一步是否达标，决定是否进入下一步 | MCP 工具服务、模拟数据源、外层 harness |
| 如果要直接复制 DRedMTL 的代码，先联系作者问许可证 | 各个 baseline 的移植脚本和画图脚本 |
| 写论文 | |

## 10. 顺序和里程碑

| 步 | 做什么 | 产出 | 通过标准 |
|---|---|---|---|
| S0 | 环境：给 baseline 建 Python 3.10/3.11 虚拟环境；确认 MulVAL 运行环境可用 | 能跑通 MulVAL 和 PyG 示例 | 两者都能跑 |
| S1 | 合成网络族、遮挡模型、三张图 | E1 动机图 | 只用看到的事实时，漏报率明显大于 0 |
| S2 | 分类器 + 网络级校准 | E2 | 在留出网络上覆盖率 ≥ 1−α，而且 S 远小于全放行 |
| S3 | 工具服务 + 非 LLM 核实策略 | E3、E5 的 baseline 曲线 | 曲线稳定，oracle 上限和随机下限明显分开 |
| S4 | 接入 LLM agent（smolagents + 本地模型） | E3、E4 的三组对比 | 保证不被破坏，并且成本有改善 |
| S5 | 跨拓扑、跨数据源（CybORG，AIT → CAM-LDS） | E6 | 保证保持，或者失效时能检测到并退回 |

## 11. 已知限制

- vulExists 里"版本精确匹配到的 CVE"不能直接算"已证实"：发行版可能已经回移补丁，按服务横幅判定漏洞的误报也很多（Trust but Verify，USENIX Security 2025）。已证实的漏洞只能来自发行版官方确认（OVAL）或实际观测。
- Batfish 无法建模 AIT 的 Shorewall/iptables FORWARD 规则，只能在自建网络里、选它支持的设备时使用。
- 网络级保证需要很多个可交换的网络，所以主实验用合成网络族。AIT 只有一份物理配置快照，只用来做真实性检验；AIT 上沿用冻结的 10% 漏洞候选配置。
- 核实过程中如果用核实结果重新校准，简单的保证就不再成立，要改用加权方法。这类方法（PAC Labels 等）是已有工作，只能引用，不能当作贡献。
- 部分旧仓库依赖旧版 PyTorch：PULL 用 1.13，Argus 用 1.10。RTX 5090 需要较新的 CUDA 和 PyTorch，这些仓库要么在 CPU 上跑，要么先升级依赖。
