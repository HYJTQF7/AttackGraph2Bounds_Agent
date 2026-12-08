# 调研笔记：动态、不完全数据下攻击图生成的可靠性与泛化性

> 日期：2026-11-14。
> 说明：任务文本在"有效性指标：派生事实的 precision/recall、"处被截断。第 1 问剩下的部分和后续问题，我按 README 和 04 报告第 3 节的需求 4、7 补全，覆盖泛化、动态、不完全数据、工具和该做什么。
> 标注沿用前几轮：【已接收】【预印本】【本地核实】【推断】【未核实】。项目文件只读，没有修改，没有下载数据。

## 0. BLUF

1. **可靠性要分层定义，每层的保证强度不同。**
   - 结构有效与良基：由构造保证，任何分布下都成立。
   - 包络 M(L) ⊆ M(F\*) ⊆ M(U)：确定性保证，只依赖 L ⊆ F\* ⊆ U 这一观测假设。
   - 覆盖与风险控制：conformal 给的有限样本统计保证，要求校准单元可交换。
   - 校准：只是经验指标。
   - 决策有效（修复集确实切断目标）和时效。

   论文 A 的"带保证"应该按这几层分开写。不要拿 ECE 去支撑"保证"。

2. **规模。**
   - 精确知识编译基本扛不住 40 万节点、带环、高度共享的核心【推断】。这包括 ProbLog 的 SDD/d-DNNF、DeepProbLog 和 PITA。
   - KLay 只加速已编译电路的求值，不解决编译这个瓶颈。
   - Scallop/Lobster 的 top-k 证明能跑，但只给概率下界。
   - 最划算的是"在事实层采样，再精确推导"，而且不必每个样本都重跑 XSB：
     - 先跑一次 MulVAL 得到 M(U) 的 AND/OR 图，把它当溯源电路。
     - 对每个可能世界 F ⊆ U，从全零开始做最小不动点 Horn 传播。
     - 每个节点存一个位向量，一次传播覆盖成千上万个世界。这和 MCDB 的 tuple bundle 是同一个思路。
     - 粗估：16,384 个世界时每轮约 1.8 亿次 64 位字运算，15 轮约 27 亿次，多核 CPU 上是秒级【推断，未实测】。

3. **规则单调能推出四个可以写成命题的性质**【推断，需在文中证明】：
   - 覆盖穿透：事实层的覆盖直接传到派生层。
   - 区间最紧：[M(L), M(U)] 是 {M(F) : L ⊆ F ⊆ U} 的最紧区间。所以 Ramalingam 等的组合式 conformal 在 MulVAL 上没有松弛损失。
   - 有效性与推理精度无关：conformal 对任何事先固定的打分都成立，近似推理只影响集合大小。
   - 决策穿透：目标影响锥内的事实层被覆盖时，在 M(Ŝ) 上算出的修复集在真值上也以 ≥ 1−α 的概率切断目标。

4. **"带覆盖保证的待验证层"可以做。**
   - 嵌套族 Ŝ_λ = L ∪ {f ∈ U\L : p(f) ≥ λ}。
   - 用 CRC 控制 execCode/principalCompromised 的期望漏报率 ≤ α；或者用 split conformal 保证"真实目标全落在 M(Ŝ_λ̂) 内"的概率 ≥ 1−α。
   - 决策风险对 λ 不单调，改用 Learn then Test。
   - 短板：校准单元是"整张网络快照"。α = 0.1 至少要 9 个可交换单元，AIT 只有 8 个场景。所以 λ̂ 必须在合成族和 CybORG episode 上校准，AIT 和 CAM-LDS 只能报告经验覆盖。

5. **不完全数据要按事实类型分别建模缺失机制。**
   - hacl 是 SAR 型 PU 问题；服务是被动/主动观测互补；漏洞是 NVD Not Scheduled 造成的 MNAR，加上 CPE 误配。
   - 覆盖要按缺失模式分层报告。
   - **本地核实发现：AIT 的 vulExists 真值是对 10,590 个候选单元按 Bernoulli(0.1)、seed 42 冻结抽样得到的合成分配，与遥测无关。** 遥测对它的贝叶斯最优后验就是 0.1，任何"学到"的提升只能来自泄漏。
   - 现有的 40 万节点图用的是全部候选，约等于 M(U_vul)，不是 M(F\*)。

6. **动态。**
   - AIT 只有观测动态。真值动态来自 CAGE 4（任务阶段改变策略）和 CAGE 2。CAM-LDS 场景 4 包含"Modify Firewall Rules"，但有没有改动前后的配置未核实。
   - 在线更新用公共随机数稳定后验差分。本地 `sampling.py` 的 stable_hash 正好就是这种做法。
   - 在 CybORG 里用 ACI 做在线重校准。部署时标签只来自验证结果，属于 semi-bandit 反馈，直接用 ACI 会有偏。

7. **泛化。**
   - 推导层零泛化误差，包络对任何分布漂移都成立，只有学习部分会退化。泛化的论点应写成"保证随漂移有序退化，最坏退回包络"。
   - 按四级阶梯逐级报告覆盖缺口：同族 → 留出合成族 → 跨源真实 → 仿真真值动态。
   - CAM-LDS 没有模拟良性用户活动，它在观测分布上的漂移比拓扑差异更大。

8. **顺带关闭一个未核实项**：CAGE 2 有真值接口。本地代码中 `CybORG.get_agent_state('True')` 的文档写明返回 true-state，`TrueTableWrapper.get_table()` 给出真值表。

## 1. 可靠性：定义与保证

### 1.1 分层定义

| 层 | 定义（相对独立真值 F\*） | 保证类型 | 前提 | 失效方式 | 做法 |
|---|---|---|---|---|---|
| R0 结构有效 | 每个 AND 节点都是 34 条规则之一的合法实例，绑定一致 | 构造 | 推导由 MulVAL 或在其图上传播完成 | 无引擎的 GNN 基线会违反 | 只对基线报告违规率 |
| R1 良基 | 每个输出派生事实都有一条从叶子出发的推导 | 构造 | 从全零开始求最小不动点 | 局部约束（PRover/ConStruct 式）会接受"有支撑、无根据"的环 | 同上 |
| R2 包络 | M(L) ⊆ M(F\*) ⊆ M(U) | 确定性，与分布无关 | L ⊆ F\* ⊆ U | L 混入误报（如 CPE 误配）；U 漏掉配置之外的放行 | 合成数据上测 L 违例率和 U 漏包率；真实数据用 Batfish 交叉核对 |
| R3 覆盖 / 风险控制 | P(目标真值 ⊆ M(Ŝ)) ≥ 1−α，或 E[漏报率] ≤ α | 有限样本统计保证 | 校准单元与测试单元可交换 | 跨族、跨源漂移；时间相关 | split conformal、CRC、LTT；漂移时换鲁棒、加权或在线变体 |
| R4 校准 | p(d) 与 1[d ∈ M(F\*)] 一致 | 经验指标 | — | 独立性假设导致过度自信 | 分谓词的 SmoothECE 和 Brier |
| R5 决策有效 | 修复集在真值上切断目标；过修成本 | 由 R3 的事实层版本推出 | 目标影响锥内的事实层被覆盖 | 只有派生层覆盖不够 | 在 M(Ŝ) 上求修复集；用 LTT 控制漏切率 |
| R6 时效 | 暴露驻留时间、修复确认延迟、陈旧时的覆盖衰减 | 经验指标 | — | — | 见 §3 |

### 1.2 概率逻辑工具能否扛住 MulVAL 规模

规模基准是 03 报告实测的 russellmitchell 图：

- 406,935 节点：235,928 个 AND、85,267 个 OR；707,759 条边。
- 两个非平凡 SCC 共 3,530 个节点，装着全部 execCode。
- 72,557 个 netAccess 各有 3 个产生者。

| 工具 | 推理方式 | 能否直接跑这个规模 | 适合的角色 |
|---|---|---|---|
| ProbLog 2 | 编译成 SDD/d-DNNF 做加权模型计数；CLI 另有 `kbest`、`-c` 收敛界、`sample --estimate` 蒙特卡洛、`dt` 决策模式（[CLI 文档](https://problog.readthedocs.io/en/latest/cli.html)）；支持带环程序（[Fierens et al. TPLP](https://arxiv.org/abs/1304.6810)） | 精确编译不可行【推断】：不确定叶子数以千计（§2.2），核心有环且高度共享 | 只作"ProbLog 手设先验"基线；只对 37 个目标查询用 kbest 或界 |
| DeepProbLog | 默认精确推理；DPLA\* 只找最佳证明，提速 2–3 个数量级（[KR 2021](https://proceedings.kr.org/2021/45)） | 不可行 | 不用 |
| Tp-compilation | 前向链与 SDD 编译交替进行，任意时刻给出上下硬界；专门处理环；支持模型更新（[IJCAI 2015](https://www.ijcai.org/Abstract/15/263)；IJAR 2016） | 规模未知；自底向上的思路和 MulVAL 契合 | 少数目标的"可证明概率区间"。ProbLog 的 `fsdd`/`fbdd` 选项是否就是它，未核实 |
| PITA / MCINTYRE | PITA 用表格化加 BDD 做精确推理（[Riguzzi & Swift](https://arxiv.org/abs/1110.0631)）；MCINTYRE 是 Prolog 内的蒙特卡洛 | PITA 的 BDD 在共享核心上会爆【推断】；MCINTYRE 能在 MulVAL 同一个 XSB 上直接采样 | 同运行时的采样对照。本地 `/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/.tools/mulval-runtime/XSB/packages/pita/` 有 `mcintyre.pl` 和 `cudd-3.0.0`，但 bddem 没编译【本地核实】 |
| Scallop | Rust Datalog，支持递归和 provenance semiring；`topkproofs`（文档镜像称默认 k=3）、`difftopkproofs`（[PLDI 2023](https://pldi23.sigplan.org/details/pldi-2023-pldi/61/Scallop-A-Language-for-Neurosymbolic-Programming)） | 离散和 top-k 模式可能跑得动【推断，未测】；top-k 只给下界 | 概率模式和可微训练的候选 |
| Lobster | 把 Scallop 编译到 GPU，9 个应用上平均快 3.9 倍（[ASPLOS 2026，arXiv 2503.21937](https://arxiv.org/abs/2503.21937)）【已接收】 | 同 Scallop | Scallop 慢时的加速 |
| KLay | 把已编译的算术电路分层放到 GPU 上求值（[ICLR 2025](https://iclr.cc/virtual/2025/poster/29206)） | 只解决求值，不解决编译 | 只在电路已经很小时有用 |
| DOLPHIN | 符号部分在 CPU、概率和梯度在 GPU 上向量化；要求按批写程序，不支持非确定性程序（[ICML 2025](https://proceedings.mlr.press/v267/naik25a.html)） | 不是 Datalog 引擎，需要手写不动点 | 可选 |
| A-NeSI / ISED | A-NeSI 用神经网络近似推理（[NeurIPS 2023](https://proceedings.neurips.cc/paper_files/paper/2023/hash/4d9944ab3330fe6af8efb9260aa9f307-Abstract.html)）；ISED 把程序当黑盒，"采样—运行—估计梯度"（[NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/hash/1a958c6e813989a0d4b677e6a6f3339a-Abstract.html)） | ISED 只需要能运行 MulVAL | 派生层弱监督时求梯度，例如 AIT 攻击步骤、CybORG 红方立足点 |
| Soufflé / Ascent | 确定性 Datalog。Soufflé 有证明树溯源，平均开销 1.31×，千万级元组（[TOPLAS 2020](https://arxiv.org/abs/1907.05045)）；Ascent 支持格上不动点（[CC 2022](https://s-arash.github.io/ascent/cc22main-p95-seamless-deductive-inference-via-macros.pdf)） | 能 | 逐世界的精确推导；用 Ascent 实现位向量格 |

**结论：只在原始事实层采样、交给精确引擎推导，可行，而且应作首选。**

- 规则没有否定，所以对任意 F ⊆ U，M(F) 都是良定的最小不动点。每个样本都是一张有效、良基的完整图，派生边缘 P(d ∈ M(F)) 用样本均值就能无偏估计。
- 唯一的前提是事实后验 q(F|O) 能采样。

推荐的实现【推断，需单元检验】：

1. **溯源电路**：用 MulVAL 跑一次 U，得到 M(U) 的图。对 F ⊆ U，M(F) 的图就是这张图里由 F 的叶子良基可达的子图。前提是轨迹记录了全部规则实例。本地导出时曾"排除 1 条未证实 execCode 及 134 个依赖证明"，说明轨迹会混入无根据节点，而传播会自动把它们剔掉。
2. **传播**：用 Dowling–Gallier 式线性时间 Horn 传播（[J. Logic Programming 1984](https://doi.org/10.1016/0743-1066(84)90014-1)），从全零开始。AND 取按位与，OR 取按位或，迭代到不动点。这对应 MCDB 的 tuple bundle（[SIGMOD 2008](https://www.tableau.com/research/publications/mcdb-monte-carlo-approach-managing-uncertain-data)）。
3. **样本量**：按 Hoeffding 界、δ = 0.05 计算如下。稀有目标要控制相对误差时，改用 Karp–Luby–Madras 一类的 DNF 估计（[IJCAI 2023](https://www.ijcai.org/proceedings/2023/0226.pdf)）。

   | 误差 | 单个派生事实 | 37 个目标同时成立 | 85,267 个 OR 同时成立 |
   |---|---|---|---|
   | ±0.02 | 4,612 | 9,125 | 18,804 |
   | ±0.05 | 738 | 1,460 | 3,009 |

4. **复用**：把 64 个阈值 λ 各当成一个"世界"，一次传播就能得到全部 M(Ŝ_λ)。§1.3 的校准和信息价值计算都能直接复用。
5. **必做的检验**：随机抽 20 个 F，用 XSB 直接跑 MulVAL，与传播得到的子图逐元素比对。如果用 Soufflé 替代 XSB，也要做同样的差分检验。

### 1.3 Conformal 加单调包络：带覆盖保证的待验证层

没有检索到在逻辑攻击图或递归 Datalog 上做 conformal 的已接收工作（检索不穷尽）。下面的构造是推断。

**构造**

1. 事实模型给 U\L 里的每个候选事实打分 p(f)。嵌套族 Ŝ_λ = L ∪ {f : p(f) ≥ λ}；由单调性，M(Ŝ_λ) 也是从 M(L) 到 M(U) 的嵌套族。
2. 一个校准单元是"一张网络在一个窗口的快照"，带有独立真值。目标集合 T 取 execCode、principalCompromised 和关键资产的 canAccessHost。
   - **集合覆盖**：单元分数 s_i = max{λ : M(F\*_i) ∩ T ⊆ M(Ŝ_λ)}。λ̂ 取 s_i 的第 ⌊α(n+1)⌋ 小值，则 P(M(F\*) ∩ T ⊆ M(Ŝ_λ̂)) ≥ 1−α。
   - **期望漏报**：损失 ℓ(λ) = |M(F\*) ∩ T \ M(Ŝ_λ)| / max(1, |M(F\*) ∩ T|) 随 λ 单调，直接套 CRC（[ICLR 2024](https://proceedings.iclr.cc/paper_files/paper/2024/hash/f3549ef9b5ff520a7e41ff3cc306ab2b-Abstract-Conference.html)）。
   - **高概率保证、多指标联合约束或非单调风险**：用 Learn then Test（[AoAS 2025，arXiv 2110.01052](https://arxiv.org/abs/2110.01052)）。MAPIE 已实现 CRC/RCPS（控制召回）和 LTT（控制精确率）（[文档](https://mapie.readthedocs.io/en/latest/theoretical_description_risk_control.html)）。
3. **输出三层**：
   - 已证明层 M(L)，确定性保证；
   - 待验证层 V = M(Ŝ_λ̂) \ M(L)，带覆盖保证；
   - 排除层 M(U) \ M(Ŝ_λ̂)。

   V 内部按 p(d) 或信息价值排序，交给靶场或 AEV 验证。
4. **两侧都校准**：担心 L 混入误报时，对下侧也做校准，合起来是"conformal 包络"。高置信短名单用 conformal p 值加 BH 控制 FDR（[Jin & Candès JMLR 2023](https://jmlr.org/papers/v24/22-1176.html)）。

**四个命题**【推断】

- **覆盖穿透**：F\* ⊆ Ŝ 推出 M(F\*) ⊆ M(Ŝ)。
- **区间最紧**：区间的两个端点都可达。所以 Ramalingam、Park、Bastani 用抽象解释传播预测集（[arXiv 2405.15912](https://arxiv.org/abs/2405.15912)【预印本，未见接收】）时，在一般程序上会有的松弛，在单调 Datalog 上不存在。这是相对它的干净区别点。
- **有效性与推理精度无关**：打分可以来自 top-k 下界、少量 MC 样本或摊销 GNN，只影响 |V|。这是回应规模问题的主论据。
- **决策穿透**：F\* ∩ C ⊆ Ŝ（C 是目标在 M(U) 图上影响锥里的叶子）时，M(F\* \ R) ⊆ M(Ŝ \ R)。只有派生层覆盖推不出这一点，因为真值可能经由 Ŝ 之外的事实推出目标。如果直接以"漏切"作风险，修复集 R̂_λ 来自组合优化，对 λ 不单调，要用 LTT。最小修复集在 AND/OR 图上是 NP 难的（[Sheyner et al. S&P 2002](https://doi.org/10.1109/SECPRI.2002.1004377)；[Noel et al. ACSAC 2003](https://acsac.org/2003/abstracts/98.html)）。

**前提与短板**

- **单元数**：至少要 n ≥ 1/α − 1，覆盖上界约为 1−α + 1/(n+1)。AIT 的 8 个场景不够，同一场景的窗口在时间上相关。按场景分组的层次 conformal（[Dunn et al. JASA 2023](https://ideas.repec.org/a/taf/jnlasa/v118y2023i544p2491-2502.html)）能用上窗口，但组数仍然是场景数。
- **标签噪声**：离散型噪声下 conformal 偏保守，对抗型噪声下会失效（[Einbinder et al. JMLR 2024](https://jmlr.org/papers/v25/23-1549.html)）。
- **相近工作**：
  - Conformal Structured Prediction 在 DAG 上用整数规划构造集合，阈值不再单调（[ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/1868a3c73d0d2a44c42458575fa8514c-Abstract-Conference.html)）。本方案的嵌套族由包络保证单调，不需要整数规划。
  - CF-GNN、DAPS 做图节点分类上的 conformal（[arXiv 2305.14535](https://arxiv.org/abs/2305.14535)；TorchCP 已实现，[JMLR 2025](https://www.jmlr.org/beta/papers/v26/24-2141.html)），只作"无引擎 GNN + conformal"基线。两者的会议归属本轮没有核实。
  - COCOCO 在概念层和标签层联合做 conformal（[arXiv 2605.18202](https://arxiv.org/abs/2605.18202)【预印本，2026-05】），要在相关工作里区分。
- **安全领域锚点**：Transcend（[USENIX Security 2017](https://s2lab.cs.ucl.ac.uk/downloads/sec17-jordaney.pdf)）和 TRANSCENDENT（[IEEE S&P 2022](https://arxiv.org/abs/2010.03856)）用 conformal 检测概念漂移。
- **攻击图上的不确定性分析**：Nguyen、Palani、Nicol 利用单调性做不确定图上的可达性分析（[HotSoS 2017](https://doi.org/10.1145/3055305.3055308)）；Matthews 等在贝叶斯攻击图上比较采样方法（[arXiv 2103.10212](https://arxiv.org/abs/2103.10212)【预印本】）。两者都没有覆盖保证，也没有从遥测学习事实概率。

### 1.4 派生事实上怎样用校准指标

- **只在 M(U) \ M(L) 上算。** M(L) 里的事实 p=1 且为真，M(U) 之外的事实 p=0 且为假，把它们算进去会把 ECE 压低。
- **按谓词分开，并按"叶子溯源相同"的等价类去重或加权。** 第 5 轮的 72,560 个 netAccess 挂在约 30 个 execCode 下，有效样本量远小于名义数量。
- **置信区间用场景级或窗口块 bootstrap**，不用逐事实 bootstrap。
- **换估计器。** 每张图只有约 30 个 execCode，分箱 ECE 噪声大。改用 SmoothECE（[ICLR 2024](https://proceedings.iclr.cc/paper_files/paper/2024/hash/06cf4bae7ccb6ea37b968a394edc2e33-Abstract-Conference.html)，`relplot` 包），并报告 Brier 分解和 AUPRC。
- **事实层和派生层分开报告。** 条件独立的事实模型会过度自信（[van Krieken et al. ICML 2024](https://proceedings.mlr.press/v235/van-krieken24a.html)）。
- **派生层重校准只用于展示。** 可按谓词做保序回归（[Kuleshov & Liang NeurIPS 2015](https://papers.nips.cc/paper/5658-calibrated-structured-prediction)），但结果不再对应一个一致的事实分布，所以决策一律走 §1.3 的集合。

### 1.5 有效性指标全表

| 层面 | 指标 |
|---|---|
| 结构 | 规则实例违规率、良基有效率（只对无引擎基线有意义） |
| 事实层 | 分谓词 P/R/F1、AUPRC、Brier、SmoothECE；L 违例率、U 漏包率 |
| 派生层 | 分谓词相对 M(F\*) 的 P/R；按首次推导轮次分层的召回；按规则编号的 AND 节点 P/R |
| 目标层 | execCode 和 principalCompromised 的召回；每个目标的 AllCorrect |
| 覆盖与效率 | 名义覆盖减经验覆盖（按 §4 的四级分别报告）；实际 FNR 与 α 对比；包络宽度 \|M(U)\M(L)\|；\|V\|；按缺失模式的条件覆盖。\|V\| 与包络宽度之比就是"学习替验证省了多少" |
| 决策 | 稳健 choke point recall@k；修复集 Jaccard；真值漏切率（应 ≤ α）；过修成本；"验证预算—决策误差"曲线 |
| 时间 | 暴露驻留时间；修复确认延迟；陈旧 k 个窗口时的覆盖和修复集偏移；真值不变时待验证层的翻转率 |

## 2. 不完全数据

### 2.1 按事实类型建模缺失机制

| 事实 | 缺失或误差机制 | 处理方法 | L / U |
|---|---|---|---|
| hacl | 空闲服务没有流量，被观测到的概率随活跃度变化 | SAR 型 PU 学习（[Bekker et al. ECML PKDD 2019](https://arxiv.org/abs/1809.03207)） | L = 观测流；U = 策略 allow ∪ unknown |
| networkServiceInfo | 被动和主动观测互补（IMC 2007，见 03 报告） | 两个观测通道分别建模 | L = 有证据；U = 配置中的监听 |
| vulExists | NVD Not Scheduled（MNAR）；CPE 厂商名不一致超过 50% | 显式的缺失指示变量 | L 只用精确版本匹配；U 用版本范围匹配 |
| hasAccount | 只有部分主机有日志；EDR 覆盖缺口【厂商自述】 | 缺失指示加主机类型 | L = 日志中出现的登录；U = passwd 类配置 |

遮盖实验按这些机制生成。覆盖要按缺失模式分别报告，做法参照 Zaffran 等（[ICML 2023](https://proceedings.mlr.press/v202/zaffran23a.html)）。

### 2.2 本地数据核实（只读）

**AIT 的漏洞真值是合成的。**
- `/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/vulnerability_sampling.json` 记录：probability=0.1，seed=42，candidate_units=10,590，selected_units=1,093，selected_fact_count=1,134。
- 抽样单元是"主机+程序+版本+CVE"，抽中与否由哈希决定（`/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data_preprocessing/sampling.py`）。
- 推论【推断】：遥测对 vulExists 没有预测信号。AIT 只能检验 hacl、服务、账户三类事实的学习。漏洞层只能当已知输入或纯先验，或者在合成族里注入"扫描器观测"后再学。这一点要写进数据卡，否则会被质疑为泄漏。
- 反过来，漏洞层真值按构造是精确的，适合做覆盖的经验检验。

**现有 40 万节点图是漏洞维度的上界。**
- `/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/MulVAL/README.txt` 写明 `generate_topology_graphs.py`"使用全部已有漏洞候选，不执行 10% 抽样"。所以这张图在漏洞维度上约等于 M(U_vul)，可以直接当溯源电路用。
- hacl 维度用的是配置判定为 allow 的关系。如果把 unknown 也放进 U，需要重算一次，规模未知。

**可达性记录的状态分布。**
- 数据来自 `/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/ait_gnn/cns.sqlite` 的 accessibility 表，192 个窗口去重后共 5,883 条：

  | 状态 | 条数 | 占比 |
  |---|---|---|
  | allow | 440 | 7.5% |
  | deny | 341 | 5.8% |
  | unknown | 5,102（流量端点 3,414，配置服务 1,688） | 86.7% |

- 去重后的观测流键为 3,489 个。
- 包络宽度主要由 unknown 决定。这是端点级口径，不能和 GraphML 里 74,473 个 hacl 叶子直接对比。

**标签噪声**：AIT 的 F\* 来自配置解析，用 Batfish 交叉核对。合成族的 F\* 按构造精确，用来测 L 违例率和 U 漏包率。

## 3. 动态

**真值动态和观测动态要分开说。** AIT 只有观测动态。真值动态的来源：

- **CAGE 4**：任务阶段改变通信策略。
- **CAGE 2**：本地 `/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/cage-challenge-2-main/CybORG/CybORG/CybORG.py` 中 `get_agent_state` 的文档写着"Set as 'True' to get the true-state"；`Agents/Wrappers/TrueTableWrapper.py` 提供 `get_table()`【本地核实】。真值是否足以生成 MulVAL 事实，未核实。
- **CAM-LDS v2**：7 个场景、34 次运行，每台主机有 configs 和 facts.json，场景 4 包含"Modify Firewall Rules"。但页面没说是否附带防火墙规则文件，也没说是否有改动前后的配置；而且没有模拟良性用户活动（[Zenodo 18861762](https://zenodo.org/records/18861762)；IJIS 2026）。

**在线后验更新。**
- 用公共随机数：每个候选事实跨窗口复用同一个均匀随机数，相邻窗口的后验差就只反映证据变化。`sampling.py` 的 stable_hash 可以直接沿用。
- U 不变时只重新传播叶子的位向量，秒级。
- U 变化时，用原样运行的 ThreatWeaver 或 MulVAL 重算 M(U)。

**在线校准。**
- CybORG 里每步都有真值，可用 ACI（[NeurIPS 2021](https://proceedings.neurips.cc/paper/2021/hash/0d441de75945e5acbc865406fc9a2559-Abstract.html)）。
- 部署时只有对待验证层的验证结果作为标签，属于 semi-bandit 反馈，ACI 直接用会有偏。可借：
  - Ge、Bastani、Bastani（[arXiv 2405.13268](https://arxiv.org/abs/2405.13268)，假设 i.i.d.）；
  - Yang、Kim、Park（[ICLR 2026](https://arxiv.org/abs/2604.17984)，对抗设定）。
- 这一节可以写成"待验证 → 验证 → 回传 → 重校准"的闭环，对上 04 报告的需求 2。"陈旧 k 个窗口时的覆盖"一项则直接回答 DeepStage 对"静态、预计算"的批评。

## 4. 泛化

### 4.1 保证随漂移有序退化

| 部分 | 漂移下是否成立 |
|---|---|
| 推导层（34 条规则） | 永远成立，零泛化误差 |
| 包络 | 只要 L、U 的观测假设在新环境里仍然对，就成立 |
| conformal 覆盖 | 只在可交换时成立 |
| 学习的概率和 \|V\| | 会退化，这是唯一需要"泛化"的部分 |

### 4.2 做法

1. **事实模型先做成局部、与拓扑无关的逐候选分类器。**
   - 特征用标准化的局部证据：NetFlow 标准特征集（[Sarhan et al. arXiv 2101.11315](https://arxiv.org/abs/2101.11315)）、端口、CPE、区域角色、日志有无。不用 ID 和 IP 作特征。
   - 再用 GraIL/NBFNet/ULTRA 式的消息传递刻画区域级相关，并做"去掉消息传递"的消融。
2. **领域随机化的重点放在观测模型上**：活跃度、扫描漏报、日志覆盖、NVD 缺失率都要随机化，而不只是随机化拓扑。
3. **四级阶梯**，每级都报告覆盖缺口和 |V|：

   | 级 | 数据 | 能声称 | 覆盖保证 |
   |---|---|---|---|
   | 1 | AIT 八场景留一 | 同族未见实例 | 只有经验覆盖 |
   | 2 | 留出合成族 | 跨生成器泛化 | 族内有保证；跨族用鲁棒 conformal |
   | 3 | CAM-LDS | 跨拓扑、跨软件栈、跨观测分布 | 只有经验覆盖 |
   | 4 | CybORG CAGE 2/4 | 真值动态 | episode 层面有保证；在线用 ACI |

4. **跨族覆盖**：用鲁棒 conformal，它在 f-散度球内的任意测试分布上都保证覆盖（[Cauchois et al. JASA 2024](https://arxiv.org/abs/2008.04267)）。球半径 ρ 用"留一合成族"时实际观察到的漂移来标定。加权 conformal 的网络级密度比在单元很少时方差会很大【推断】。
5. **越界检测与回退**：用 Transcend 式 conformal evaluator 检测越界。触发时把待验证层退回整个 M(U) \ M(L)，并在论文中报告触发率。
6. **LANL**：没有 F\*，只用于拟合观测模型参数，以及做无标签的一致性检查，例如 flowSeen ⊆ U 的违例率。
7. **评估协议**：参照 GOOD 区分协变量漂移和概念漂移（[NeurIPS 2022 D&B](https://arxiv.org/abs/2206.08452)）。

## 5. 工具清单

| 用途 | 首选 | 备选或对照 | 本地状态 |
|---|---|---|---|
| 精确推导 | MulVAL + XSB 5.0 | Soufflé（需与 XSB 做差分检验）；ThreatWeaver 原样运行 | 已编译 |
| 批量可能世界 | 在 M(U) 图上做位向量 Horn 传播（自写，NumPy 或 PyTorch） | Ascent；Soufflé 加世界编号列；XSB MCINTYRE | 待写；MCINTYRE 有源码 |
| 概率逻辑对照 | ProbLog 2 | Scallop、Lobster、PITA | PITA 未编译 |
| 弱监督梯度 | 有标签时直接监督（合成、CybORG） | ISED；Scallop `difftopkproofs` | — |
| 风险控制 | MAPIE（CRC/RCPS/LTT）；嵌套族 split conformal 自写 | TorchCP（DAPS、SNAPS、CF-GNN 基线）；crepes（Mondrian） | 未安装 |
| 校准 | relplot（SmoothECE） | torchmetrics | — |
| 真值核对 | Batfish | — | — |

## 6. 建议做的事

**Stage 0（至 2027-02）**

1. 写位向量传播，并做 20 个随机 F 的子图等价检验。同时实测 MulVAL 跑 M(U) 的耗时，这也是 README 里的未核实项。
2. 用三种真实缺失机制生成遮盖。
3. 在评估接口里加入覆盖、FNR、|V|、漏切率和条件覆盖。
4. 在数据卡里写明"AIT 漏洞层是合成真值"。

**A 检查点（2027-04-30）前，建议新增两条判据**【建议】

- 在留出合成族上，CRC 的实际 execCode FNR ≤ α，而且 |V| / |M(U)\M(L)| 的场景级 bootstrap 上界 < 1。
- 报告 CAM-LDS 上的覆盖缺口。如果缺口很大，主张收缩为"同族有保证 + 跨源经验覆盖 + 越界回退"。

## 7. 风险与未核实

- 位向量传播与 MulVAL 子图等价、规模估算都是推断，要先做检验。
- 没找到"conformal + 逻辑攻击图 / 递归 Datalog"的已接收工作（检索不穷尽），最近的两篇都是预印本。
- 以下几点没有核实：CF-GNN 和 DAPS 的会议归属；ProbLog 的 `fsdd` 是否即 Tp-compilation；Scallop 的 `samplekproofs` 语义（只见于镜像文档）；CAM-LDS 是否带防火墙规则和改动前后的配置（需要下载，未经许可没下载）；CAGE 2 真值是否足以生成 MulVAL 事实。
- 决策穿透需要锥内事实层被覆盖，可能让 V 偏大。如果偏大，就只对目标做派生层覆盖，漏切率另外用 LTT 控制。
