# 论文A 实验设计 工具 与拆分

> 2026-11-14，第 05 轮综合报告，依据 `调研笔记/` 的五份笔记和主会话核实结果；本地核对只读，没有运行实验，没有向外部服务提供个人信息。只展开需求 1、4、7。
> 笔记简称：〔生成〕B_reliable_generation；〔决策〕A_decision_layer；〔修复〕A_remediation_layer；〔agent〕C_agent_role；〔拆分〕D_paper_split。外部文献 [n] 见第 10 节。
> 标注：【已接收】【预印本】【官方】【本地核实】【推断】【未核实】【推测】（按往届外推的日期）。所有"命题"和化归都是【推断，需在文中给出正式证明】。

## 0. BLUF

1. **接入论文 A**：A 写成一条流水线：防守方观测 → 按事实类型建模缺失机制 → 事实层后验 → M(U) 图上的位向量传播（与 XSB 做差分检验）→ conformal 三层输出（已证明 / 带覆盖保证的待验证 / 排除）→ 不确定性下的稳健修复 → 决策指标。
   - 需求 7 是前半段；需求 4 是四级泛化阶梯，加上"保证随漂移有序退化、最坏退回包络"；需求 1 是后半段：先由包络认证必修项和 choke point，再沿嵌套修复路径对漏切率做 CRC。
   - 复杂度：目标相关子图里只要有规则 0 节点，即使每个动作只删一条事实，最小修复也是 NP 难。
2. **实验与工具**：共 17 项实验。X1（包络有多松）在 Stage 0 最先做，2027-01-31 前出 AIT 和合成族的结果；若 OPT(U)/OPT(F\*) 的中位数 < 1.2，就止损，A 收缩为"带保证的状态估计 + 包络认证 + 基准"。
   - A 检查点的主判据改为"等漏切率下的修复代价"和"等预算 regret"，另加覆盖判据；recall@k 和 Jaccard 降为次要指标。
   - 主要工具：MulVAL/XSB、自写位向量传播器、MAPIE、PySAT/RC2、OR-Tools CP-SAT、HiGHS、Batfish、CybORG；本地 CybORG-main 是 CAGE 3 版本，CAGE 4 要另行接入【本地核实】。
3. **拆分**：采用方案 Ⅱ：主文 A（方法 + 决策，需求 1、4、7）+ A-Bench（共享事实层的评测基准，A、B 共用，首投 NeurIPS 2027 E&D，约 2027-05【推测】）。主文过 2027-06 底的 AAAI 门槛就投 AAAI-28，接收后按方案 Ⅲ 写期刊扩展版（补全需求 4、7，加入需求 2）；不过门槛就直接投 TDSC/TIFS。需求 3 归论文 B。
4. **生成部分与 agent**：重点做分层可靠性、缺失机制、事实层采样、三层输出、泛化阶梯和陈旧度。不让 agent 生成图；LLM 只当"证据规范化器"，只打分、只向 U 加候选，所以包络和覆盖保证都不变。另加两条 LLM 基线。这样做对 TDSC/TIFS 小幅加分，对 AAAI 没有帮助。完整的 agent 系统拆成单独的论文 C。

## 1. 论文 A 的整体结构

### 1.1 流水线与需求

```
防守方观测 O（流、端口/服务证据、资产清单/CPE、日志源有无、拉取到的配置；不含真值接口）
 → M1 按事实类型建模缺失，构造 L ⊆ F* ⊆ U        [需求 7；G3 G6 G7]
 → M2 事实层后验 q(F|O)：逐候选打分 + 消息传递    [需求 7、4；G2 G4]
 → M3 M(U) 上的位向量传播，与 XSB 差分检验         [需求 7；G1]
 → M4 三层输出：M(L) / V（带覆盖保证）/ 排除       [需求 7；G2 G4 G5]
 → M5 稳健修复：认证 → 嵌套路径 → 漏切 CRC → 证书  [需求 1；X1 R1–R5 R7]
 → M6 补采建议：类别级 EVSI                        [需求 1、7；R6]
 → 决策指标：等漏切代价、等预算 regret、choke 排序
四级泛化阶梯贯穿全线，越界时退回包络               [需求 4]
```

**需求 2、3**：需求 2 以后接在 V 上，做"待验证 → 验证 → 回传 → 重校准"闭环〔生成 §3；决策 §2.3–2.4〕；需求 3 归论文 B。

### 1.2 核心命题

全部【推断，需在文中给出正式证明】。正文放 T1–T5：

| 编号 | 内容 | 出处 |
|---|---|---|
| T1 包络夹逼 | L ⊆ F\* ⊆ U 时，M(L) ⊆ M(F\*) ⊆ M(U)；对任意 R，ρ(L,R) ≤ ρ(F\*,R) ≤ ρ(U,R)；OPT(L) ≤ OPT(F\*) ≤ OPT(U) | 〔决策 命题 1〕 |
| T2 覆盖穿透 | 事实层覆盖直接传到派生层；conformal 对任何冻结的打分都有效，近似推理只影响 \|V\| | 〔生成 §1.3〕 |
| T3 两层认证 | L 认证必修项；U 认证单点 choke point 和已证明安全的目标；纯鲁棒最优 = OPT(U) | 〔决策 命题 2、3〕 |
| T4 复杂度地图 | 见 §3.3 | 〔修复 §1.2.4〕 |
| T5 决策校准 | 嵌套路径 + CRC 得 E[漏切] ≤ α（P2）；不比按锥内覆盖校准更保守（P3） | 〔修复 §2.5〕 |

附录放五条：T6 区间最紧（[M(L), M(U)] 是 {M(F) : L ⊆ F ⊆ U} 的最紧区间〔生成 §1.3〕）；T7 后验保证不等于频率保证（P4〔修复 §2.3〕）；T8 残余证书（P5）；T9 闭包编码对环正确〔决策 命题 5〕；T10 单调安全接口下保证保持（§6，只在做 L2 时）。

## 2. 生成部分：动态、不完全数据下的可靠性与泛化（需求 7、4）

**结论**：可靠性分层写，每层保证强度不同；图由"事实层采样 + 精确推导 + conformal"生成，不由神经网络或 LLM 端到端生成；泛化论点是推导层没有泛化误差、包络对任何漂移都成立、只有学习部分会退化〔生成 §0、§4.1〕。

### 2.1 分层可靠性

| 层 | 含义（相对独立真值 F\*） | 保证与前提 |
|---|---|---|
| R0 结构有效 | 每个 AND 节点都是 25 条生效规则之一的合法实例 | 构造：推导由 MulVAL 完成或在其图上传播 |
| R1 良基 | 每个派生事实都有从叶子出发的推导 | 构造：从全零求最小不动点 |
| R2 包络 | M(L) ⊆ M(F\*) ⊆ M(U) | 确定性：L ⊆ F\* ⊆ U |
| R3 覆盖 | P(目标真值 ⊆ M(Ŝ)) ≥ 1−α，或 E[漏报率] ≤ α | 有限样本：校准单元可交换 |
| R4 校准 | p(d) 与真值一致 | 经验指标 |
| R5 决策有效 | 修复在真值上切断目标 | 有限样本（§3.4） |
| R6 时效 | 暴露驻留时间、陈旧时的覆盖衰减 | 经验指标 |

"带保证"只指 R0–R3 和 R5，不拿 ECE 支撑"保证"〔生成 §1.1〕。

### 2.2 不完全数据：按事实类型建模缺失

| 事实 | 缺失或误差机制 | 建模 | L | U |
|---|---|---|---|---|
| hacl | 空闲服务没有流量 | SAR 型 PU 学习 [18] | 观测到的流 | 策略 allow ∪ unknown |
| networkServiceInfo | 被动、主动观测互补 | 两个观测通道分别建模 | 有证据的服务 | 配置中的监听 |
| vulExists | NVD Not Scheduled 造成 MNAR；CPE 厂商名超过 50% 不一致 | 显式缺失指示变量 | 精确版本匹配 | 版本范围匹配 |
| hasAccount | 只有部分主机有日志 | 缺失指示 + 主机类型 | 日志里的登录 | passwd 类配置 |

出处：〔生成 §2.1〕。覆盖按缺失模式分层报告，参照 [19]。

AIT 有三条本地事实，要写进数据卡【本地核实】：
- **漏洞真值是合成的**：`data/vulnerability_sampling.json` 记录 probability=0.1、seed=42，从 10,590 个候选单元中抽中 1,093 个。遥测对 vulExists 没有预测信号，AIT 只能检验 hacl、服务、账户；漏洞层只当已知输入或先验，用于负对照（G6）和 EVSI 校准检验（R6）。
- **现有 40 万节点图约等于 M(U_vul)**（`MulVAL/README.txt`）；**包络宽度主要来自 unknown**，accessibility 去重后 5,883 条里 unknown 占 86.7%〔生成 §2.2〕。

### 2.3 推导：事实层采样 + 位向量传播

- **为什么可行**：规则没有否定，所以对任意 F ⊆ U，最小不动点都良定。每个样本都是一张有效、良基的完整图，派生边缘概率可以用样本均值无偏估计〔生成 §1.2〕。
- **为什么不用精确推理**：基准图有 406,935 个节点，全部 execCode 落在共 3,530 个节点的两个 SCC 里，ProbLog、PITA 的精确编译大概率扛不住【推断】；Scallop/Lobster 的 top-k 只给下界，都只作基线。
- **做法**：用 MulVAL 跑一次 U，把 M(U) 的 AND/OR 图当溯源电路；每个节点存一个位向量，AND 取按位与、OR 取按位或，从全零迭代到不动点 [20][21]。64 个阈值 λ 可以各当一个"世界"，一次传播得到全部 M(Ŝ_λ)。
- **规模**：16,384 个世界约为秒级【推断，未实测】。按 Hoeffding 界（δ = 0.05、精度 ±0.05），单个派生事实要 738 个样本，37 个目标同时成立要 1,460 个。
- **G1 差分检验**：随机抽 20 个 F，用 XSB 直接跑，与传播结果逐元素比对。轨迹里可能混有无根据的节点（本地导出时剔除过 1 条未证实的 execCode），从全零传播会去掉它们。

### 2.4 conformal 三层输出

- **构造**：嵌套族 Ŝ_λ = L ∪ {f ∈ U\L : p(f) ≥ λ}，由单调性，M(Ŝ_λ) 从 M(L) 嵌套增长到 M(U)。校准单元是"一张网络在一个窗口的快照"，目标取 execCode、principalCompromised 和关键资产的 canAccessHost。目标漏报率随 λ 单调，直接用 CRC [12]；要高概率保证时用 LTT [13]（MAPIE 都已实现）。
- **三层**：已证明层 M(L)（确定性）；待验证层 V = M(Ŝ_λ̂)\M(L)（带覆盖保证，按 p(d) 排序交给需求 2）；排除层 M(U)\M(Ŝ_λ̂)。
- **注意**：目标层覆盖推不出修复有效，因为真值可能经由 Ŝ 之外的事实推出目标，所以决策在 §3.4 单独校准〔修复 §2.4〕。
- **单元数**：CRC 在 α = 0.1 时至少要 9 个可交换单元，α = 0.05 时要 19 个；AIT 只有 8 个场景，λ̂ 只能在合成族和 CybORG 上校准。
- **校准指标**：只在 M(U)\M(L) 上按谓词算，按叶子溯源去重；用 SmoothECE [22]、Brier、AUPRC；事实层与派生层分开报，因为条件独立的事实模型会过度自信 [23]。
- **区分**：Ramalingam 等 [16] 的抽象解释式传播在一般程序上有松弛，T6 说明单调 Datalog 上没有。

### 2.5 动态

- **两种动态要分开**：AIT 只有观测动态；真值动态来自 CAGE 4（任务阶段改变通信策略）和 CAGE 2（`get_agent_state('True')`【本地核实】）。CAM-LDS 场景 4 有"Modify Firewall Rules"，有无改动前后的配置【未核实】。
- **在线后验**：用公共随机数（每个候选事实跨窗口复用同一个随机数，沿用 `sampling.py` 的 stable_hash）；U 不变时只重传叶子，U 变化时重跑 MulVAL。
- **在线校准**：CybORG 里每步都有真值，可以用 ACI [15]。部署时标签只来自验证结果，属于 semi-bandit 反馈，ACI 直接用会有偏，这部分留给需求 2。
- **指标**：陈旧 k 个窗口时的覆盖衰减和修复集偏移；真值不变时待验证层的翻转率。

### 2.6 泛化，以及只用防守方拿得到的观测（需求 4）

**观测契约**【推断，建议写进方法节】：特征只用标准化的局部证据（NetFlow 标准特征 [35]、端口、CPE、区域角色、日志源有无），不用主机 ID 和 IP；不接触任何真值接口（`data/GroundTruth/`、CybORG 的 true-state、生成器内部状态）；CybORG 只用 Blue 的观测，并通过封装层审计（CAGE 4 的"忙碌标志"，见 04 报告）；基线拿同一份 O。

**保证随漂移有序退化**〔生成 §4.1〕：推导层（25 条生效规则）永远成立；包络在观测假设仍成立时成立；覆盖只在可交换时成立；只有学到的概率和 |V| 会退化。

**做法**〔生成 §4.2〕：
1. 先做局部、与拓扑无关的逐候选分类器，再加 GraIL/NBFNet/ULTRA 式消息传递，并做去掉它的消融。
2. 领域随机化放在观测模型上：活跃度、扫描漏报、日志覆盖、NVD 缺失率。
3. 跨族覆盖用鲁棒 conformal [14]，球半径按"留一合成族"实测的漂移定。
4. 用 Transcend 式检测器 [34] 判断越界，触发时 V 退回整个 M(U)\M(L)，报告触发率。
5. 按 GOOD [36] 区分协变量漂移和概念漂移；LANL 没有 F\*，只用来拟合观测模型。

**四级阶梯**：

| 级 | 数据 | 能声称 | 覆盖保证 |
|---|---|---|---|
| 1 | AIT 八场景留一 | 同族未见实例 | 只有经验覆盖 |
| 2 | 留出合成族 | 跨生成器 | 族内有保证；跨族用鲁棒 conformal |
| 3 | CAM-LDS | 跨拓扑、跨软件栈、跨观测分布 | 只有经验覆盖；没有模拟良性用户，观测漂移大于拓扑差异 |
| 4 | CybORG CAGE 2/4 | 真值动态 | episode 级有保证；在线用 ACI |

## 3. 决策部分：不确定性下的稳健修复（需求 1）

**结论**：先用包络认证，再用"嵌套修复路径 + 漏切率 CRC"（决策校准 D9）给出频率保证。卖点是"保证之下比纯鲁棒解 R_U 省多少"，所以 X1 先量这个空间〔修复 §0、§6〕。

### 3.1 形式化与认证

- **记号**：动作 a 的代价为 c_a，执行后删除事实集 Δ(a)。修复 R 有效当且仅当 T ∩ M(F\Δ(R)) = ∅。残余 ρ 是仍可达目标的加权数，漏切 m = 1[ρ > 0]。
- **设定**：预算设定为主，对应"修复产能有限"（c(R) ≤ B，最小化 E[ρ(F\*, R)]）；全断设定为辅（P(m = 1) ≤ α，最小化代价）。
- **动作目录**：单事实档（删 hacl；按主机加 CVE 打补丁）；成组档（停服务、删账户、按软件包打补丁、按区域对封锁，即 CAGE 4 的 BlockTrafficZone）。
- **输出**：修复集、残余证书、choke 排序（后验包含概率）、补采建议。
- **认证**（T1、T3）：R_U 安全但会过修；认证每个动作只需一次 what-if 闭包，这是增量引擎的用途，不作速度主张。

### 3.2 近邻工作

- 确定性求解层继承 Homer & Ou [3]。Durkota 等 [4] 只扰动参数、不扰动结构，不能说它做过事实层鲁棒。
- 最近邻是 Almohri 等 [5]（连通性概率），但概率是手设的，没有包络，也不从遥测学习。k-zero-day [6] 作 D7 基线，AssetRank [7] 作 choke 基线，Borrero 等 [8] 是"边拦截边学习"的先例。
- 动机：Sommestad & Sandström [27] 发现 MulVAL 预测与演练结果对照时准确度很弱。
- **TDSC 2025 的贝叶斯攻击图论文 [33] 可能是最近的已发表工作，投稿前必须读全文并区分**，本报告不推测其内容。

### 3.3 复杂度

**采用〔修复〕的保守结论**：
- 〔决策〕命题 4a 的多项式条件不充分。一个 AND 节点里有两个以上可删叶子、共享关系又交叉时，流网络会引入原图不存在的路径，算出的最优值偏大（反例见〔修复 §1.2.1〕）。
- **规则 0** 的实际内容是"主体被攻陷后，他有账户的机器也被攻陷"，即 `execCode(Host, Perm) :- principalCompromised(Victim), hasAccount(Victim, Host, Perm), canAccessHost(Host)`【本地核实】。它有两个派生前提，是非线性规则。
- 〔修复 §1.2.2〕借规则 0 把最小顶点覆盖化归到单事实最小修复：每个目标的推出同时依赖两台主机各自的外部暴露事实。所以目标相关子图里有规则 0 节点时，问题 NP 难，近似难度不低于顶点覆盖。
- 一般情形 NP 难的引用用 Jha、Sheyner、Wing [1]（与最小碰撞集多项式等价），不引 Noel 等 ACSAC 2003 [2]，后者摘要只说依赖图表示是低阶多项式复杂度。

| 动作目录 \ 目标相关子图里的规则 0 节点数 k | k = 0（线性片段） | k 有界 | k 无界 |
|---|---|---|---|
| 单事实、单头、可删叶子不交叉（删 hacl；按主机加 CVE 打补丁；服务、账户不可删） | 多项式：拆点图上求最大流 | FPT：O(2^k · T_maxflow) | NP 难、APX 难 |
| 单事实，但有交叉共享或多头可删叶子（停服务、删账户） | 朴素流编码失效；是否 NP 难**未证** | 同左 | NP 难 |
| 成组动作（区域对封锁、按软件包打补丁） | NP 难；继承 label cut 的难近似性，有 O(√m) 近似 [10] | 同左 | 同左 |
| 不限于 MulVAL 规则的一般 AND/OR 图 | — | — | 等价于对偶电路上的 MMSA，难近似 [11]；因子要引 Dinur–Safra（只见二手转述） |

**补充**：规则 2 的"漏洞 × 服务"是完全二部结构，常用动作目录落在第一行。只有"最小代价"难，"极小"修复可逐个删动作做闭包检查，多项式求出。多场景 SAA 的复杂度未定；有"业务流必须可达"的正向约束时，要用 clingo 或 level-mapping MILP〔决策 命题 5〕。

**实际规模**【推断，未实测】：russellmitchell 图上 k = 21；CAGE 4 只有 9 个子网，区域对动作至多 72 个，精确 MILP 可解〔修复 §1.2.3〕；剪枝后每个世界约数百到两千个变量，复制 1,000 个场景后到 10⁵–10⁶，是 CP-SAT 的压力区间。unknown hacl 放进 U 后要重测（X1）。AAAI 路线的形式化结果写成"复杂度地图 + 以 k 为参数的 FPT + 实测的 k"，参照 [9]。

### 3.4 不确定性下的稳健决策

| 规则 | 保证 | 代价 |
|---|---|---|
| D1 包络鲁棒 R_U（切断 M(U) 的最小修复） | 确定性（包络成立时） | 最高 |
| D2 只信 M(L)；D3 MAP 插值 | 无 | 最低 / 中 |
| D4–D6 SAA 期望、机会约束、CVaR | 只在后验 q 下成立 | 随水平单调 |
| D7 Γ-鲁棒（k-zero-day 式） | 在 Γ 预算集内确定性成立 | 随 Γ 单调 |
| D8 在 M(Ŝ_λ̂) 上求鲁棒修复 | 频率意义 | 偏保守 |
| **D9 决策校准（推荐）** | 频率意义：E[m] ≤ α | 有保证者中最省 |

**D9 的步骤**〔修复 §2.4〕：
1. 取保守度网格 θ_1 < … < θ_J，推荐用机会约束水平 β（它用到后验里事实之间的相关性）。
2. 强制嵌套：R_{θ_j} = R_{θ_{j−1}} ∪ 最小增量，用增量 MaxSAT 或 CP-SAT 热启动；最后一步补到能切断 M(U)。
3. 损失取真值漏切 m(F\*_i, R_θ(O_i))：嵌套使它随 θ 不增，包络使终点为 0，正是 CRC 要的两个条件。
4. 在合成族或 CAGE 4 的校准网络上选 θ̂；要高概率保证时改用 LTT。
5. 加 split conformal 残余证书，即"以 ≥ 90% 的概率，修复后仍可达的皇冠资产目标至多 X 个"。

**要点**：
- P3：按漏切校准不比按覆盖校准更保守。
- P4：场景法在 N ≥ (|A| ln2 + ln(1/β))/ε 时只保证"后验"漏切 ≤ ε（|A| = 200、ε = 0.1 时 N = 1,456）。后验误设时对真值不构成保证，所以 R2 必做。
- 包络被破坏时，退化量不超过违例单元的比例【推断】，由 G7 检验。
- 思路最近的是 Conformal Decision Theory [17]（在线设定；D9 是批量设定）。SAA 间隙用 Mak–Morton–Wood 多重复制 [24]，配合 stable_hash 做公共随机数。
- 最大风险：后验一般时 θ̂ 会被推到接近 R_U，保证成立却没有用处〔修复 §6〕。

### 3.5 下一步补哪类数据，以及 DFL 的位置

**补采**〔修复 §3〕：动作分四类（拉取某区域的防火墙/ACL 配置、查询某主机的资产清单、补全某 CVE 的元数据、账户审计）。EVSI 按"后验样本在 U_g ∩ 目标锥上的投影"分组重解来估计，按 EVSI/κ 贪心选，非短视版本用 HEC [25]。EVPI 是"全部补齐"的上限，VSS 回答"为什么不直接用 MAP 补全"〔决策 §1.3〕。AIT 漏洞层先验恰好正确，适合检验 EVSI 是否校准。

**DFL**：主线用"先估计再优化 + 一维保守度校准"，DFL 只作消融〔修复 §2.6〕：未知量在约束里，SPO+ 不适用；设定正确时先估计再优化随机占优 [26]【预印本】；DFL 会破坏校准。

## 4. 实验设计

### 4.1 公共设置

**数据与真值**：合成多族（AIT 式三区、NASim 式、流量优先 SBM）按构造给出精确 F\*，是校准和主体统计的来源；AIT 和 CAM-LDS（Zenodo 18861762）的用法与限制见 §2.2、§2.6；CAGE 4 本地没有，要写真值转换器；CAGE 2 有 `get_agent_state('True')`，但没有防火墙或补丁动作。`data/GroundTruth/graphml` 由观测窗口生成，属于 M(E(T)) 一类，不能当真值〔修复 §7〕。

**统计代号**〔决策 §3.0；修复 §1.3、§5〕：
- **CB**：场景或网络级 cluster bootstrap 10,000 次，求配对差值的 95% CI；有训练种子时用两层。
- **SF**：AIT 精确符号翻转检验（2^8 = 256 种，单侧最小 p = 1/256），逐场景报告；AIT 不用 bootstrap 下界作判据。
- **RS100**：按网络随机重分 100 次。**CP**：Clopper–Pearson；观测 0.10 时单侧 95% 上界在 n = 200 约 0.142、n = 50 约 0.199，所以测试网络至少 200 个。**H**：Wilcoxon + Holm（次要终点）。**EQ**：等价性检验。
- **规模**：合成每族 ≥ 50 个网络，CAGE 4 ≥ 50 个拓扑，CybORG ≥ 20 个种子，学习模型 ≥ 5 个训练种子；主终点在 Stage 0 预注册。

### 4.2 总表

优先级：P0 = Stage 0 内；P1 = A 检查点（2027-04-30）前必做；P2 = 主文必做；P3 = 附录、期刊版或可选。

| 编号 | 优先级 | 需求 | 数据 | 真值 | 基线或对照 | 指标 | 统计 | 止损或通过判据 |
|---|---|---|---|---|---|---|---|---|
| **X1 包络松紧闸门**〔修复 X1〕 | **P0**：AIT 与合成族 2027-01-31 前；CAGE 4 等转换器 | 1（兼 7） | AIT 8 场景、合成族、CAGE 4 | 冻结 10% 漏洞 + 配置 hacl 重建 M(F\*)；allow ∪ unknown 重建 M(U) | M(L)、M(U)、现有 40 万节点图 | OPT(U)/OPT(F\*)；OPT(F\*)/OPT(L)；等预算下 R_U 的 regret；\|T ∩ (M(U)\M(L))\|；k | 逐场景 + 中位数 | **中位数 OPT(U)/OPT(F\*) < 1.2 即止损**，学习层不作决策主张（〔修复〕建议的阈值，需预注册） |
| G1 传播差分检验 | P0 | 7 | 随机 20 个 F ⊆ U | XSB 直接跑 | — | 逐元素一致率；MulVAL 跑 M(U) 的耗时 | 逐例 | 不一致必须修到 0 |
| G2 三层输出覆盖 | P1 | 7 | 合成族、CybORG；AIT、CAM-LDS 只报经验值 | F\* | 只用 L；只用 U；B9；B10（加 CF-GNN/DAPS）；B11 | execCode FNR 对比 α；\|V\| 与包络宽度之比；SmoothECE；L 违例率、U 漏包率 | RS100、CB | **检查点覆盖判据**：留出合成族上 FNR ≤ α，且 \|V\| 与包络宽度之比的上界 < 1 |
| G3 缺失机制与观测比例 | P1 | 7 | 合成族、AIT | F\* | 随机遮盖 | 按缺失模式的条件覆盖；遮盖 10%–90% 时的 regret | CB、H | 标出学习有效区间；覆盖不足的模式写进局限 |
| G4 四级泛化阶梯 | 至少一个跨源级为 P1，其余为 P2 | 4 | §2.6 的四级 | F\* | 同 G2；去掉消息传递 | 各级覆盖缺口；\|V\|；越界回退触发率 | 级 1 用 SF；级 2、4 用 CB | 跨源缺口大则收缩为"同族有保证 + 跨源经验覆盖 + 回退" |
| G5 动态与陈旧 | P2 | 4、7 | CAGE 4、CAGE 2、AIT 窗口 | CybORG 逐步真值 | 沿用上一窗口；不用公共随机数 | 陈旧时的覆盖衰减；真值不变时的翻转率 | CB | 翻转率 ≤ 5%（建议值） |
| G6 AIT 漏洞层负对照〔修复 X5〕 | P1 | 7（泄漏审计） | AIT，vulExists 设为未知 | 冻结的 10% 抽样 | 先验 0.1 | 漏洞维度的 regret、AUPRC | EQ（±5%） | **学习显著优于先验即判为泄漏，停下排查** |
| G7 包络假设被破坏 | P2 | 7、1 | 合成族 | F\* | — | L 注入 1–5% 假阳性后认证精确率与 D9 漏切的退化 | CB | 退化超过违例比例时修正命题 |
| R1 决策校准〔修复 X2〕 | P1 | 1 | 合成族、CAGE 4；训练/校准/测试至少 50/50/200；α ∈ {0.05, 0.1, 0.2} | 对 F\*\Δ(R) 重跑 MulVAL | D1–D8 | 测试漏切率；c(R)/OPT(U)；c(R)/OPT(F\*) | RS100、CP | 漏切均值 ≤ α；**D9 相对 D1 省下的代价，CB 下界 > 0** |
| R2 后验误设〔修复 X3〕 | P1 | 1 | 同 R1 | F\* | D5 的名义 β | τ ∈ {0.5, 1, 2}、打乱相关性、SAR→MNAR 下的实际漏切；回退比例 | RS100、CP | D5 实际漏切明显 > β，而 D9 仍 ≤ α |
| R3 基线全表与 choke〔决策 E1；修复 X9〕 | P1 | 1 | 全部 | F\* | B1–B14、UB | 主：等预算归一化 regret、等漏切代价比。次：tie-aware recall@k（真值 I\*_k）、NDCG@k、最近最优 Jaccard、过修比 | CB、H；AIT 用 SF | **检查点决策判据**：同信息量对照下，regret 改进的 CB 下界 > 0 |
| R4 复杂度与可扩展性〔修复 X8；决策 E2〕 | P2；走 AAAI 时为 P1，06 底前完成 | 1 | 调 k 和动作粒度的合成族、交叉反例族、AIT 全图、CAGE 4 | 精确最优 | RC2、CP-SAT、HiGHS、Gurobi、最大流 | 时间、间隙；线性片段上最大流与 MaxSAT 逐例对拍；交叉族上朴素流的误差；FPT 随 k 的曲线 | 逐例 | 线性片段不相等即证明或实现有错 |
| R5 SAA 质量与嵌套代价〔修复 X7、X12〕 | P2 | 1 | 合成族 | — | 各水平独立求出的最优解 | S ∈ {64, …, 4,096} 时的 MMW 间隙；嵌套代价与独立代价之比 | MMW | 间隙上界 ≤ OPT 的 2% |
| R6 补采信息价值〔修复 X11；决策 E3〕 | P2 | 1（兼 7） | 合成族、AIT、CAGE 4 | 由 F\* oracle 回答补采 | 随机、事实熵、CVSS、中心性、事实层信息增益；oracle；EVPI | 预算—regret 曲线的 AUC；EVSI 预测是否校准 | CB | AUC 优于熵、CVSS、随机 |
| R7 残余证书〔修复 X6〕 | P3 | 1 | 合成族、CAGE 4 | F\* | 各决策规则 | 证书覆盖率与宽度 | CP | 覆盖率 ≥ 1−α |
| L1 两条 LLM 基线 | P2 | 4、7 | 同 G2 | F\* | d1：LLM 端到端；d2：LLM 写事实 + MulVAL、无概率层 | 规则实例与良基违规率；目标 P/R；成本 | CB | LLM 不作标签来源，也不作裁判 |
| L2 证据规范化器最小版〔agent §4〕 | P3，检查点通过后 | 7 | AIT 待审 1,708 行；合成族模板渲染的异构证据 | OVAL/USN 判定加人工裁决；合成 F\* | E0 无抽取、E1 规则式、E2 单次调用、E3 同模型 agent、E5 oracle | 各组覆盖、\|V\|、成本、重复一致性 | CB | 各组覆盖成立，且 E2/E3 相对 E1 改进下界 > 0；否则只留一段文字 |

**choke 真值**〔修复 §1.3〕：主真值 I\*_k = {a : a 属于 F\* 上某个预算 k 的最优修复}，对每个动作强制选中后重解一次即可判定；次真值是单点边际下降。最近最优 Jaccard 用一次 MaxSAT 求汉明距离最近的最优解，不必枚举。

**基线**（修复一律用同一精确求解器，以隔离事实估计的作用）：B1 M(L)；B2 M(U)（= D1）；B3 MAP 补全；B4 CVSS；B5 EPSS；B6 随机；B7 AssetRank [7]；B8 MulVAL 自带的概率风险评估；B9 拓扑 GNN 预测事实 → MulVAL；B10 无引擎 GNN；B11 ProbLog 手设先验；B12 Γ-鲁棒；B13、B14 即 d1、d2；UB 为 M(F\*) oracle。B9–B11、B13、B14 是同信息量基线。

**消融**：去掉学习、去掉 conformal、去掉嵌套；联合样本对比独立边缘；期望、机会约束、CVaR 与 α、β 扫描；动作粒度；换求解器（精确、贪心、LP 舍入、anytime）；去掉预处理；去掉消息传递；DFL 微调（同时报 regret 和 SmoothECE）；温度缩放。

## 5. 工具清单

"未装"指系统 Python 3 里 import 不到（未查其他虚拟环境）；许可证出处见〔决策 §4〕〔修复 §4.1〕〔agent §4.6〕。

| 用途 | 工具 | 许可证 | 本地状态 | 对接难度 |
|---|---|---|---|---|
| 精确推导；差分对照 | MulVAL + XSB 5.0；Soufflé；ThreatWeaver（只能原样运行） | MulVAL 为 GPL-3.0；ThreatWeaver 禁止修改和衍生 | MulVAL 已编译；ThreatWeaver 有目录 | — |
| 批量可能世界 | 位向量 Horn 传播（自写） | — | 待写 | 低：直接读 VERTICES/ARCS |
| 概率逻辑基线 | ProbLog 2；Scallop/Lobster；PITA/MCINTYRE | 【未核实】 | 未装；PITA 有源码，bddem 未编译 | 中 |
| 风险控制与校准 | MAPIE（CRC/RCPS/LTT）；TorchCP（CF-GNN、DAPS 基线）；relplot（SmoothECE） | MAPIE BSD-3；其余【未核实】 | 未装 | 低 |
| 修复求解 | PySAT/RC2（单世界、最近最优解）；OR-Tools CP-SAT 与最大流（SAA、嵌套路径）；HiGHS（CVaR、LP 下界）；SCIP（FPT 分支）；clingo（业务可达） | MIT；Apache-2.0；MIT；Apache-2.0；MIT | 未装 | 低到中 |
| 大规模备选 | Gurobi | 商业；Named-User 学术许可不能在容器里用，**Academic WLS 可以**（90 天可续） | 未装 | 中 |
| 图启发式基线 | AssetRank（自写）；NetworkX；MulVAL `risk_assessment.py` | NetworkX【未核实】 | risk_assessment.py 是 Python 2，需移植 | 低 |
| hacl 真值复核 | Batfish | Apache-2.0 | — | 中 |
| 仿真真值 | CybORG CAGE 2、CAGE 4 | MIT | CAGE 2 在本地；`CybORG-main` 是 CAGE 3 DroneSwarm 版，没有 CAGE 4【本地核实】 | 高：要写真值转换器 |
| 只用于 L1、L2 | vLLM + XGrammar；Qwen3-8B、gpt-oss-20b（其余模型见〔agent §4.6〕）；规则式对照用项目内 `effects()` | Apache-2.0 | `effects()` 在本地 | 中 |

## 6. 是否使用 agent

**结论**：不让 agent 生成图；LLM 只用在"证据规范化器"这一层，另加两条 LLM 基线作对照；完整的 agent 系统拆成单独的论文 C〔agent §0、§5〕。

**为什么不让它生成图**：
- A 的可靠性依赖确定性推导（R0、R1）、包络（R2）和在冻结打分上做的 conformal（R3），端到端生成把三者都破坏了。
- 数据也不支持：GARAGE 的 320 次实验里，76.9% 的图至少含一个幻觉元素，logical completion rate 只有 55.6% [28]【预印本，主会话已核实原文】；Stevanovic & Wachter 把推导交给 MulVAL、只让 LLM 写规则，噪声路径率仍有 83.9% [29]【预印本】。

**单调安全接口**〔agent §2.1〕：
- C1：不写 L。
- C2：不删 U，只往 U\L 里加带来源标记的候选。
- C3：只影响打分。模型权重哈希、提示、schema、解码参数都在校准前冻结，输出从缓存读取。
- C4：校准和测试走同一条流水线；配置有任何变化，都要重新校准。
- C5：只能读观测的白名单快照，不能读 `data/GroundTruth/` 或 CybORG 的 true-state。

**为什么不破坏保证**【推断，T10】：
- R0、R1：推导仍由 MulVAL 完成。R2：C1 保证 L ⊆ F\*；C2 只让 U 变大，F\* ⊆ U 更容易成立，代价只是包络变宽。
- R3：conformal、CRC、LTT 对任何事先冻结的打分函数都成立；LLM 特征只是打分的一部分，只影响 |V|，不影响有效性（与 T2 同一论点）。各单元的随机性独立同分布时可交换性保留，实际做法是逐单元调用、开批不变模式、缓存输出。R5 随之成立。
- 会破坏保证的用法：让 LLM 写 L 或删 U（R2 降为统计保证）；让 LLM 在线决定采集什么（变成反馈协变量偏移，LLM 给不出加权校正 [32] 所需的选择概率）。所以"下一步补哪块数据"仍由 EVSI 决定。

**需求是真实的**〔agent §1.6〕：282,603 条版本匹配的"包–CVE"行里有 260,130 条没能编码成事实，待审队列 1,708 行、254 个 CVE【本地核实】；NVD 自 2026-04-15 起把积压 CVE 标为 Not Scheduled【官方】。

**对论文的帮助**【推断】〔agent §3.3〕：两条基线小幅加分；L2 对 TDSC/TIFS 小幅加分，前提是各组覆盖都成立、LLM 组确实缩小 |V|；对 AAAI 中性，L2 放附录或删去；把 agent 当主贡献则减分。

**写法**：称为"LLM 证据规范化器"，标题不放"agent"；默认单次调用加约束解码，多步工具只用于发行版回移核对，并要在同模型、同预算下证明值得 [31]；LLM 不作标签来源 [30]。

**论文 C**（可选）：完整的"异构防守方数据 → MulVAL 事实"规范化，含 NVD 掩码基准、多模型对比和成本分析，与 A 共用 Stage 0。投向和截稿【未核实】。

## 7. 拆分与排期

**结论**：方案 Ⅱ 为主，主文走 AAAI 时再接方案 Ⅲ〔拆分 §6.1〕。要拆出去的只有 AAAI 正文 7 页装不下的部分和 Stage 0 的共享基础设施；TDSC 常规论文 12 页、付费可到 18 页、补充材料不限，能装下方法加决策【官方】。

### 7.1 各篇的贡献与依赖

| 论文 | 核心贡献 | 依赖 |
|---|---|---|
| **主文 A** | ① 部分观测下的三层状态估计与覆盖保证（需求 7）；② 包络认证、复杂度地图、决策校准的稳健修复（需求 1）；③ 四级泛化与保证有序退化（需求 4；TDSC 版完整，AAAI 版压缩） | 使用 A-Bench 的协议和数据，匿名引用 |
| **A-Bench** | Stage 0 的共享基础设施：带 F\* 的合成生成器、CybORG → MulVAL 桥接与审计、数据卡、缺失遮盖器、跨源划分协议、同信息量基线、指标脚手架。必须带评估性结论：排名在真实缺失下是否翻转、留一与跨源的差距、F1 与决策指标的分歧、两项泄漏审计；X1 也可写进数据卡【推断】 | 不含 A 的方法；A、B 都引用它 |
| **期刊扩展**（仅当 AAAI 接收） | 完整的需求 4、7，加需求 2 | 引用并附上 AAAI 版，写差异说明 |

**需求 2**：A 被 AAAI-28 接收时作为期刊扩展的主要新增内容；A 直接投期刊时单独成文，投 USENIX Security 2028 第二轮（约 2028-01 下旬【推测】）或 DSN 2028（约 2027-12 初【推测】）。**需求 3** 放在论文 B，A 线以后可扩展成 Stackelberg 修复。

### 7.2 排期

| 时间 | A-Bench | 主文 A |
|---|---|---|
| 2026-11 至 2027-02 | Stage 0；数据卡、Croissant 元数据、许可证清单 | Stage 0；**2027-01-31 X1 闸门**；G1 |
| 2027-03 至 04 | 跑基线，得出评估性结论 | G2–G4、G6、R1–R3；**2027-04-30 A 检查点** |
| 约 2027-05 上中旬【推测】 | 投 NeurIPS 2027 E&D（2026 届为 05-04 摘要、05-06 全文【官方】）；备选 ACSAC 2027（约 05 下旬【推测】）或 TDSC 数据集论文 | — |
| 2027-06 底 | — | AAAI 门槛：复杂度证明、R4、跨源结果 |
| 约 2027-07 下旬至 08 初【推测】 | 在审 | 过门槛投 AAAI-28（AAAI-27 为 07-21 摘要、07-28 全文【官方】）；不过门槛投 TDSC/TIFS |
| 约 2027-09 至 11【推测】 | E&D 出结果，被拒转 TDSC | AAAI 出结果，被拒投 TDSC/TIFS 或 USENIX Security 2028 第二轮 |
| 2028-Q1 至 Q2 | — | 期刊扩展版投 TDSC（投 TIFS 先问主编） |

**不投的截稿**：AAAI-28 只投一篇（A、B 二选一）。CCS 2027 两轮、RAID 2027、USENIX Security 2027 第二轮（2027-01-26【官方】）、DSN 2027（2026-12-02【官方】）都早于 Stage 0 完成或 A 检查点。

### 7.3 避免切香肠

依据〔拆分 §2.5、§3〕：
1. **每篇自成一体**：有自己的问题和主结果，另一篇先发表时仍然够新（AAAI 的"distinct contribution"、NeurIPS 的 thin slicing 条款）。
2. **A-Bench 不含 A 的方法**，也不报 A 的优势；同一组比较不在两篇里各写一遍：A-Bench 只报基线排名和审计，A 只报本方法的覆盖和决策量。
3. **A 投 AAAI 期间不投任何期刊**（AAAI 不收在别处审稿的论文）。
4. **期刊扩展按最严口径**：约 30% 新材料，扩充动机、相关工作或增量实验都不算（TDSC 特刊口径【官方】，常规投稿是否适用【未核实】）。SPS 只明文允许 6 页以内的会议论文扩展为期刊版，AAAI 正文 7 页，投 TIFS 前要书面确认。
5. **披露**：相互匿名引用；USENIX 要求把非匿名版发给 PC chairs，IEEE CS 要求附副本；文字和图表复用压到最低。

**改用方案 Ⅰ**（方法 A1 + 决策 A2）：2027-06 底同时满足三条时启用〔拆分 §6.3〕：决策层有不依赖后验来源的严格结果；A1 单独能过检查点；合并后 18 页装不下，或两部分需要明显不同的审稿人。

## 8. 对路线图与检查点的修改

| 节点 | 原内容（README） | 修改 |
|---|---|---|
| Stage 0（至 2027-02） | 接入 CAGE 2/4、划分协议、缺失遮盖、评估接口 | ① 加 **X1 闸门（2027-01-31，AIT + 合成族）**，CAGE 4 部分 02-28 前完成；② 加 G1，实测 MulVAL 耗时；③ 本地没有 CAGE 4，"2026-12-31 接入"要算上获取仓库和写转换器；④ 统计八个 AIT 场景和 CAGE 4 的相关子图大小与 k；⑤ 观测契约与数据卡；⑥ 预注册主终点和 I\*_k；⑦ 读完 [33] 全文 |
| A 检查点 2027-04-30 | (i) execCode 召回显著高于基线，含跨源划分；(ii) recall@k 或 Jaccard 的 bootstrap 下界 > 0 | **(i) 覆盖**：留出合成族上 execCode FNR ≤ α，\|V\| 与包络宽度之比的上界 < 1，并报告至少一个跨源划分的覆盖缺口。**(ii) 决策**：同信息量对照下，等预算 regret 的改进（或 D9 在等漏切率下相对 R_U 省下的代价）CB 下界 > 0；统计放在合成族和 CAGE 4 上，AIT 用 SF 逐场景报告。recall@k、Jaccard 降为次要。**(iii) 前提**：G6 没有发现泄漏。只有 (ii) 不过时，A 收缩为"带保证的状态估计 + 基准"，投 TDSC/TIFS |
| AAAI 门槛 2027-06 底 | 形式化结果，加跨源结果 | 具体化为：复杂度地图的证明、以 k 为参数的 FPT、R4 实测的 k 和规模 |
| 其他 | — | L2 只在检查点通过后做；加 A-Bench，约 2027-05 投 NeurIPS E&D【推测】 |

## 9. 核实、修正与仍未核实的点

### 9.1 本轮的更正

1. **规则数**：`interaction_rules.P` 里有 34 处 `interaction_rule(`，9 处在 `/* */` 注释里，**实际生效 25 条**（编号 0–24）。AIT 图触发了 14 个不同编号（`depth_out.txt`：0、1、2、5–9、11–14、18、19）。"34 条规则、只有 14 条触发"应改为"**25 条生效规则中 14 条触发**"。没有 `\+`、`not(`、`tnot`，"无否定、单调"不变【本地核实，本轮复核】。笔记里的"34 条规则"（〔生成〕R0 与 §4.1、〔修复 §1.2.2〕、〔agent §2.4〕）一律按 25 条读。
2. **规则 0**：笔记里叫"账户复用"，实际含义是"主体被攻陷后，他有账户且能访问的机器也被攻陷"，含两个派生前提，是非线性规则。
3. **其他采纳的修正**：复杂度用〔修复〕的结论，NP 难改引 [1] 而非 [2]；Gurobi Academic WLS 可在容器里用；Guruswami 等的论文是 APPROX/RANDOM 2026【已接收】，难近似因子要引 Dinur–Safra；GARAGE 原文用的是 "logical completion rate"（55.6%），〔agent〕译作"逻辑完整率"，以原文为准。
4. **新发现**【本地核实】：本地 `CybORG-main` 是 CAGE 3 版本（README 示例是 DroneSwarm，`Scenarios/` 下只有 DroneSwarm 和 FileReader 生成器），没有 CAGE 4；系统 Python 里 PySAT、OR-Tools、HiGHS、MAPIE、clingo 都还没装。

### 9.2 仍未核实

- **[33] TDSC 2025 贝叶斯攻击图论文**：DOI 能解析到 IEEE Xplore，但正文和摘要都没读到，是最需要补的一项。
- **CAGE 4**：真值是否足以生成 MulVAL 事实，每个 episode 是否重新随机化拓扑；这决定 X1、R1 能否在 CybORG 上做。**CAM-LDS**：是否附带防火墙规则和改动前后的配置。
- **推断**：位向量传播的等价性、规模估计、X1 阈值 1.2；T1–T10 都要写证明。
- **投稿**：未标【官方】的日期都是推测；TDSC 常规扩展比例、TIFS 对 7 页会议论文的处理、NeurIPS E&D 对安全基准的态度都未确认。
- **空白判断**（事实层鲁棒修复、类别级补采 VoI、conformal 用于递归 Datalog）只来自检索。[17] 的会议归属、[26] 的发表情况、顶点覆盖 1.36 下界未复核原文。

## 10. 参考文献

只列本报告用到的。

[1] Jha, Sheyner, Wing, Two formal analyses of attack graphs, CSFW 2002.【已接收】https://pages.cs.wisc.edu/~jha/jha-papers/security/CSFW_2002_1.html
[2] Noel 等, Efficient minimum-cost network hardening via exploit dependency graphs, ACSAC 2003.【已接收】https://doi.org/10.1109/CSAC.2003.1254313
[3] Homer, Ou, SAT-solving approaches to context-aware enterprise network security management, IEEE JSAC 2009.【已接收】https://doi.org/10.1109/JSAC.2009.090407
[4] Durkota 等, Optimal Network Security Hardening Using Attack Graph Games, IJCAI 2015.【已接收】https://ijcai.org/proceedings/2015/80
[5] Almohri 等, Security optimization of dynamic networks with probabilistic graph modeling and linear programming, IEEE TDSC 2016.【已接收】https://doi.org/10.1109/TDSC.2015.2411264
[6] Wang 等, k-Zero Day Safety, IEEE TDSC 2014.【已接收】https://doi.org/10.1109/TDSC.2013.24
[7] Sawilla, Ou, Identifying Critical Attack Assets in Dependency Attack Graphs, ESORICS 2008.【已接收】https://link.springer.com/chapter/10.1007/978-3-540-88313-5_2
[8] Borrero 等, Sequential Interdiction with Incomplete Information and Learning, Operations Research 2019.【已接收】https://doi.org/10.1287/opre.2018.1773
[9] Guo 等, Practical fixed-parameter algorithms for defending Active Directory style attack graphs, AAAI 2022.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/21167
[10] Zhang 等, Approximation and hardness results for label cut and related problems, J. Comb. Optim. 2011.【已接收】https://doi.org/10.1007/s10878-009-9222-0
[11] Guruswami 等, On the Approximability of Parameterized Minimum Monotone Satisfying Assignment, APPROX/RANDOM 2026.【已接收】https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.APPROX/RANDOM.2026.20
[12] Angelopoulos 等, Conformal Risk Control, ICLR 2024.【已接收】见〔生成 §1.3〕
[13] Angelopoulos 等, Learn then Test, Annals of Applied Statistics 2025.【已接收】https://doi.org/10.1214/24-AOAS1998
[14] Cauchois 等, 鲁棒 conformal（f-散度球内保证覆盖）, JASA 2024.【已接收】https://arxiv.org/abs/2008.04267
[15] Gibbs, Candès, Adaptive Conformal Inference Under Distribution Shift, NeurIPS 2021.【已接收】见〔生成 §3〕
[16] Ramalingam, Park, Bastani, 用抽象解释组合传播预测集, arXiv 2405.15912.【预印本；题目未核对】
[17] Lekeufack 等, Conformal Decision Theory, arXiv 2310.05921.【预印本；会议归属未核实】
[18] Bekker 等, SAR 假设下的 PU 学习, ECML PKDD 2019.【已接收】https://arxiv.org/abs/1809.03207
[19] Zaffran 等, 缺失值下的 conformal 预测, ICML 2023.【已接收】https://proceedings.mlr.press/v202/zaffran23a.html
[20] Dowling, Gallier, Horn 公式的线性时间判定, J. Logic Programming 1984.【已接收】https://doi.org/10.1016/0743-1066(84)90014-1
[21] MCDB, SIGMOD 2008.【已接收】见〔生成 §1.2〕
[22] SmoothECE, ICLR 2024.【已接收】见〔生成 §1.4〕
[23] van Krieken 等, 独立性假设导致过度自信, ICML 2024.【已接收】https://proceedings.mlr.press/v235/van-krieken24a.html
[24] Mak, Morton, Wood, Monte Carlo bounding techniques for stochastic programs, ORL 1999.【已接收】https://doi.org/10.1016/S0167-6377(98)00054-6
[25] Golovin, Krause, Ray, EC², NIPS 2010；Javdani 等, HEC, AISTATS 2014.【已接收】https://proceedings.mlr.press/v33/javdani14.html
[26] Elmachtoub 等, ETO vs IEO vs SAA, arXiv 2304.06833.【预印本】
[27] Sommestad, Sandström, An empirical test of the accuracy of an attack graph analysis tool, Information & Computer Security 2015.【已接收】https://doi.org/10.1108/ICS-06-2014-0036
[28] Pi 等, GARAGE: Characterizing the Automation Boundary in LLM-based Attack Graph Generation, arXiv 2607.18108.【预印本】https://arxiv.org/abs/2607.18108
[29] Stevanovic, Wachter, Automating Attack Graph Construction for Agentic Pentesting, arXiv 2609.15523.【预印本；workshop 接收为作者自述】
[30] Evertz 等, Chasing Shadows: Pitfalls in LLM Security Research, NDSS 2026（按 arXiv 注释）.【已接收】https://arxiv.org/abs/2512.09549
[31] Kapoor 等, AI Agents That Matter, TMLR 2025.【已接收】https://arxiv.org/abs/2407.01502
[32] Fannjiang 等, 反馈协变量偏移下的 conformal 预测, PNAS 2022.【已接收】https://arxiv.org/abs/2202.03613
[33] Large-Scale Intranet Security Assessment Based on Bayesian Attack Graphs Using System Audit Logs, IEEE TDSC 2025.【已接收；摘要与正文未读】https://doi.org/10.1109/tdsc.2025.3642153
[34] Transcend（USENIX Security 2017）；TRANSCENDENT（IEEE S&P 2022）.【已接收】https://arxiv.org/abs/2010.03856
[35] Sarhan 等, NetFlow 标准特征集, arXiv 2101.11315.【预印本】
[36] GOOD 图分布外基准, NeurIPS 2022 D&B.【已接收】https://arxiv.org/abs/2206.08452

**官方页面**【官方】：AAAI-27 征稿 https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/ ；NeurIPS 2026 E&D https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets ；TDSC 作者须知 https://www.computer.org/csdl/journal/tq/write-for-us/15068 ；IEEE SPS 作者须知 https://signalprocessingsociety.org/publications-resources/information-authors ；NIST NVD https://www.nist.gov/itl/nvd 。TDSC 特刊、USENIX、DSN、CAGE 4 文档见〔拆分 §8〕〔修复 [R52]〕，Gurobi WLS 见〔修复 [R53]〕。本地核实的文件见 §9.1。
