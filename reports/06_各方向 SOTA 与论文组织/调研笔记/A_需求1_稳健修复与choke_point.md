# 调研笔记：论文 A · 需求 1 —— 稳健修复、最小修复集与 choke point 的 SOTA

> 日期：2026-11-14。只覆盖需求 1：在攻击图（MulVAL 式 AND/OR 图、Active Directory 图或规划模型）上做加固、修复、割集与 choke point 优化，重点是"事实不确定时的稳健修复"。
> 安全边界：只讨论防御方的研究问题、模型、算法、复杂度、评估与会刊。对手只作为优化模型或仿真中的抽象对象出现。AD 图里的"边"一律只作为图论对象讨论，不涉及任何利用方式。
> 与前序笔记的关系：
> - `05_…/A_remediation_layer.md`（下称 **R 笔记**，编号 [R#]）和 `05_…/A_decision_layer.md`（下称 **D 笔记**，编号 [D#]）已经覆盖经典加固文献（Wang 2006、Noel 2003、Albanese 2012、Dewri 2007、Homer & Ou 2009、Poolsappasit 2012、Almohri 2016、Bhuiyan 2021、Keith 2024、Khouzani 2019、k-zero-day 2014、AssetRank 2008、Borrero 2019），以及复杂度地图、决策校准（CRC/LTT）和实验 X1–X12。本笔记**不重复这些推导**，只做三件事：(1) 补齐 2022–2026 年 AD 攻击图防御、Stackelberg 规划、数据驱动漏洞优先级和开源工具；(2) 给出按设定划分的 SOTA 判断；(3) 列出"已被做过、不能声称"和"目前无人占据"的点。
> - `04_…/A_venue_problems.md` §2.5 已列出 AD 攻击图的 AAAI 2022/2023、IJCAI 2024、GECCO 2023 和 AAMAS 2023 扩展摘要；`04_…/B_practice_programs.md` §1.2 已列出 XM Cyber、BloodHound、MSEM 和 CTID 的 choke point 说法。本笔记在此基础上核实并扩展。
>
> 标注：【已接收】（写明会刊与年份）/【预印本】/【厂商自述】/【二手】/【未核实】/【官方文档】/【推断】（本笔记自己的分析）。参考文献编号 [Q#] 见 §6。"Crossref 核实"指本轮用 DOI 在 Crossref 公共接口查到了题目、会刊、年份和页码。

---

## 0. BLUF

1. **"事实已知 + 图已给定"下的加固优化已经很成熟，论文 A 不能在这一层声称新意。** 包括：最小代价加固 NP 难 [Q1]；AND/OR 图割集用 MinCostSAT/MaxSAT 精确求解 [Q3][Q4]；预算内边阻断的 Stackelberg 模型与 FPT、树分解、核化 MIP [Q10][Q11]；防守代价与攻击者成功之间的 Pareto 前沿 [Q21][Q24]；对多张图快照求和的联合 MIP（INFOCOM 2024）[Q14]。

2. **2023–2025 年 AD 方向已经开始处理"不确定性"，这是论文 A 最大的近邻威胁**，但处理的对象不是事实层：
   - Guo 等 AAAI 2024 [Q17]：边的状态未知，要靠查询揭示。但"状态"指**这条边能否被管理员批准删除**（修复可行性），先验是独立的常数 p，图是纯 OR 可达图。论文自述把边之间的相关性留作未来工作。
   - Ngo 等 IJCAI 2025 [Q18]：人在回路的逐条路径删除，管理员按 Bradley–Terry 模型选边，问题 #P 难。
   - Ngo 等 INFOCOM 2024 [Q14]：会话类边随时间开关，在全部快照上**求和**优化蜜罐位置。这实际上就是"多场景 SAA"在 AD 图上的先例，但快照是观测到的，没有对真值的保证。
   - 三篇都**没有**把不确定性放在"原始事实是否存在"上，也都没有关于真值漏切率的频率保证。

3. **SOTA 按设定分开说**（§2）：
   - AD 预算边阻断（图已知）的精确求解：Guo 等 AAAI 2023 [Q11]，在约 1.2 万节点的合成 AD 图上精确求解；
   - 自适应攻击者下的启发式：Goel 等 EDO 系列 [Q12]；
   - 预算内"最多断开多少个源"：Zhang 等 IJCAI 2024 的 spiral 算法 [Q16]；
   - 修复可行性未知：Guo 等 AAAI 2024 [Q17]；
   - 规划式缓解：符号与 lifted 的 Stackelberg 规划 [Q21][Q22]，复杂度由 Behnke & Steinmetz ICAPS 2024 [Q23] 刻画；
   - 漏洞级（不看拓扑）的利用概率：EPSS 官方模型 [Q31]。
   - 各方向**都没有公共基准**，SOTA 只能按论文自报的结果在同设定内比较。

4. **最大的三个空白**（§3、§4）：
   - G1：事实层存在性不确定（由部分观测导出）+ MulVAL 递归 AND/OR 图 + 对真值有有限样本频率保证的修复。本轮未检索到任何工作。
   - G2：MulVAL 规则集本身的复杂度刻画，即"规则 0 带来 NP 难、线性片段可用最大流"。AD 工作全是 OR 图，那里"全部断开"本身就是多项式可解的最小割，难度来自预算和目标函数；MulVAL 的难度来自 AND 结构，两者性质不同。
   - G3：以修复决策损失为目标、按事实类别成批补采的信息价值（VoI）。Guo AAAI 2024 只查询单条边的可行性，先验独立，目标是"确定连通性"，不是"最小化漏切或代价"。

5. **建议立即调整的写法**：
   - Related Work 必须正面区分 [Q14][Q17][Q18]（都是 AI 主会或 A\* 会议），否则 AAAI/IJCAI 审稿人很可能说"不确定 AD 加固已有人做"。
   - 基线加入 Guo AAAI 2023 的 MIP（在 OR 退化实例上）、Zhang IJCAI 2024 的 spiral、INFOCOM 2024 式的"多快照求和 MIP"（等价于后验样本上的 SAA）、BloodHound 式 exposure 排序、EPSS 排序。
   - AD 风格的合成数据可用 ADSynth（DSN 2024，GitHub 已确认）[Q19]。

---

## 1. 文献表（按子方向分组：30 条主条目，另有 3 条低相关的附带条目 [Q9][Q15][Q25] 标为"附带"，只为引用完整；另附工具表）

记录格式：标题；作者与会刊；状态；链接 → GitHub → 问题 → 方法 → 关键假设 → 局限（自述 / 【推断】）→ 与论文 A 的关系（威胁度：高、中、低）。

### 1.1 复杂度、割集与精确求解（MulVAL 式 AND/OR 图）

**[Q1] Two formal analyses of attack graphs**【经典】
- Jha, Sheyner, Wing；CSFW 2002；【已接收】；https://pages.cs.wisc.edu/~jha/jha-papers/security/CSFW_2002_1.html （R 笔记 [R4] 已核实摘要）
- GitHub：不适用（2002 年工作）。
- 问题：在状态式攻击图上求最小关键攻击集或最小措施集。
- 方法：证明与最小碰撞集多项式等价，给出贪心近似。
- 假设：图已完整给定；化归需要先枚举路径。
- 局限：【推断】状态式图本身是指数级的，不能直接用到逻辑 AND/OR 图上。
- 与 A：低威胁。"最小修复 NP 难"必须引它；A 的复杂度贡献应落在 MulVAL 规则集本身（R 笔记 §1.2）。

**[Q2] Minimum-cost network hardening using attack graphs / Efficient minimum-cost network hardening via exploit dependency graphs**【经典】
- Wang, Noel, Jajodia；Computer Communications 29(18) 2006 / Noel 等 ACSAC 2003；【已接收】；https://doi.org/10.1016/j.comcom.2006.06.018 ；https://doi.org/10.1109/CSAC.2003.1254313 （R 笔记 [R11][R12]）
- GitHub：不适用。
- 问题：只删除"初始条件"（叶子）的最小代价加固。
- 方法：把目标写成关于初始条件的逻辑式，取最小代价的满足赋值。
- 假设：条件和依赖关系完全已知。
- 局限：【推断】逻辑式展开在最坏情况下是指数级的。
- 与 A：低威胁。"动作 = 删除叶子事实"的建模与 A 一致，A 的新意在于叶子本身不确定。

**[Q3] SAT-solving approaches to context-aware enterprise network security management**【经典】
- Homer, Ou；IEEE JSAC 27(3) 2009, 315–322；【已接收】；https://doi.org/10.1109/JSAC.2009.090407 （D 笔记 [5]）
- GitHub：【未核实】。论文基于 MulVAL，MulVAL 本身见工具表。
- 问题：在 MulVAL 图上同时满足安全目标与可用性需求，求代价最优的配置修改。
- 方法：编码成 SAT，用 MinCostSAT 求最优解，用 UNSAT 核解释冲突。
- 假设：MulVAL 输入事实完全已知、确定。
- 局限：【推断】没有任何不确定性；规模只到当时的企业样例。
- 与 A：中威胁。"MulVAL + MaxSAT 求最小修复"已经做过，A 的单世界精确求解层应声明直接继承它，不能当作贡献。

**[Q4] Measuring cyber-physical security in industrial control systems via minimum-effort attack strategies**
- Barrère, Hankin, Nicolaou, Eliades, Parisini；J. Information Security and Applications 52 (2020) 102471；【已接收】；https://doi.org/10.1016/j.jisa.2020.102471 （R 笔记 [R8]）
- GitHub：检索过，未找到公开代码。工具名 META4ICS（Java，SAT4J），合成 AND/OR 图基准进入了 MaxSAT Evaluation 2019（据 arXiv 1911.00516）。
- 问题：在 AND/OR 依赖图上求最小代价割（"最小努力攻击策略"），作为 ICS 安全度量。
- 方法：Tseitin 变换后写成加权部分 MaxSAT。
- 假设：图与代价完全已知。
- 局限：自述指出 AND/OR 图不能用最大流；【推断】没有不确定性和预算残余目标。
- 与 A：中威胁。"AND/OR 割 + MaxSAT"在安全领域已有直接先例；A 的单世界求解与之同构。

**[Q5] Approximation and hardness results for label cut and related problems**【经典理论】
- Zhang, Cai, Tang, Zhao；J. Combinatorial Optimization 21(2) 192–208；【已接收】；https://doi.org/10.1007/s10878-009-9222-0 （R 笔记 [R5] 已读原文确认界）
- GitHub：不适用。
- 问题：给边带标签，删除最少的标签使 s 与 t 断开。
- 方法：O(√m) 近似，以及 2^{(log n)^{1−1/log log^c n}} 型的难近似下界。
- 假设：OR 图（普通有向图）。
- 局限：【推断】只覆盖"成组动作"的困难性，不覆盖 AND 结构。
- 与 A：低威胁。它是 A 复杂度地图中"成组动作"一行的出处（R 笔记 §1.2.4）。

**[Q6] On the Approximability of Parameterized Minimum Monotone Satisfying Assignment**
- Guruswami, Lin, Ren, Zheng；APPROX/RANDOM 2026, LIPIcs vol. 392；【已接收】（R 笔记 [R7] 已核实）；https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.APPROX/RANDOM.2026.20
- GitHub：不适用。
- 问题：单调电路上最小满足赋值（MMSA）的参数化近似难度。
- 方法：复杂度理论化归。
- 假设：一般单调电路。
- 局限：【推断】MulVAL 只有固定的几十条规则，能否编码任意单调电路还没有证明，所以不能直接把这里的下界搬到 MulVAL 上（R 笔记 §1.2.2 已指出）。
- 与 A：低威胁。它是一般 AND/OR 图难近似的最新结果；A 对 MulVAL 只能声称"NP 难且 APX 难（经由顶点覆盖）"。

**[Q7] 数据库 resilience 与修复复杂度（三篇合并）**
- Makhija & Gatterbauer, *A Unified Approach for Resilience and Causal Responsibility with ILP and LP Relaxations*, PACMMOD 1(4) 2023（SIGMOD 2024），https://doi.org/10.1145/3626715 ；Amarilli 等, *Resilience for Regular Path Queries: Towards a Complexity Classification*, PODS 2025，https://doi.org/10.1145/3725245 （以上两篇 R 笔记 [R9][R10] 已核实）；Comer & Tannen, *The Complexity of Finding Missing Answer Repairs*, ICDT 2026（LIPIcs vol. 365），https://drops.dagstuhl.de/storage/00lipics/lipics-vol365-icdt2026/html/LIPIcs.ICDT.2026.12/LIPIcs.ICDT.2026.12.html （本轮打开页面核实）。均【已接收】。
- GitHub：未检索。
- 问题：resilience 指"删除最少的事实使查询为假"，正是数据库语言里的"最小修复集"；Comer & Tannen 研究的是反方向，即补上缺失的答案。
- 方法：ILP 与 LP 松弛的统一框架；RPQ 的部分二分；对半正 Datalog，最小缺失答案修复在数据复杂度下多项式可解，带递归时组合复杂度至少 EXP 难（据页面摘要）。
- 假设：数据库已完全给定。
- 局限：【推断】本轮没有检索到"递归 Datalog 的 resilience"分类结果，MulVAL 的情形属于这一空白。
- 与 A：低威胁，但很有用。A 的复杂度地图可以借用 resilience 的术语和证明技术；"递归 Datalog 上的 resilience，并且事实不确定"是理论上的空白【推断，检索有限】。

**[Q8] Heuristic Approach for Countermeasure Selection Using Attack Graphs**
- Stan, Bitton, Ezrets, Dadon, Inokuchi, Ohta, Yagyu 等；IEEE CSF 2021, 1–16；【已接收】（Crossref 核实 DOI 10.1109/CSF51468.2021.00003）；arXiv 1906.10943
- GitHub：【未核实】。
- 问题：预算内选措施集合，权衡风险与代价。
- 方法：扩展攻击图（含前提、后果、横向移动、物理拓扑和协议漏洞）上的启发式搜索，过程中不必重新生成攻击图（据摘要）。
- 假设：攻击图完整给定。
- 局限：【推断】启发式，没有最优性证书，也没有不确定性。
- 与 A：低到中威胁。它是安全顶会（CSF）接收"预算内措施选择"的近期先例，A 可以把它作为启发式基线引用。

**[Q9]（附带）Security Countermeasures Selection Using the Meta Attack Language and Probabilistic Attack Graphs**
- Widel, Mukherjee, Ekstedt；IEEE Access 10 (2022) 89645–89662；【已接收】（Crossref 核实）；https://doi.org/10.1109/ACCESS.2022.3200601
- GitHub：【未核实】。
- 问题：多预算（金钱、时间）下的措施选择，考虑措施之间的顺序依赖、互斥和代价耦合。
- 方法：在 MAL 生成的概率攻击图上迭代模拟攻击，找关键步骤，再加入满足约束的措施（据摘要与二手综述）。
- 假设：模型（资产与概率）给定。
- 局限：【推断】概率放在攻击步骤的时间或成功率上，不放在资产或配置是否存在上。
- 与 A：低威胁。"措施互斥、顺序依赖"这类业务约束 A 可以借鉴，用来写动作目录。

### 1.2 Active Directory 攻击图防御（Adelaide 等团队的系列工作）

**[Q10] Practical Fixed-Parameter Algorithms for Defending Active Directory Style Attack Graphs**
- Guo, Li, A. Neumann, F. Neumann, Nguyen；AAAI 2022, 36:9360–9367；【已接收】；https://ojs.aaai.org/index.php/AAAI/article/view/21167 ；arXiv 2112.13175（本轮下载 PDF 核对）
- GitHub：论文正文只链接了 BloodHound，未找到公开代码。
- 问题：最短路边拦截。入口节点由"自然"随机选取，防守方在可阻断边集内删 b 条，最大化攻击者的期望最短路长度。
- 方法：证明即使最大路径长度有界，问题对预算 b 仍是 W[1] 难；给出三个 FPT 算法（参数分别是入口节点数、树宽类结构、分叉节点数），以及 GCN 启发式。
- 假设：图完全已知、可阻断边集已知、入口均匀分布；攻击者走最短路。论文明说 GCN 不是用真实攻击者数据训练的。
- 局限：自述 GCN 是近似；【推断】OR 图（纯可达），没有 AND 结构，也没有事实不确定性。
- 与 A：中威胁。它确立了"复杂度刻画 + FPT + 学习启发式"在 AAAI 的写法，A 的复杂度地图（以规则 0 节点数 k 为参数的 FPT）应明确对标这一篇。

**[Q11] Scalable Edge Blocking Algorithms for Defending Active Directory Style Attack Graphs**
- Guo, Ward, A. Neumann, F. Neumann, Nguyen；AAAI 2023, 37(5):5649–5656；【已接收】（Crossref 核实）；https://doi.org/10.1609/aaai.v37i5.25701 ；arXiv 2212.04326（本轮下载 PDF 核对）
- GitHub：论文称源码和合成图放在补充材料中，未找到公开 GitHub。合成图由 DBCreator（https://github.com/BloodHoundAD/BloodHound-Tools ，HTTP 200）和 adsimulator（https://github.com/nicolas-carolo/adsimulator ，HTTP 200）生成。
- 问题：边带失败率，攻击者选入口和成功率最高的路径；防守方从可阻断边集中阻断 b 条，最小化攻击者的成功率。纯策略和混合策略都考虑。
- 方法：
  - 证明即使路径长度为常数，纯策略和混合策略阻断都 NP 难；
  - 小树宽时用树分解 DP；
  - 以"不分叉路径数"为参数做核化，再交给 MIP；
  - 把树分解 DP 转成 RL 环境，得到 anytime 算法，但失去最优性。
- 规模：R2000 有 5,997 个节点、18,795 条边，R4000 有 12,001 个节点；每种设置 10 次随机试验（随机可阻断边和入口）。
- 假设：图、失败率和可阻断集都已知且确定；攻击者能观察概率但看不到实现。
- 局限：自述 RL 版本失去最优性；【推断】随机的只是"利用是否成功"这类参数，不是图结构。
- 与 A：中威胁。它是"图已知时 AD 边阻断精确求解"的 SOTA；A 在退化到 OR 图的实例上应拿它作精确基线或对拍。

**[Q12] AD 防御的进化多样性优化（EDO）系列**
- Goel, Ward-Graham, A. Neumann, F. Neumann, Nguyen, Guo, *Defending Active Directory by Combining Neural Network based Dynamic Program and Evolutionary Diversity Optimisation*, GECCO 2022, 1191–1199，https://doi.org/10.1145/3512290.3528729 【已接收】（Crossref 核实）
- 期刊版：*Hardening Active Directory Graphs via Evolutionary Diversity Optimization-based Policies*, ACM TELO 5(3) 2025, 1–36，https://doi.org/10.1145/3688401 【已接收】（Crossref 核实）
- 延续：Goel, Ahmad, Moore, Guo, *Co-Evolutionary Defence of Active Directory Attack Graphs via GNN-Approximated Dynamic Programming*, arXiv 2505.11710（v2 2025-10）【预印本】
- 另有 GECCO 2023 的 *Evolving RL Environment to Minimize Learner's Achievable Reward*（arXiv 2304.03998，A_venue_problems 已列）。
- GitHub：GECCO 2022 与 TELO 两篇【未核实】；arXiv 2505.11710 页面没有代码链接。
- 问题：攻击者问题 #P 难时的防守边阻断。
- 方法：用神经网络近似攻击者的指数级 DP，作为 EDO 的适应度函数；2025 版改为 GNN 近似 DP，加 FPT 图约简，攻防策略共同进化。
- 结果（作者自报）：R500 上与最优防御相差小于 1%（GECCO 2022）；r500 上在最优值的 0.1% 以内（arXiv 2025）。
- 假设：图已知；攻击者模型由 RL 或 DP 给出。
- 局限：【推断】没有最优性证书，结果只在合成图上。
- 与 A：低威胁。A 可以把"学习启发式"放在求解器后备的位置，不当作主贡献。

**[Q13] Optimizing Cyber Defense in Dynamic Active Directories through Reinforcement Learning**
- Goel, Moore, Guo, Wang, Kim, Camtepe；ESORICS 2024, LNCS, 332–352；【已接收】（Crossref 核实 DOI 10.1007/978-3-031-70879-4_17）；arXiv 2406.19596
- GitHub：arXiv 页面没有代码链接，未找到。
- 问题：动态 AD 图上的边阻断，此前工作都把 AD 当成静态图。
- 方法：RL 攻击者与 RL 辅助的 EDO 防守方并行博弈；用"训练促进器"剪枝环境和网络，使训练能扩展到大图。
- 假设：动态图样本可得，防守方能看到每个时刻的图（据摘要，未读正文）。
- 局限：【推断】没有对未见过的图给出保证。
- 与 A：中威胁。它是"跨图泛化"在安全顶会上的先例（与需求 4 交叉）；A 的差异在于有保证，以及事实层是部分观测的。

**[Q14] Catch Me if You Can: Effective Honeypot Placement in Dynamic AD Attack Graphs**
- Ngo, Guo, Nguyen；IEEE INFOCOM 2024, 451–460；【已接收】（Crossref 核实 DOI 10.1109/INFOCOM52122.2024.10621210）；arXiv 2312.16820（本轮下载 PDF 核对模型）
- GitHub：正文只链接了 BloodHound 与 SharpHound，未找到公开代码。
- 问题：图随时间变化（会话类边按登录记录开关）时的蜜罐布置，属于 Stackelberg 博弈；攻击者分为"看不到蜜罐"和"看得到蜜罐"两类，按比例 φ 混合。
- 方法：
  - 目标是**对全部图快照求和**（论文式 (2)），即多场景平均；
  - dyMIP(m) 把 m 个实例合并成一个 MIP；
  - 实例太多时，用投票启发式或聚类启发式挑出 m 个代表快照；
  - 证明了动态情形下最优阻断的一个下界。
- 自报结果：只针对静态图求出的最优方案，放到动态图上表现很差。
- 假设：节点集合不变，只有一类边在变；快照来自日志，被当作已知；论文明说不对时间模式做假设。
- 局限：【推断】
  - 快照是观测到的"真实实现"，不是从部分观测推出的后验；
  - 对未来快照没有覆盖保证；
  - 目标是平均情形，不控制尾部。
- 与 A：**高威胁**。"在多个图实现上联合优化一个修复，并用聚类挑代表场景"在 AD 上已经发表。A 不能把"后验样本上的 SAA"当作新意，新意只能落在：(i) 场景来自事实层后验，而不是观测快照；(ii) 有包络认证；(iii) 用 conformal 给出对真值的频率保证；(iv) 是 AND/OR 图。

**[Q15]（附带）Optimizing Cyber Response Time on Temporal Active Directory Networks Using Decoys**
- Ngo, Guo, Nguyen；GECCO 2024, 1309–1317；【已接收】（Crossref 核实 DOI 10.1145/3638529.3654035）；arXiv 2403.18162
- GitHub：【未核实】。
- 问题：时变 AD 图上放置诱饵，最大化"首次触发诱饵到攻陷域管理员"之间的响应时间。
- 方法：NP 难，用 EDO；利用 AD 基础设施的静态部分加速适应度计算。
- 假设：时序图已知。
- 局限：【推断】同 [Q14]。
- 与 A：低威胁（目标是检测与响应，属于需求 2 的范畴）。

**[Q16] Practical Anytime Algorithms for Judicious Partitioning of Active Directory Attack Graphs**
- Zhang, Ward, Nguyen；IJCAI 2024, 7074–7081；【已接收】（Crossref 核实 DOI 10.24963/ijcai.2024/782）；https://www.ijcai.org/proceedings/2024/0782 （本轮下载 PDF 核对）
- GitHub：https://github.com/YMZhang7/ijcai24_judicious_partition （HTTP 200 确认；没有 README 描述，没有许可证，最后推送 2024-07）
- 问题：给定多个源和一个目标，预算 b 条边，**最大化与目标断开的源数**。论文把它归入 judicious partitioning 问题类。
- 方法：
  - 证明 NP 难；
  - 提出 spiral anytime 算法：基于源连通性，枚举"k 源连通树"，只为树中的边建 ILP 变量，然后逐层扩大变量集；
  - 自报显著优于 MCTS 和整图 ILP。
- 假设：图已知，所有边在预算内都可删。
- 局限：【推断】OR 图；目标是计数，不加权；没有不确定性。
- 与 A：中威胁。预算设定"最多断开多少目标"与 A 的预算残余目标同构；"只为相关结构建变量、逐步扩大"的思路与 R 笔记 §4.2 的目标锥剪枝和约束生成相近。A 应把它列为预算设定的基线。

**[Q17] Limited Query Graph Connectivity Test**
- Guo, Li, A. Neumann, F. Neumann, Nguyen；AAAI 2024, 38(18):20718–20725；【已接收】（Crossref 核实 DOI 10.1609/aaai.v38i18.30059）；arXiv 2302.13036（本轮下载 v3 PDF 核对）
- GitHub：arXiv 页面没有代码链接，未找到。
- 问题：修复建议每条都要管理员人工审核，代价很高。"向导"每次提议删一条边，管理员批准或拒绝。论文把它抽象为：每条边处于 ON 或 OFF，ON 表示不能删；状态隐藏，查询才揭示；最多 B 次查询；要么找到全 ON 的 s–t 路径（证明无法修复），要么找到全 OFF 的割（得到可行修复）；最小化期望查询数。
- 方法：
  - 与单调随机布尔函数求值（SBFE）相关；
  - 证明单位查询代价下计算最小期望查询数 #P 难；
  - 给出比既有方法可扩展得多的精确算法（既有精确算法只能处理约 20 条边）；
  - 启发式：限制精确算法的规划视野、RL、MCTS；还有计算性能下界的 anytime 算法。
  - 自报限制视野的启发式优于 RL、MCTS 和 8 种既有启发式；实验在含数万条边的 Windows 域图上。
- 关键假设：**边状态独立，ON 概率是同一个常数 p**；图结构已知，只有"能不能删"未知；纯 OR 可达图。
- 局限：
  - 自述：相关边只在附录用一个例子讨论，模型推广留作未来工作；
  - 【推断】目标是"尽快得出确定结论"，不是"预算内最小化残余"；不确定性在动作可行性上，不在事实存在性上。
- 与 A：**高威胁**。这是"不确定 + 自适应查询 + AD 修复"在 AAAI 的直接先例。A 的 VoI 补采（R 笔记 §3）必须正面区分：
  1. A 查询的是事实（配置、资产、漏洞元数据），而且是成批揭示；
  2. A 的后验相关，不是独立常数 p；
  3. A 是 AND/OR 图；
  4. A 的价值函数是修复决策损失。
  也可以把 [Q17] 的策略树精确算法作为"只查单条事实、独立先验"这一退化情形的基线。

**[Q18] Adaptive Wizard for Removing Cross-Tier Misconfigurations in Active Directory**
- Ngo, Guo, Nguyen；IJCAI 2025, 7661–7669；【已接收】（Crossref 核实 DOI 10.24963/ijcai.2025/852）；arXiv 2505.01028（本轮下载 PDF 核对）
- GitHub：arXiv 页面没有代码链接，未找到。
- 问题：Adaptive Path Removal（APR）。每轮向导提出一条 s–t 简单路径，管理员从中选一条边删除，按每条边的"置信分"服从 Bradley–Terry 模型；直到切断或达到预算 B；最小化期望交互轮数。
- 方法：证明 #P 难（由图可靠度化归）；给出精确 DP、近似算法和可扩展启发式 DPR，另有两个基于 RL 的基线。
- 实验：合成 AD 图，加上一张来自真实组织的 AD 攻击图（层级信息按假设比例补全）。
- 假设：图已知；管理员行为的随机模型已知（置信分给定）。
- 局限：【推断】模型参数（置信分）从哪里来没有学习过程；没有对真实图的保证。
- 与 A：中到高威胁。"修复过程中的人在回路不确定性"已被 IJCAI 接收，A 不宜把"交互式修复"作为卖点。

**[Q19] ADSynth: Synthesizing Realistic Active Directory Attack Graphs**
- Nguyen, Falkner, Nguyen；IEEE/IFIP DSN 2024, 66–74；【已接收】（Crossref 核实 DOI 10.1109/DSN58291.2024.00021）
- GitHub：https://github.com/AUCyberLab/ADSynth （原地址 adsynthesizer/ADSynth 跳转，HTTP 200 确认）
- 问题：AD 数据敏感，缺乏真实数据集；作者指出现有生成器（DBCreator、BadBlood）的图结构与真实 AD 不符。
- 方法：基于微软与专家的设计原则，用元图和集合到集合的映射生成 AD 攻击图。
- 假设：设计原则能刻画真实结构。
- 局限：【推断】仍是合成数据，没有真实的"事实缺失"机制。
- 与 A：不构成威胁，是数据源。如果 A 要做 AD 风格的扩展实验，可以用它生成图，再人为遮盖事实，形成"真值 + 部分观测"对。

（另：Ngo 的博士论文 arXiv 2607.22009（2026-07）汇总了 [Q14][Q15][Q18]，还提到一个从管理员决策中学习通用删边策略、再推广到相似边的端到端版本，R 笔记 [R51] 已列。该版本对应的独立论文本轮没有找到【未核实】。）

### 1.3 攻击图博弈与 Stackelberg 规划式缓解分析

**[Q20] Optimal Network Security Hardening Using Attack Graph Games（及期刊版、GameSec 版）**【经典】
- Durkota, Lisý, Bošanský, Kiekintveld；IJCAI 2015, 526–531；期刊版 Computers & Security 87 (2019) 101578；不完全信息版 GameSec 2015；【已接收】；https://ijcai.org/proceedings/2015/80 ；https://doi.org/10.1016/j.cose.2019.101578 （R 笔记 [R1][R2] 已读第 5 节）
- GitHub：【未核实】。
- 问题：防守方部署蜜罐，攻击者按攻击图做多阶段规划。
- 方法：攻击者最优响应 NP 难，转成 MDP，用策略搜索加剪枝求解；实验用图由 MulVAL 生成。
- 假设：图结构已知。敏感性分析只扰动利用概率、代价和奖励；GameSec 版的不确定性在**攻击者**一侧（不知道哪里是蜜罐）。
- 局限：R 笔记已核实，结构不被扰动。
- 与 A：中威胁。它是"攻击图博弈 + 对输入不准的稳健性"最早进入 AI 主会的工作；A 必须说明自己扰动的是事实层，不是参数。

**[Q21] Stackelberg Planning（AAAI 2018）与 Towards Automated Network Mitigation Analysis（SAC 2019）**【经典】
- Speicher, Steinmetz, Backes, Hoffmann, Künnemann；AAAI 2018（Crossref 核实 DOI 10.1609/aaai.v32i1.12090）；SAC 2019, 1971–1978（Crossref 核实 DOI 10.1145/3297280.3297473）；【已接收】；arXiv 1705.05088
- GitHub：【未核实】。
- 问题：防守方（leader）先选一个代价最小的缓解序列，使攻击者（follower）的最优计划代价最大；在预算内给对策排序。
- 方法：leader-follower 搜索，给出防守代价与攻击代价之间的全部权衡点（Pareto 前沿），配合 branch-and-bound 剪枝与偏序约简。网络模型可以从扫描、漏洞库和人工检查得到（据摘要）。
- 假设：经典规划，确定性（AAAI 2018 摘要没有提到不确定性）；模型完全已知。
- 局限：【推断】follower 每换一个 leader 状态就要重新规划，规模受限。
- 与 A：中威胁。"预算—攻击者成功 Pareto 前沿"已有人做；A 若输出代价—漏切曲线，要说明区别在于事实不确定和有频率保证。

**[Q22] Faster Stackelberg Planning via Symbolic Search and Information Sharing / Lifted Stackelberg Planning**
- Torralba, Speicher, Künnemann, Steinmetz, Hoffmann；AAAI 2021, 35:11998–12006（Crossref 核实）；Sauer, Steinmetz, Künnemann, Hoffmann；ICAPS 2023, 33(1):370–374（Crossref 核实）；【已接收】；https://doi.org/10.1609/aaai.v35i13.17425 ；https://doi.org/10.1609/icaps.v33i1.27215 （ICAPS 官方页面被 BotStopper 拦截，改读作者 PDF https://fai.cs.uni-saarland.de/steinmetz/papers/sauer-etal-icaps23.pdf ）
- 代码：两篇都把源码和基准放在 Zenodo（10.5281/zenodo.4320574；10.5281/zenodo.7701541，据论文自述，未打开），不在 GitHub。
- 问题：follower 子任务太多（最坏情况下每个 leader 计划一个），以及 Web 规模下 grounding 成为瓶颈（数万个对象或主机）。
- 方法：符号 leader 搜索，在 follower 任务之间共享界；lifted 版本直接在 PDDL 层面做 leader-follower 搜索。
- 自报结果：lifted 版本在小任务上较差，在大任务（含 Web 基础设施安全模型）上通常大幅领先。
- 假设：确定性规划模型，事实完全已知。
- 局限：自述 lifted 版本在小任务上不如 grounded 版本。
- 与 A：低威胁。它们代表"规划式缓解"的求解 SOTA；A 的 MulVAL 是单调（无删除）规则，可以注明 Stackelberg 规划在无删除 follower 下退化为最小修复问题【推断】。

**[Q23] On the Computational Complexity of Stackelberg Planning and Meta-Operator Verification**
- Behnke, Steinmetz；ICAPS 2024, 34:20–24；【已接收】（Crossref 核实 DOI 10.1609/icaps.v34i1.31456）；技术报告 arXiv 2403.17826（本轮下载核对摘要）
- GitHub：不适用。
- 问题：Stackelberg 规划的第一份理论复杂度分析。
- 结果（据摘要）：
  - 一般情形下不比经典规划难；
  - 限制计划长度为多项式时，上升到多项式层级的更高一级，暗示编译成经典规划会在最坏情况下带来指数级的计划长度增长；
  - 在经典规划变得易解的若干受限类上，Stackelberg 规划仍然难解；
  - 元算子验证在一般情形下 PSPACE 完全，限制多项式长度时 Π₂ᴾ 完全。
- 假设：确定性规划。
- 局限：【推断】没有覆盖单调 Datalog 这类"follower 可达性多项式可判定"的片段。
- 与 A：低威胁。A 可以借它定位：MulVAL 的全断问题里，follower 一侧（可达性）多项式可判定，所以问题在 NP 中且 NP 完全；加上事实不确定、带频率约束之后的复杂度是开放的【推断】。

**[Q24] Pareto-optimal Defenses for the Web Infrastructure: Theory and Practice**
- Di Tizio, Speicher, Simeonovski, Backes, Stock, Künnemann；ACM TOPS 26(2) 2023, 1–36；【已接收】（Crossref 核实 DOI 10.1145/3567595）
- GitHub：【未核实】。据检索摘要，作者发布了可调代价的 Web 图形界面。
- 问题：从 IPsec、DNSSEC 到 SRI 的各种 Web 防御，面对从小团伙到国家级的不同攻击者，哪些组合在代价上是 Pareto 最优的。
- 方法：基于 Stackelberg 规划的图分析，应用于 Alexa 前 5,000 个域名。
- 自报结果：现有部署的机制大多无效；以适度代价可多保护最多 13% 的访问，主要靠应用层和传输层措施。
- 假设：基础设施依赖关系由测量得到，被当作已知。
- 局限：【推断】测量本身不全时的稳健性没有讨论。
- 与 A：低威胁。它是"大规模真实数据上的缓解分析"写法的范例（安全期刊），可以借鉴其评估叙事。

**[Q25]（附带）Optimal interdiction of attack plans / Harnessing the Power of Deception in Attack Graph-Based Security Games**
- Letchford, Vorobeychik；AAMAS 2013, 199–206【经典】（D 笔记 [14]）；Milani, Shen, Chan, Venkatesan, Leslie, Kamhoua, Fang；GameSec 2020, LNCS 147–167（Crossref 核实 DOI 10.1007/978-3-030-64793-3_8）；【已接收】
- GitHub：【未核实】。
- 问题：拦截规划式的攻击计划（前者，包含攻击者能力和目标的不确定性）；防守方用欺骗动作改写攻击图（后者，至少 NP 难）。
- 假设：动作模型已知。
- 与 A：低威胁，在相关工作里简要提及即可。

### 1.4 不确定性下的修复：随机、鲁棒、部分可观测

**[Q26] 攻击图上的随机与风险厌恶拦截（四篇合并）**
- Cormican, Morton, Wood, *Stochastic Network Interdiction*, Operations Research 46(2) 1998, 184–197【经典】（Crossref 核实）
- Nandi, Medal, Vadlamani, *Interdicting attack graphs to protect organizations from cyber attacks: A bi-level defender–attacker model*, Computers & OR 75 (2016) 118–131（Crossref 核实 DOI 10.1016/j.cor.2016.05.005）
- Bhuiyan 等, IJCIP 32 (2021) 100408（R 笔记 [R18]），用 CVaR
- Keith, Castillo-Villar, Bhuiyan, Computers & Industrial Engineering 2024（R 笔记 [R19]），用 SAA 加渐进对冲
- 以上均【已接收】。GitHub：【未核实】。
- 问题：攻击图上的双层拦截；不确定性分别在拦截成功率、攻击者预算和攻击成功概率上。
- 方法：两阶段随机整数规划，配合 CVaR、SAA、渐进对冲或 Benders 分解。
- 假设：图结构已知，随机性只在参数上。
- 局限：【推断】参数分布手设或来自专家，没有对真值的频率保证。
- 与 A：中威胁。"SAA 和 CVaR 用在攻击图加固上"已经做过（D 笔记已指出）。A 的 SAA 只能作为求解手段，不能作为贡献。

**[Q27] Security optimization of dynamic networks with probabilistic graph modeling and linear programming**【经典】
- Almohri, Watson, Yao, Ou；IEEE TDSC 13(4) 2016, 474–487；【已接收】；https://doi.org/10.1109/TDSC.2015.2411264 （D 笔记 [16]、R 笔记 [R17]）
- GitHub：【未核实】。
- 问题：防守方对主机连通性和可用性只有不完全知识，在概率攻击图上放置安全产品。
- 方法：序贯线性规划。
- 假设：连通性概率给定（手设或统计）。
- 局限：【推断】没有包络，不从遥测学习，没有频率保证。
- 与 A：**高威胁（最近的经典邻居）**。"图结构的概率化 + 加固优化"已有人做。A 的区别必须写清楚：概率由部分观测学出并经过校准；事实层有确定性包络；保证针对真值。

**[Q28] k-Zero Day Safety（TDSC 2014）与 Optimizing the network diversity（Computer Communications 2019）**【经典】
- Wang, Jajodia, Singhal, Cheng, Noel, IEEE TDSC 11(1) 2014, 30–44（R 笔记 [R21]）；Borbor, Wang, Jajodia, Singhal, Computer Communications 145 (2019) 96–112（Crossref 核实 DOI 10.1016/j.comcom.2019.06.004）；【已接收】
- GitHub：【未核实】。
- 问题：未知漏洞（零日）下的网络安全度量，以及在代价约束下优化服务多样性，提高对未知漏洞的抵抗力。
- 方法：用"至少需要 k 个未知漏洞"计数；多样性优化写成代价约束下的优化，给出启发式。
- 假设：服务与依赖关系已知，未知的只有漏洞。
- 局限：【推断】不确定集是预算型（计数），没有概率，也不从观测学习。
- 与 A：中威胁。它是 A 的 Γ-鲁棒基线（R 笔记 D7）和附加指标的出处。

**[Q29] 网络拦截与不确定双层优化的方法学综述，以及不完全信息下的序贯拦截**
- Smith & Song, *A survey of network interdiction models and algorithms*, EJOR 283(3) 2020, 797–811（Crossref 核实）
- Beck, Ljubić, Schmidt, *A survey on bilevel optimization under uncertainty*, EJOR 311(2) 2023, 401–426（Crossref 核实；据 TU/e 页面获 EURO 2025 最佳 EJOR 综述论文奖）
- Borrero, Prokopyev, Sauré, Operations Research 67(1) 2019（R 笔记 [R23]）
- 以上均【已接收】。GitHub：不适用。
- 问题：系统梳理拦截问题里的不完全信息、随机性、有限可观测和动态博弈。
- 与 A：低威胁，是方法学背景。A 可以引 Beck 等的分类（数据不确定 vs 决策观测不确定），把自己定位为"下层可行集（推导规则的前提）不确定的双层问题"【推断】。

**[Q30] 部分可观测下的动态防御（BAG + POMDP）**
- Miehling, Rasouli, Teneketzis, *A POMDP Approach to the Dynamic Defense of Large-Scale Cyber Networks*, IEEE TIFS 13(10) 2018, 2490–2505【经典】（Crossref 核实）
- Kazeminajafabadi, Imani, *Optimal Joint Defense and Monitoring for Networks Security under Uncertainty: A POMDP-Based Approach*, IET Information Security 2024（Crossref 核实 DOI 10.1049/2024/7966713）
- 以上均【已接收】。同组的 *Robust Defense Strategy for Network Security Against Unknown Attack Models*（对一组候选威胁模型取最坏情况）只在 NSF PAR 上看到，会刊【未核实】。
- GitHub：【未核实】。
- 问题：在贝叶斯攻击图上，**被攻陷状态**部分可观测时，序贯地选择防御和监控动作。
- 假设：BAG 结构与转移概率已知，不确定的是"当前被攻陷到哪一步"。
- 局限：【推断】POMDP 的规模受限；结构已知。
- 与 A：低到中威胁。审稿人可能以为"部分可观测加固"已经做过。A 要强调：A 的部分可观测指的是**事实（配置与资产）**，不是攻陷状态；A 做的是静态修复，不是在线响应。

### 1.5 漏洞优先级的数据驱动方法（学术与官方文档）

**[Q31] EPSS 系列**
- Jacobs, Romanosky, Edwards, Adjerid, Roytman, *Exploit Prediction Scoring System (EPSS)*, Digital Threats: Research and Practice 2(3) 2021【已接收】（R 笔记 [R47]）
- Jacobs, Romanosky, Suciu, Edwards, Sarabi, *Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights*, arXiv 2302.14172（v3 模型；据检索结果在 WEIS 2023 报告【已接收待核】）
- FIRST 官方说明页 https://www.first.org/epss/ 和 https://www.first.org/epss/how-it-works.html 【官方文档，本轮打开核实】
- GitHub：【未核实】（数据通过 FIRST 的 API 和每日 CSV 提供）。
- 问题：预测某个已公开 CVE 在未来 30 天内被在野利用的概率。
- 方法：官方说明页称当前模型是 XGBoost 梯度提升树，在正–未标注（PU）学习框架下训练（未观测到利用视为"未标注"，而不是"没有"），再做校准，使分数与观测到的 30 天利用率一致。
- 官方明列的局限：
  - 分数是总体层面的估计，不针对任何具体组织或暴露；
  - 需要结合资产清单等本地信息；
  - 新漏洞早期信号稀疏；
  - 低分不代表无风险；
  - 标签只覆盖合作方传感器能看到的利用。
- v4 情况：发布于 2025-03（二手来源）。模型开发者在 Empirical Security 博客中称"同等覆盖率下工作量从 50.7% 降到 6%"【厂商自述】。FIRST 官方页没有给版本号与性能数字。
- 与 A：低威胁，**是 A 的输入，也是对照**。EPSS 只回答"这个 CVE 在总体中被利用的可能性"，不回答"在这张网里修哪些能切断目标"。A 可以把 EPSS 当作 vulExists 或 vulProperty 的先验或特征，再把"按 EPSS 排序修复"作为基线。

**[Q32] Expected Exploitability: Predicting the Development of Functional Vulnerability Exploits**
- Suciu, Nelson, Lyu, Bao, Dumitraș；USENIX Security 2022, 377–394；【已接收】；https://www.usenix.org/conference/usenixsecurity22/presentation/suciu ；arXiv 2102.07869
- GitHub：【未核实】（作者另建在线平台 exploitability.app，据 arXiv 页）。
- 问题：漏洞公开后，随时间推移出现"功能性利用"的可能性。
- 方法：从公开后的文章、PoC 和社交媒体讨论中学习，并专门处理严重的标签噪声。
- 自报结果：在 103,137 个漏洞上精度从 49% 提到 86%（数字来自二手摘要，未对原文）。
- 假设：只用公开信息，不涉及具体环境。
- 与 A：低威胁。它是安全顶会"学习型漏洞优先级"的代表，可以作为特征来源引用；数字【未核实】。

**[Q33] SSVC 与 LEV（官方方法学）**
- SSVC：Spring, Hatleback, Householder, Manion, Shick, *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization*, CMU/SEI 白皮书 v1（2019-11），v2.0（2021-04），DTIC https://apps.dtic.mil/sti/tr/pdf/AD1088910.pdf 【官方文档】（WEIS 2020 版本【未核实】）。CISA 页面 https://www.cisa.gov/ssvc 本轮打开核实：CISA 决策树有 5 个决策点（利用状态、技术影响、可自动化、任务普遍性、公共福祉影响），4 个结果（Track、Track\*、Attend、Act）。GitHub：https://github.com/CERTCC/SSVC （HTTP 200 确认）。
- LEV：Mell, Spring, *Likely Exploited Vulnerabilities: A Proposed Metric for Vulnerability Exploitation Probability*, NIST CSWP 41, 2025-05（Crossref 核实 DOI 10.6028/NIST.CSWP.41）【官方文档】。基于 EPSS 随时间的累积，给出"已被利用"概率的下界估计（据二手转述）。
- 问题：结构化、按利益相关方的漏洞处置决策；以及"是否已被利用"的概率。
- 假设：逐个漏洞决策，不看网络拓扑与路径。
- 与 A：低威胁。SSVC 的"任务普遍性"可以和 A 的目标权重 w_t 对应；LEV 可作为"已被利用"事实的先验【推断】。

（另：VulRG, arXiv 2502.11143【预印本】，用通信图和依赖图结合 EPSS、CVSS 做补丁排序，没有形式化的预算最优化，属于启发式邻居。）

### 1.6 业界工具与开源实现（GitHub 均用 HTTP 状态码确认存在；元数据来自 GitHub API，查询时间 2026-11-14）

| 工具 | 归属 / 链接 | 许可（API） | 与需求 1 的关系 | 备注 |
|---|---|---|---|---|
| BloodHound CE | SpecterOps，https://github.com/SpecterOps/BloodHound （200；旧库 BloodHoundAD/BloodHound 跳转到 SpecterOps/BloodHound-Legacy） | Apache-2.0；最后推送 2026-11 | AD 与 Entra 攻击路径图；choke point 和 exposure 计算属于 **BloodHound Enterprise**。官方术语表把 choke point 定义为连接环境其余部分与 Tier Zero 的边，Exposure 定义为能到达特权资产的主体所占比例【官方文档，本轮打开】 | BHE 的 choke point 算法未公开【推断：属于启发式排序，没有最优性说明】 |
| SharpHound / AzureHound | https://github.com/SpecterOps/SharpHound ；https://github.com/SpecterOps/AzureHound （均 200） | 未查 | 数据采集器；**数据不全**（例如会话随时间变化）正是 [Q14] 的动机 | 只作为数据来源提及，不讨论用法 |
| DBCreator / adsimulator / ADSynth | https://github.com/BloodHoundAD/BloodHound-Tools ；https://github.com/nicolas-carolo/adsimulator ；https://github.com/AUCyberLab/ADSynth （均 200） | 未查 | 合成 AD 图，AD 学术工作的标准数据源 | ADSynth 指出前两者结构不真实 [Q19] |
| Adalanche | https://github.com/lkarlslund/Adalanche （200） | AGPL-3.0 | AD 攻击图可视化与探索，回答"谁实际上等同于域管理员" | 没有优化求解 |
| PlumHound | https://github.com/PlumHound/PlumHound （200） | GPL-3.0 | 面向蓝队和紫队的 BloodHound 报告 | 基于查询，没有优化 |
| AD_Miner | https://github.com/AD-Security/AD_Miner （200；原 Mazars-Tech 跳转） | GPL-3.0 | 用 Cypher 查询批量计算 AD 弱点与路径指标 | 没有优化 |
| ImproHound | https://github.com/improsec/ImproHound （200） | Apache-2.0；最后推送 2022-11 | 标出破坏 AD 分层的路径；被 [Q17][Q18] 引作动机 | 基本停更 |
| GoodHound | https://github.com/idnahacks/GoodHound （200） | 未声明 | 输出"按修复价值排序的路径清单" | 启发式排序 |
| PingCastle | https://github.com/netwrix/pingcastle （200；原 vletoux 跳转） | NOASSERTION | AD 健康检查评分 | 规则清单式，不是图优化 |
| Microsoft Security Exposure Management | 闭源；https://learn.microsoft.com/en-us/security-exposure-management/work-attack-paths-overview 【官方文档，本轮打开】 | 商业 | choke point 定义为多条攻击路径汇聚的节点；提供 blast radius；文档承认**数据缺失或不反映环境时，攻击路径可能不出现或不具代表性** | 这句承认可以直接作为 A 的动机（数据不全会让 choke point 不可靠） |
| XM Cyber、Tenable 等 | 闭源 | 商业 | choke point 产品化；"约 2% 暴露在 choke point 上"（B 笔记）【厂商自述】 | — |
| MITRE CTID Top ATT&CK Techniques | https://github.com/center-for-threat-informed-defense/top-attack-techniques （200） | Apache-2.0 | **技术层面**的 choke point（许多技术在此汇聚或分叉） | 与网络图层面的 choke point 是不同粒度 |
| MITRE CTID Attack Flow | https://github.com/center-for-threat-informed-defense/attack-flow （200） | 未查 | 攻击链表示，用户证言提到标注 choke point（B 笔记） | 没有优化 |
| MulVAL | https://github.com/risksense/mulval （200） | NOASSERTION（本地 upstream 为 GPL-3.0，见 D 笔记）；最后推送 2023-01 | 逻辑攻击图生成，自带基于概率的度量，没有修复优化 | 基线 |
| ThreatWeaver | https://github.com/GchlDev/ThreatWeaver （200） | 仓库未声明许可；PyPI 包 threat-weaver 1.0.0 | 读 README：可插拔交互规则、增量生成，对标 MulVAL；仓库只有 `main.py`、`3H1G.P`、`interaction.yaml` 和 README，**没有修复或 choke point 功能** | 基线（生成层），不是需求 1 的竞争者 |
| KubeHound / PMapper / Cartography | https://github.com/DataDog/KubeHound ；https://github.com/nccgroup/PMapper ；https://github.com/cartography-cncf/cartography （均 200） | 未查 | Kubernetes、AWS IAM 和云资产图 | 说明"攻击路径图"已扩展到云，但都没有带保证的修复优化 |

**工具层结论**【推断】：开源生态只做到"建图 + 查询 + 启发式排序"。带最优性的修复集只出现在学术工作里（[Q3][Q4][Q10][Q11][Q16]）。商业产品的 choke point 是"路径汇聚度"一类的启发式，官方文档自己承认数据不全时不具代表性。**没有任何工具对"数据缺失下 choke point 是否稳健"给出量化。**

---

## 2. SOTA 判断（按设定与指标）

总的前提：需求 1 的各条线**没有公共基准**。AD 线用 DBCreator、adsimulator 或 ADSynth 自己生成图；MulVAL 线用各自的样例网络。下表的"最强"都是同设定内、按论文自报结果的判断。

| 设定 | 指标 | 当前最强 | 证据 | 备注 |
|---|---|---|---|---|
| S1 MulVAL 式 AND/OR 图，事实已知，全部切断，最小代价 | 精确最优、求解时间 | 加权部分 MaxSAT 或 MinCostSAT 编码 [Q3][Q4]，配通用 MaxSAT 求解器 | 安全领域只有这两条精确路线；求解器排名见 R 笔记 [R56]（MSE 2024，作者自述） | 没有专门针对 MulVAL 的 FPT 或近似算法的公开工作；R 笔记 §1.2 的复杂度地图是本项目自己的推导 |
| S2 AD（OR 图）预算边阻断，图已知，攻击者选成功率最高的路径 | 精确最优、可扩展规模 | Guo 等 AAAI 2023 [Q11] | 树分解 DP 加核化 MIP，在 R4000（12,001 个节点）上精确求解，10 次随机试验 | 混合策略也覆盖；RL 版是 anytime 但没有最优性 |
| S2′ 同上，攻击者自适应，启发式 | 与最优值的差距 | Goel 等 EDO 系列 [Q12] | 自报 r500 上在 0.1% 以内（arXiv 2025，预印本）；GECCO 2022 在 R500 上小于 1% | 只在小图上能和最优值比 |
| S3 预算内最多断开多少源（多源单目标） | 断开源数、anytime 曲线 | Zhang 等 IJCAI 2024 spiral [Q16] | 自报显著优于 MCTS 与整图 ILP；代码公开 | 计数目标，不加权 |
| S4 图随时间变化（多快照） | 所有快照上的平均防御效果 | Ngo 等 INFOCOM 2024 dyMIP(m) [Q14]；RL 方向为 Goel 等 ESORICS 2024 [Q13] | 自报接近最优，并指出静态最优方案在动态图上表现差 | 平均情形，没有尾部或保证 |
| S5 修复动作能否执行未知（人在回路） | 期望查询或交互轮数 | Guo 等 AAAI 2024 [Q17]（逐边批准）；Ngo 等 IJCAI 2025 DPR [Q18]（路径式选边） | 前者自报限制视野的精确启发式胜过 RL、MCTS 和 8 种启发式，图上有数万条边 | 独立边、常数 p；纯 OR 图 |
| S6 规划式缓解（Stackelberg planning） | 求解时间、可扩展的对象数 | 小任务：符号 leader 搜索 [Q22, AAAI 2021]；大任务：lifted [Q22, ICAPS 2023] | ICAPS 2023 自报在数万个对象的任务上大幅领先 | 复杂度由 [Q23] 刻画；真实应用见 [Q24] |
| S7 参数随机的攻击图拦截 | 期望或 CVaR 损失、求解时间 | 风险厌恶的精确算法 Bhuiyan 2021；大实例上 SAA 加渐进对冲 Keith 2024 [Q26]；Khouzani 2019 的 MILP 在 2 万节点上通常不到 4 分钟（R 笔记） | 均为各自论文自报 | 结构已知 |
| S8 漏洞级利用概率（不看拓扑） | 覆盖率与效率、校准 | EPSS 当前版（v4）[Q31]；"功能性利用"方向为 Expected Exploitability [Q32] | 官方页：XGBoost + PU 学习 + 校准；v4 性能数字只有开发者自述 | 官方明确说不针对具体环境 |
| **S9 事实层不确定 + AND/OR + 对真值有保证的修复** | 等代价漏切率、等预算 regret | **空缺** | 本轮检索未发现 | 论文 A 的目标设定 |

**两点补充判断**【推断】：
1. AD 线的 SOTA 都依赖"AD 图近似树、路径短"的结构参数（树宽、分叉节点数、不分叉路径数）。MulVAL 的 AND 节点（尤其规则 0 的账户复用）恰恰破坏了这种结构，所以 AD 线的算法不能直接搬到 MulVAL 上。反过来，A 的线性片段（k = 0）上的最大流结果，相当于 AD 线"全部切断"情形的推广。
2. 规划式缓解（S6）在表达能力上最强（可以有删除效果），代价是规模。MulVAL 是单调的，完全不需要规划器，用 Datalog 加 MaxSAT 就够。因此 A 不必和 S6 比求解速度，只需说明模型是它的单调特例。

---

## 3. 未解决的大问题（按重要性排序）

**U1. 修复决策对"事实存在性不确定"的稳健性，并且对真值有可检验的保证。**
- 为什么难：
  - 不确定性在约束里（哪些推导成立），而不在目标系数里；
  - 问题是双层加组合；
  - 真实网络缺乏可复核的真值；
  - 后验一旦误设，贝叶斯意义的保证对真值就不成立（R 笔记 §2.3 P4）。
- 谁提过：
  - MSEM 官方文档承认数据缺失时攻击路径可能不具代表性 [Q34]；
  - INFOCOM 2024 指出静态快照只能捕获部分边，静态最优方案在动态图上表现差 [Q14]；
  - Almohri 2016 处理了概率连通性，但概率是手设的 [Q27]；
  - Beck 等 2023 的综述把"决策观测不确定"列为双层优化里比数据不确定更丰富的一类来源 [Q29]。
- 现状：没有工作同时做到"事实层 + AND/OR + 频率保证"。

**U2. 修复动作的可行性与业务约束未知。**
- 为什么难：管理员会否决删除，而否决的模式彼此相关（同一个组、同一个业务系统）；状态空间是指数级的；最优策略 #P 难 [Q17][Q18]。
- 谁提过：[Q17] 自述相关边留作未来工作；[Q18] 用 Bradley–Terry 模型，但置信分没有学习来源；Homer & Ou 2009 用"可用性需求"把它写成硬约束 [Q3]。
- 与 A 的关系：A 主线可以不碰这个问题，但应在讨论部分承认，"动作可行性的不确定"与"事实的不确定"是正交的两维。

**U3. 逻辑（AND/OR）攻击图上的近似算法与参数化算法。**
- 为什么难：AND 节点让最大流和最小割失效 [Q4]；一般 AND/OR 图等价于 MMSA，难近似 [Q6]；固定规则集（MulVAL）能编码多少难度还不清楚。
- 谁提过：Barrère 2020 [Q4]；R 笔记 §1.2.2 给出"规则 0 → 顶点覆盖"的化归（项目内推导）；数据库 resilience 线 [Q7] 只覆盖到 RPQ 和合取查询。
- 现状：递归 Datalog 的 resilience 分类本轮未检索到【推断，检索有限】。

**U4. 评估协议与基准的缺失。**
- choke point 没有统一定义：BloodHound 是边，MSEM 是汇聚节点，CTID 是技术，AssetRank 是排序。
- 修复效果没有真值。AD 线全是合成图（ADSynth 自述既有生成器结构不真实 [Q19]）。业界没有"暴露管理真能降低风险"的独立因果证据（B 笔记引 Vectra）。
- 为什么难：真实组织的数据敏感；最优解不唯一，并列很多（R 笔记 §1.3）。
- 对 A 的含义：A 预注册"属于某个预算 k 最优修复"的 choke 真值和等代价漏切率，本身就是可以写进贡献的评估协议。

**U5. 跨拓扑、跨时间的泛化保证。**
- 为什么难：RL 和 GNN 方法（[Q10] 的 GCN、[Q12]、[Q13]）只在合成分布内评估；多快照方法（[Q14]）对未来快照没有保证。
- 谁提过：[Q13] 的动机就是"此前工作都假设静态 AD"；需求 4 的方向笔记。
- 对 A 的含义：conformal 的可交换性假设决定了保证能推广到哪里（R 笔记 §2.4），跨族漂移时需要鲁棒 conformal 或回退到 R_U。

**U6. 漏洞级打分与图级修复的整合。**
- 为什么难：EPSS 是总体层面的、经过校准的 30 天概率，官方明说不针对具体环境 [Q31]；把它当作事实先验，要处理"利用发生"与"事实存在"语义上的差别，以及多个 CVE 之间的相关性。
- 谁提过：EPSS 官方建议结合资产清单等本地信息；VulRG（预印本）做了启发式融合。
- 现状：没有工作把校准过的漏洞概率传过 AND/OR 推导、得到带保证的修复决策【推断】。

**U7. 策略性或自适应攻击者与单调可达性之间的差距。**
- 说明：MulVAL 的"可达即失守"相当于最坏情况下的攻击者；Stackelberg 和博弈线（[Q20]–[Q24]）建模的是理性攻击者。两者在全部切断设定下一致，在预算残余设定下不一致（攻击者只走一条路）。
- 难点：引入攻击者偏好后需要第三层优化。Behnke & Steinmetz 2024 显示，限制计划长度时 Stackelberg 规划在多项式层级里又高一级 [Q23]。
- 对 A 的含义：A 选"残余可达目标数"作为损失是保守的，应在论文里说明这是有意的选择。

---

## 4. 对论文 A：已被做过、不能声称的点，与目前无人占据的点

### 4.1 已被做过、不能声称（附应引用的文献）

1. 攻击图上的最小代价加固或最小关键集 NP 难 → [Q1][Q2]。
2. 用 SAT、MinCostSAT 或 MaxSAT 在 MulVAL 或 AND/OR 图上求最优修复 → [Q3][Q4]。
3. 预算边阻断的 Stackelberg 模型，及其 FPT、树分解、核化 MIP、GNN 或 RL 启发式 → [Q10][Q11][Q12]。
4. 预算内"最多断开多少源或目标"的 anytime 算法 → [Q16]。
5. **在多张图实现或快照上联合优化同一个防御方案，用聚类选代表场景** → [Q14]。所以"后验样本上的 SAA"本身不能当作新意。
6. **"边状态未知 + 自适应查询揭示 + 修复"** → [Q17][Q18]。所以"主动询问以完成修复"在 OR 图、独立先验下已经做过。
7. 攻击图上的随机、CVaR、SAA 拦截 → [Q26]。
8. 概率化的图结构（连通性概率）下的加固 → [Q27]。
9. 未知漏洞的计数度量和多样性优化 → [Q28]。
10. 防守代价与攻击成功之间的 Pareto 前沿，以及大规模真实基础设施上的缓解分析 → [Q21][Q24]。
11. choke point 和 exposure 作为产品输出 → BloodHound Enterprise、MSEM、XM Cyber（工具表）。
12. 部分可观测（被攻陷状态）下的序贯防御 → [Q30]。
13. 用学习模型（GCN、RL）近似攻击者或防守方的最优响应 → [Q10][Q12][Q13]。

### 4.2 目前无人占据（本轮检索范围内；均为【推断，检索有限】）

| 编号 | 空白 | 与最近邻的区别 | 风险 |
|---|---|---|---|
| G1 | 事实层（配置、资产、漏洞元数据是否存在）的不确定性，由部分观测学出，在 MulVAL 递归 AND/OR 图上做修复，并用 CRC/LTT 给出**对真值的有限样本频率保证**（R 笔记 D9） | [Q14] 的场景是观测快照、求平均；[Q17] 的不确定性在动作可行性上、先验独立、没有对真值的保证；[Q27] 的概率是手设的 | 中：Adelaide 团队很可能把 [Q17] 推广到"边相关 + 边阻断"，2027 年的 AAAI/IJCAI 有被抢先的风险【推断】 |
| G2 | 包络 L ⊆ F\* ⊆ U 带来的**确定性认证**：必修项和已证安全的目标，即"已证明 / 待验证"两层修复（D 笔记命题 1–3） | 没有工作给出与学习模型无关的确定性下界与上界 | 低 |
| G3 | **MulVAL 规则集本身的复杂度地图**：线性片段用最大流精确求解；以规则 0 节点数 k 为参数 FPT；规则 0 经由顶点覆盖 NP 难且 APX 难；成组动作对应 label cut | AD 线是 OR 图，那里"全部切断"本身多项式可解，难度来自预算或目标；[Q6] 是一般电路上的结果 | 中：证明要严格写出（R 笔记 §1.2 的反例和化归尚未经同行检查） |
| G4 | **类别级成批补采的 VoI**，以修复决策损失为目标（拉取某区域的配置、某主机的资产清单、某 CVE 的元数据） | [Q17] 查询单条边的可行性，先验独立，目标是尽快得出结论 | 中：必须在实验里和 [Q17] 的退化版本对比 |
| G5 | **决策级评估协议**：等代价漏切率、等预算归一化 regret、"属于某预算 k 最优修复"的 tie-aware choke 真值、AIT 漏洞层的负对照 | 现有工作要么报最优值或时间（学术），要么报汇聚度（业界） | 低 |
| G6 | 从仿真到真实（CAGE 4 与合成族校准，AIT 验证）时，修复保证的可迁移性及其失效检测 | [Q13] 和 [Q12] 在合成图上训练、测试，没有保证 | 中到高：依赖 CAGE 4 真值转换器（R 笔记未核实项） |
| G7 | 把 EPSS、LEV 这类校准过的漏洞级概率作为事实先验，与遥测证据融合，传过 AND/OR 推导，得到带保证的修复 | EPSS 只给总体层面的概率；VulRG 是启发式 | 低到中 |

### 4.3 写作与实验上的具体建议

1. **Related Work 的区分句**（建议直接写进论文）：
   - 对 [Q14]：A 的场景来自事实层后验，而不是观测快照；A 控制的是对真值的漏切率，不是快照平均。
   - 对 [Q17][Q18]：A 的不确定性在事实存在性上，与动作可行性正交；A 的后验相关；A 是 AND/OR 图；A 优化的是修复损失，不是查询次数。
   - 对 [Q27]：A 的概率由部分观测学出并经过校准，另有确定性包络。
   - 对 [Q20]：A 扰动的是图结构，不是参数。
2. **新增基线**（在 D 笔记 B1–B11、R 笔记 AssetRank 和 Γ-鲁棒之外）：
   - "快照式 SAA"：把后验样本当作 [Q14] 的快照，对样本求和后联合求解，不做 conformal 校准。这是 A 去掉保证层后的版本，可以直接回答"保证层值多少"。
   - [Q16] 的 spiral：在 OR 退化实例上作预算设定的基线（代码公开）。
   - [Q11] 的精确 MIP：在 OR 退化实例上对拍。
   - BloodHound 式 exposure 排序，以及 MSEM 式汇聚度排序：业界启发式基线。
   - EPSS 排序修复：漏洞级基线。
3. **新增数据**：用 ADSynth（[Q19]）生成 AD 风格的图，按 R 笔记 X4 的三种缺失机制遮盖事实，作为合成族里"OR 退化"的一个子族，便于和 AD 线直接比较。
4. **复杂度部分的定位**：引 [Q10][Q11][Q16] 说明 OR 图上预算问题的难度，引 [Q6][Q7] 说明一般 AND/OR 与数据库 resilience，再给出 MulVAL 专属的复杂度地图（G3）。

---

## 5. 核实记录

### 5.1 本轮亲自打开或下载核对的

- **Crossref DOI 查询**（题目、会刊、年份、页码、作者）：
  - [Q8] 10.1109/CSF51468.2021.00003
  - [Q9] 10.1109/ACCESS.2022.3200601
  - [Q11] 10.1609/aaai.v37i5.25701
  - [Q12] 10.1145/3512290.3528729；10.1145/3688401
  - [Q13] 10.1007/978-3-031-70879-4_17
  - [Q14] 10.1109/INFOCOM52122.2024.10621210
  - [Q15] 10.1145/3638529.3654035
  - [Q16] 10.24963/ijcai.2024/782
  - [Q17] 10.1609/aaai.v38i18.30059
  - [Q18] 10.24963/ijcai.2025/852
  - [Q19] 10.1109/DSN58291.2024.00021
  - [Q21] 10.1609/aaai.v32i1.12090；10.1145/3297280.3297473
  - [Q22] 10.1609/aaai.v35i13.17425；10.1609/icaps.v33i1.27215
  - [Q23] 10.1609/icaps.v34i1.31456
  - [Q24] 10.1145/3567595
  - [Q25] 10.1007/978-3-030-64793-3_8
  - [Q26] 10.1287/opre.46.2.184；10.1016/j.cor.2016.05.005
  - [Q28] 10.1016/j.comcom.2019.06.004
  - [Q29] 10.1016/j.ejor.2023.01.008；10.1016/j.ejor.2019.06.024
  - [Q30] 10.1109/TIFS.2018.2819967；10.1049/2024/7966713
  - [Q33] 10.6028/NIST.CSWP.41
- **下载 PDF 并用 pdftotext 核对正文**（模型假设、规模、代码声明）：
  - [Q10] arXiv 2112.13175：W[1] 难、入口均匀、GCN 不用真实攻击者数据；
  - [Q11] arXiv 2212.04326：NP 难、R2000 与 R4000 规模、源码在补充材料；
  - [Q14] arXiv 2312.16820：式 (2) 对快照求和、会话类边开关；
  - [Q16] IJCAI PDF：NP 难、GitHub 链接；
  - [Q17] arXiv 2302.13036v3：独立边、常数 p、#P 难、相关边留作未来工作；
  - [Q18] arXiv 2505.01028：Bradley–Terry 模型、#P 难；
  - [Q22] Sauer ICAPS 2023 作者 PDF 和 Torralba AAAI 2021 作者 PDF：摘要、Zenodo 代码声明、Di Tizio 2022 的引用；
  - [Q23] arXiv 2403.17826：摘要。
- **arXiv 摘要页**：2505.11710、2406.19596、2607.22009、1705.05088、2302.13036、2505.01028、2312.16820、1906.10943、2407.06142（后者是边缘计算网络，与攻击图无关，已排除）。
- **官方文档页**：
  - FIRST EPSS 主页与 how-it-works 页（模型类型、PU 学习、校准、官方局限）；
  - CISA SSVC 页（决策点与结果）；
  - BloodHound 官方术语表（choke point、exposure 定义，以及 choke point 只属于 Enterprise）；
  - Microsoft Learn MSEM 攻击路径页（choke point 定义，承认数据不全时攻击路径不具代表性）；
  - ICDT 2026 Comer & Tannen 的 LIPIcs 页。
- **GitHub**（curl 读 HTTP 状态码；部分用 GitHub API 读描述、许可和最后推送时间，查询中途 API 额度用完）：
  - 存在（200）：SpecterOps/BloodHound、SpecterOps/BloodHound-Legacy、SpecterOps/SharpHound、SpecterOps/AzureHound、lkarlslund/Adalanche、PlumHound/PlumHound、AD-Security/AD_Miner、improsec/ImproHound、idnahacks/GoodHound、netwrix/pingcastle、center-for-threat-informed-defense/top-attack-techniques、center-for-threat-informed-defense/attack-flow、risksense/mulval、GchlDev/ThreatWeaver、YMZhang7/ijcai24_judicious_partition、AUCyberLab/ADSynth、BloodHoundAD/BloodHound-Tools、nicolas-carolo/adsimulator、CERTCC/SSVC、DataDog/KubeHound、nccgroup/PMapper、cartography-cncf/cartography；
  - 跳转（301）：BloodHoundAD/BloodHound、Mazars-Tech/AD_Miner、lyft/cartography、vletoux/pingcastle、adsynthesizer/ADSynth；
  - 不存在（404）：SpecterOps/BloodHound-Tools。
  - ThreatWeaver 另读了 README 与根目录文件列表。

### 5.2 沿用前序笔记的核实结果（本轮没有重新打开）

- [Q1]–[Q7] 的大部分条目：R 笔记 §1.1 与 [R4]–[R12]；
- [Q20] Durkota（R 笔记读过原文第 5 节）；
- [Q26] Bhuiyan、Keith；[Q27] Almohri；[Q28] k-zero-day；[Q29] Borrero；
- [Q31] EPSS 2021 期刊信息；
- 业界数字（XM Cyber 2%、BloodHound 数据表）：B 笔记，均为【厂商自述】。

### 5.3 没有核实或只有二手来源的

- GECCO 2022、TELO 2025、GECCO 2024、ESORICS 2024 有没有公开代码：只看了 arXiv 页，没有逐个检索 GitHub。
- EPSS v3 是否在 WEIS 2023 正式报告：来自检索摘要；v4 的性能数字只有开发者博客【厂商自述】。
- Expected Exploitability 的 49% → 86%：来自二手摘要，没有对原文。
- SSVC 的 WEIS 2020 版本；LEV 的具体公式和"把 KEV 内漏洞的 EPSS 设为 1"的建议：都只有二手转述。
- Kazeminajafabadi & Imani 的鲁棒防御论文：会刊未核实。
- [Q13] 中"防守方能看到每个时刻的图"：据摘要推断，没有读正文。
- [Q21] SAC 2019 是否用概率攻击者：摘要没有说明。
- BloodHound Enterprise 与 CE 功能对比表的具体单元格没有读到；"choke point 只属于 Enterprise"来自术语表和检索摘要。
- Ngo 博士论文中"从管理员决策学习删边策略"那一章的独立论文版本：未找到。

### 5.4 检索覆盖的局限

- 本轮 WebSearch 在中途达到会话上限（多个子任务共享 200 次），以下方向**没有检索完**：
  - 2022–2026 年运筹学期刊（IISE Transactions、C&OR、INFORMS JoC）里攻击图上的两阶段随机或机会约束拦截；
  - 基于 ASP 的攻击图加固；
  - attack-defense tree 上的 ILP 对策选择（只检索到 2017 年的分支定界和一份二手综述，没有写进文献表）；
  - 2026 年 AAAI/IJCAI 中可能新出现的 AD 防御论文（检索没有结果，但不能排除漏检）。
  如果需要补齐，请在后续消息里让我继续检索。
- dblp 和 ICAPS 官方页被机器人检查页（Anubis、BotStopper）拦截，没有尝试绕过，改用 Crossref 和作者自己的 PDF。
- 本轮没有向任何外部服务提供邮箱或个人信息。
- 下载的 PDF 和抽取的文本放在 scratchpad 目录 `/tmp/claude-1000/-home-hongyi----Incremental-AttackGraph-Hypergame/49df2fb9-7d73-40b6-b965-8256da624dde/scratchpad/req1/`，只用于核对，没有写进项目目录。

---

## 6. 参考文献（[Q#]）

[Q1] S. Jha, O. Sheyner, J. Wing, *Two formal analyses of attack graphs*, CSFW 2002.【已接收·经典】https://pages.cs.wisc.edu/~jha/jha-papers/security/CSFW_2002_1.html
[Q2] L. Wang, S. Noel, S. Jajodia, *Minimum-cost network hardening using attack graphs*, Computer Communications 29(18) 2006, 3812–3824.【已接收·经典】https://doi.org/10.1016/j.comcom.2006.06.018 ；S. Noel, S. Jajodia, B. O'Berry, M. Jacobs, ACSAC 2003, 86–95. https://doi.org/10.1109/CSAC.2003.1254313
[Q3] J. Homer, X. Ou, *SAT-solving approaches to context-aware enterprise network security management*, IEEE JSAC 27(3) 2009, 315–322.【已接收·经典】https://doi.org/10.1109/JSAC.2009.090407
[Q4] M. Barrère, C. Hankin, N. Nicolaou, D. G. Eliades, T. Parisini, *Measuring cyber-physical security in industrial control systems via minimum-effort attack strategies*, JISA 52 (2020) 102471.【已接收】https://doi.org/10.1016/j.jisa.2020.102471
[Q5] P. Zhang, J.-Y. Cai, L.-Q. Tang, W.-B. Zhao, *Approximation and hardness results for label cut and related problems*, J. Comb. Optim. 21(2) 192–208.【已接收·经典】https://doi.org/10.1007/s10878-009-9222-0
[Q6] V. Guruswami, B. Lin, X. Ren, X. Zheng, *On the Approximability of Parameterized Minimum Monotone Satisfying Assignment*, APPROX/RANDOM 2026, LIPIcs 392.【已接收】https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.APPROX/RANDOM.2026.20
[Q7] N. Makhija, W. Gatterbauer, PACMMOD 1(4) 2023（SIGMOD 2024）https://doi.org/10.1145/3626715 ；A. Amarilli, W. Gatterbauer, N. Makhija, M. Monet, PODS 2025 https://doi.org/10.1145/3725245 ；J. Comer, V. Tannen, *The Complexity of Finding Missing Answer Repairs*, ICDT 2026 https://drops.dagstuhl.de/storage/00lipics/lipics-vol365-icdt2026/html/LIPIcs.ICDT.2026.12/LIPIcs.ICDT.2026.12.html 【均已接收】
[Q8] O. Stan, R. Bitton, M. Ezrets, M. Dadon, M. Inokuchi, Y. Ohta, T. Yagyu, Y. Elovici, A. Shabtai, *Heuristic Approach for Countermeasure Selection Using Attack Graphs*, IEEE CSF 2021, 1–16.【已接收】https://doi.org/10.1109/CSF51468.2021.00003 ；arXiv 1906.10943
[Q9] W. Widel, P. Mukherjee, M. Ekstedt, *Security Countermeasures Selection Using the Meta Attack Language and Probabilistic Attack Graphs*, IEEE Access 10 (2022) 89645–89662.【已接收】https://doi.org/10.1109/ACCESS.2022.3200601
[Q10] M. Guo, J. Li, A. Neumann, F. Neumann, H. Nguyen, *Practical Fixed-Parameter Algorithms for Defending Active Directory Style Attack Graphs*, AAAI 2022, 36:9360–9367.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/21167 ；https://arxiv.org/abs/2112.13175
[Q11] M. Guo, M. Ward, A. Neumann, F. Neumann, H. Nguyen, *Scalable Edge Blocking Algorithms for Defending Active Directory Style Attack Graphs*, AAAI 2023, 37(5):5649–5656.【已接收】https://doi.org/10.1609/aaai.v37i5.25701 ；https://arxiv.org/abs/2212.04326
[Q12] D. Goel, M. Ward-Graham, A. Neumann, F. Neumann, H. Nguyen, M. Guo, GECCO 2022, 1191–1199 https://doi.org/10.1145/3512290.3528729 ；D. Goel 等, ACM TELO 5(3) 2025 https://doi.org/10.1145/3688401 【已接收】；D. Goel, H. Ahmad, K. Moore, M. Guo, arXiv 2505.11710【预印本】https://arxiv.org/abs/2505.11710
[Q13] D. Goel, K. Moore, M. Guo, D. Wang, M. Kim, S. Camtepe, *Optimizing Cyber Defense in Dynamic Active Directories through Reinforcement Learning*, ESORICS 2024, LNCS, 332–352.【已接收】https://doi.org/10.1007/978-3-031-70879-4_17 ；https://arxiv.org/abs/2406.19596
[Q14] H. Q. Ngo, M. Guo, H. Nguyen, *Catch Me if You Can: Effective Honeypot Placement in Dynamic AD Attack Graphs*, IEEE INFOCOM 2024, 451–460.【已接收】https://doi.org/10.1109/INFOCOM52122.2024.10621210 ；https://arxiv.org/abs/2312.16820
[Q15] H. Q. Ngo, M. Guo, H. Nguyen, *Optimizing Cyber Response Time on Temporal Active Directory Networks Using Decoys*, GECCO 2024, 1309–1317.【已接收】https://doi.org/10.1145/3638529.3654035 ；https://arxiv.org/abs/2403.18162
[Q16] Y. Zhang, M. Ward, H. Nguyen, *Practical Anytime Algorithms for Judicious Partitioning of Active Directory Attack Graphs*, IJCAI 2024, 7074–7081.【已接收】https://doi.org/10.24963/ijcai.2024/782 ；代码 https://github.com/YMZhang7/ijcai24_judicious_partition
[Q17] M. Guo, J. Li, A. Neumann, F. Neumann, H. Nguyen, *Limited Query Graph Connectivity Test*, AAAI 2024, 38(18):20718–20725.【已接收】https://doi.org/10.1609/aaai.v38i18.30059 ；https://arxiv.org/abs/2302.13036
[Q18] H. Q. Ngo, M. Guo, H. X. Nguyen, *Adaptive Wizard for Removing Cross-Tier Misconfigurations in Active Directory*, IJCAI 2025, 7661–7669.【已接收】https://doi.org/10.24963/ijcai.2025/852 ；https://arxiv.org/abs/2505.01028
[Q19] N. L. Nguyen, N. Falkner, H. Nguyen, *ADSynth: Synthesizing Realistic Active Directory Attack Graphs*, IEEE/IFIP DSN 2024, 66–74.【已接收】https://doi.org/10.1109/DSN58291.2024.00021 ；代码 https://github.com/AUCyberLab/ADSynth
[Q20] K. Durkota, V. Lisý, B. Bošanský, C. Kiekintveld, IJCAI 2015, 526–531 https://ijcai.org/proceedings/2015/80 ；期刊版 Computers & Security 87 (2019) 101578 https://doi.org/10.1016/j.cose.2019.101578 ；GameSec 2015 不完全信息版 https://www.cs.utep.edu/kiekintveld/papers/2015/dlbk_approximate_attack_graphs_GameSec.pdf 【已接收·经典】
[Q21] P. Speicher, M. Steinmetz, M. Backes, J. Hoffmann, R. Künnemann, *Stackelberg Planning: Towards Effective Leader-Follower State Space Search*, AAAI 2018 https://doi.org/10.1609/aaai.v32i1.12090 ；P. Speicher, M. Steinmetz, J. Hoffmann, M. Backes, R. Künnemann, *Towards Automated Network Mitigation Analysis*, ACM SAC 2019, 1971–1978 https://doi.org/10.1145/3297280.3297473 【已接收·经典】
[Q22] Á. Torralba, P. Speicher, R. Künnemann, M. Steinmetz, J. Hoffmann, *Faster Stackelberg Planning via Symbolic Search and Information Sharing*, AAAI 2021, 35:11998–12006 https://doi.org/10.1609/aaai.v35i13.17425 ；P. Sauer, M. Steinmetz, R. Künnemann, J. Hoffmann, *Lifted Stackelberg Planning*, ICAPS 2023, 33(1):370–374 https://doi.org/10.1609/icaps.v33i1.27215 【已接收】
[Q23] G. Behnke, M. Steinmetz, *On the Computational Complexity of Stackelberg Planning and Meta-Operator Verification*, ICAPS 2024, 34:20–24.【已接收】https://doi.org/10.1609/icaps.v34i1.31456 ；https://arxiv.org/abs/2403.17826
[Q24] G. Di Tizio, P. Speicher, M. Simeonovski, M. Backes, B. Stock, R. Künnemann, *Pareto-optimal Defenses for the Web Infrastructure: Theory and Practice*, ACM TOPS 26(2) 2023, 1–36.【已接收】https://doi.org/10.1145/3567595
[Q25] J. Letchford, Y. Vorobeychik, *Optimal interdiction of attack plans*, AAMAS 2013, 199–206 https://ifaamas.csc.liv.ac.uk/Proceedings/aamas2013/docs/p199.pdf 【已接收·经典】；K. Milani 等, *Harnessing the Power of Deception in Attack Graph-Based Security Games*, GameSec 2020, LNCS 147–167 https://doi.org/10.1007/978-3-030-64793-3_8 【已接收】
[Q26] K. J. Cormican, D. P. Morton, R. K. Wood, Operations Research 46(2) 1998 https://doi.org/10.1287/opre.46.2.184 ；A. K. Nandi, H. R. Medal, S. Vadlamani, Computers & OR 75 (2016) 118–131 https://doi.org/10.1016/j.cor.2016.05.005 ；T. H. Bhuiyan 等, IJCIP 32 (2021) 100408 https://doi.org/10.1016/j.ijcip.2021.100408 ；K. Keith, K. K. Castillo-Villar, T. H. Bhuiyan, C&IE 2024 https://www.sciencedirect.com/science/article/abs/pii/S0360835224000330 【均已接收】
[Q27] H. M. J. Almohri, L. T. Watson, D. Yao, X. Ou, IEEE TDSC 13(4) 2016, 474–487.【已接收·经典】https://doi.org/10.1109/TDSC.2015.2411264
[Q28] L. Wang, S. Jajodia, A. Singhal, P. Cheng, S. Noel, *k-Zero Day Safety*, IEEE TDSC 11(1) 2014, 30–44 https://doi.org/10.1109/TDSC.2013.24 ；D. Borbor, L. Wang, S. Jajodia, A. Singhal, Computer Communications 145 (2019) 96–112 https://doi.org/10.1016/j.comcom.2019.06.004 【已接收】
[Q29] J. C. Smith, Y. Song, EJOR 283(3) 2020, 797–811 https://doi.org/10.1016/j.ejor.2019.06.024 ；Y. Beck, I. Ljubić, M. Schmidt, EJOR 311(2) 2023, 401–426 https://doi.org/10.1016/j.ejor.2023.01.008 ；J. S. Borrero, O. A. Prokopyev, D. Sauré, Operations Research 67(1) 2019 https://doi.org/10.1287/opre.2018.1773 【均已接收】
[Q30] E. Miehling, M. Rasouli, D. Teneketzis, IEEE TIFS 13(10) 2018, 2490–2505 https://doi.org/10.1109/TIFS.2018.2819967 【已接收·经典】；A. Kazeminajafabadi, M. Imani, IET Information Security 2024 https://doi.org/10.1049/2024/7966713 【已接收】
[Q31] J. Jacobs 等, *EPSS*, DTRAP 2(3) 2021 https://doi.org/10.1145/3436242 【已接收】；J. Jacobs, S. Romanosky, O. Suciu, B. Edwards, A. Sarabi, arXiv 2302.14172 https://arxiv.org/abs/2302.14172 【预印本；WEIS 2023 待核】；FIRST EPSS 官方页 https://www.first.org/epss/ ，https://www.first.org/epss/how-it-works.html 【官方文档】；v4 发布说明 https://research.empiricalsecurity.com/research/introducing-epss-version-4 【厂商自述】
[Q32] O. Suciu, C. Nelson, Z. Lyu, T. Bao, T. Dumitraș, *Expected Exploitability: Predicting the Development of Functional Vulnerability Exploits*, USENIX Security 2022, 377–394.【已接收】https://www.usenix.org/conference/usenixsecurity22/presentation/suciu ；https://arxiv.org/abs/2102.07869
[Q33] J. M. Spring 等, *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization*, CMU/SEI 2019（v2.0 2021）https://apps.dtic.mil/sti/tr/pdf/AD1088910.pdf ；CISA SSVC https://www.cisa.gov/ssvc ；https://github.com/CERTCC/SSVC 【官方文档】；P. Mell, J. Spring, NIST CSWP 41 (2025) https://doi.org/10.6028/NIST.CSWP.41 【官方文档】
[Q34] 工具与官方文档：BloodHound 术语表 https://bloodhound.specterops.io/resources/glossary/overview ；Microsoft Security Exposure Management 攻击路径页 https://learn.microsoft.com/en-us/security-exposure-management/work-attack-paths-overview ；其余 GitHub 链接见 §1.6 工具表。【官方文档 / 开源项目】

前序笔记交叉引用：R 笔记 = `reports/05_论文A 实验设计 工具 与拆分/调研笔记/A_remediation_layer.md`；D 笔记 = 同目录 `A_decision_layer.md`；`reports/04_攻击者Agent 真问题 与方向调整/调研笔记/A_venue_problems.md` §2.5；同目录 `B_practice_programs.md` §1.2。
