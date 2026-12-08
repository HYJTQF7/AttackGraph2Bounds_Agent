# 调研笔记：论文 A 的修复层（需求 1：修复产能有限时的修复优先级）

> 日期：2026-11-14。范围只有需求 1：choke point、最小修复集，以及"下一步该补哪块数据"。只写防御侧的网络加固优化、数据采集决策、评估方法与工具。
> 与同目录两份笔记的分工：
> - `A_decision_layer.md`（下称 **D 笔记**）已经覆盖经典加固文献、复杂度初判、包络推出的两层决策（命题 1–5）、SAA/机会约束/CVaR 的写法、求解器选型和 E1–E6 实验。本笔记**不重复**这些内容，只做三件事：(1) 后验上的稳健决策怎样和 conformal 集合结合；(2) 核实 D 笔记的关键结论，写明分歧；(3) 补 D 笔记没有的需求 1 实验。
> - `B_reliable_generation.md`（下称 **B 笔记**）提供事实后验样本、位向量传播、嵌套集合 Ŝ_λ、CRC/LTT 和"决策穿透"。本笔记直接使用这些产出。
> - D 笔记里需求 2 的部分（复测、检测覆盖）本轮不看。
>
> 标注：【已接收】【预印本】【官方文档】【本地核对】（只读核对项目文件）【推断】（本笔记自己的推导，需要在论文里写证明）【未核实】。方括号编号 [Rn] 对应 §8；[Dn] 指 D 笔记的参考文献编号。

---

## 0. BLUF

1. **D 笔记的会刊与书目大体正确。** 本轮逐条复核了 23 项（§1.1），其余多数只需补卷期页，有 4 处要改：
   - Gurobi 学术版"不能用于容器"只对 Named-User 许可成立；Academic WLS 许可可以在 Docker 里用，有效期 90 天，可续 [R53]。
   - B 笔记把"最小修复集 NP 难"挂在 Noel 等 ACSAC 2003 上，但该文摘要没有这个结论，只说依赖图表示是"低阶多项式"复杂度 [R11]。NP 难应引 Jha–Sheyner–Wing CSFW 2002：该文证明问题与最小碰撞集多项式等价 [R4]。
   - 半导体 SAA 那篇 [D13] 的作者是 Keith、Castillo-Villar、Bhuiyan [R19]。
   - Guruswami 等的 MMSA 参数化论文已收进 APPROX/RANDOM 2026 的 LIPIcs 第 392 卷，D 笔记标的"未核实"可以去掉 [R7]。

2. **复杂度：有两处不同意，一处要补强**（§1.2）【推断，需写正式证明】：
   - **命题 4a 的多项式条件不充分。** "每条可删叶子的消费者都推出同一个结论"不够。一个 AND 节点里有两个以上可删叶子、并且共享关系"交叉"时，D 笔记的流网络构造会引入虚假路径，算出的最优值错误（反例见 §1.2.1）。正确的充分条件要再加一条："每个 AND 节点至多一个可删叶子"，或者可删叶子的共享结构是层状/完全二部的。好消息是：在"删 hacl + 按（主机, CVE）打补丁、服务和账户不可删"这个最常用的动作目录下，MulVAL 规则 2 的"漏洞 × 服务"天然是完全二部结构，条件成立。
   - **单事实动作下，只要规则 0 在场就已经 NP 难。** 本笔记给出一个从顶点覆盖的化归（§1.2.2）：只删单条 hacl、每条叶子单头、每个 AND 至多一个可删叶子，但借规则 0（账户复用）构造"两端都暴露才可达"的目标，最小修复恰好等于最小顶点覆盖。所以问题 NP 难，而且近似难度不低于顶点覆盖。D 笔记 4d 用 MMSA 给出的难近似性，只对一般 AND/OR 图成立，**对 MulVAL 规则集本身还没有化归**。两者合起来，复杂度按两个轴划分："规则 0 节点数 k"和"动作是否成组"（§1.2.4 的表）。
   - **4b（成组动作对应 label cut）结论正确，但化归需要异质代价或复制构造。** 而且在 CAGE 4 上不构成实际障碍：CAGE 4 只有 9 个子网 [R52]，区域对动作至多 72 个，MILP 一下就能精确解。

3. **决策层的核心建议：校准"保守度"，不只校准事实集合。**（§2）【推断】
   - B 笔记的做法是先对事实层做覆盖（Ŝ_λ），再在 M(Ŝ_λ) 上求修复。保证成立，但"覆盖锥内全部真事实"要求很高，λ̂ 会被压得很低，结果接近 OPT(U)，也就是过修。
   - 推荐改为**直接对决策损失做风险控制**：
     1. 用后验构造一条随保守度 θ 单调嵌套的修复路径 R_θ，θ 可以是机会约束水平、CVaR 水平或 Ŝ_λ 的阈值，终点是一个能切断 M(U) 的修复。
     2. 对"漏切"损失做 CRC。
   - 包络正好提供 CRC 需要的"安全端点"：只要 L ⊆ F\* ⊆ U，任何切断 M(U) 的修复漏切损失都恒为 0。嵌套使漏切损失随 θ 单调，所以可以直接用 CRC，不必退到 LTT。
   - 漏切蕴含锥内覆盖失败，所以按决策校准**不会比按覆盖校准更保守**（命题 P3）。

4. **贝叶斯保证和频率保证必须分开写。**
   - 机会约束 SAA 与场景法只保证"在后验 q(F|O) 下漏切概率 ≤ ε"。例如"切断全部 N 个后验样本"的解，在 N ≥ (|A| ln2 + ln(1/β))/ε 时，以 1−β 的置信度满足后验漏切 ≤ ε（§2.3）。
   - 后验误设时，这对真值 F\* 不构成保证；把机会约束水平 β 本身拿去 conformal 校准，才能变成频率保证。
   - **建议把"后验误设扫描"列为必做实验**（X3），用它展示 conformal 层的独立价值。

5. **决策导向学习（DFL）不宜作主方法。**
   - SPO+ 处理的是"目标函数系数未知"[R33]，本问题的未知量在**约束**里（哪些事实存在决定哪些推导成立），属于更新、也更难的"约束参数未知"一支 [R37][R38]。
   - Elmachtoub 等证明：模型类设定正确时，先估计再优化（ETO）的整个 regret 分布都随机占优于一体化方法（IEO），设定错误时则反过来 [R34]【预印本】。
   - DFL 训练出的概率一般不再校准，会削弱 R4（校准层）的叙事。
   - 建议主线用 ETO + 决策校准（只学一个一维保守度 θ），DFL 只作消融（§2.6）。

6. **已有工作的空白判断仍然成立，但要补引三条近邻**（§2.7）：
   - Wang 等的 k-zero-day safety（TDSC 2014）[R21]：计数"需要多少个未知漏洞才能攻陷资产"，就是"未知事实上的预算不确定集"，可作 Γ-鲁棒基线和一个附加指标。
   - Sawilla & Ou 的 AssetRank（ESORICS 2008）[R22]：MulVAL 原生的 AND/OR 关键资产排序，应替换 D 笔记 B7 的普通中心性，作 choke point 基线。
   - Borrero–Prokopyev–Sauré（Operations Research 2019）[R23]：拦截方在不完全信息下边拦截边学习，是"在不全的图上做加固决策"的运筹学先例。

   本轮仍没有检索到"事实层不全 + 可证明包络 + 修复决策"的已有工作【推断，检索有限】。

7. **需求 1 缺 12 个实验**，D 笔记的 E1–E6 没有覆盖（§5）。最关键的三个：
   - X1：真值重建与包络松紧闸门。先在 AIT 和 CAGE 4 上测 OPT(U)/OPT(L) 与 OPT(F\*)；包络已经很紧的话，学习层在决策上没有价值，要提前知道。
   - X2：决策校准主实验。
   - X5：AIT 漏洞层负对照。AIT 的漏洞真值是 10% 随机抽样，学习方法在这一维上**不应**胜过先验；胜过就说明有泄漏。

8. **指标和检查点**：建议把 README 里 A 检查点的主判据，从"choke point recall@k 或修复集 Jaccard"改成"**等代价下的漏切率或归一化 regret**"，recall 和 Jaccard 降为次要指标。理由：
   - 最优解不唯一；
   - 单点 choke 在 AND/OR 图上大量并列为 0；
   - 代理指标可能变好，而真实残余并没有下降。

   choke 真值建议改为"属于某个预算 k 最优修复"（§1.3）。

9. **规模**：同意 D 笔记"规模不是主体"。补一条：
   - 规则 1（本地提权）的 3,158 个 AND 节点可以按"同头、同派生前提"合并成 ≤30 个，每个挂一个"该主机全部本地漏洞"的析取叶子；
   - 再加上目标锥剪枝，russellmitchell 上单世界决策子图估计只有数百到两千个变量【推断】（§4.2）。

   真正的规模压力来自 S 个场景的复制，以及 M(U) 中 hacl 的 unknown（5,102 条端点级记录）。

---

## 1. 核实 D 笔记的关键结论

### 1.1 会刊与书目

| # | D 笔记的说法 | 本轮核实 | 结论 |
|---|---|---|---|
| D1 | Wang, Noel, Jajodia, Computer Communications 2006 | 29(18):3812–3824，DOI 10.1016/j.comcom.2006.06.018（Crossref）[R12] | 正确，补卷期页 |
| D2 | Noel 等 ACSAC 2003 | pp. 86–95，DOI 10.1109/CSAC.2003.1254313 [R11]。摘要强调依赖图表示是"低阶多项式"复杂度，**没有** NP 难结论 | 正确；B 笔记引它支撑 NP 难不妥 |
| D3 | Albanese, Jajodia, Noel DSN 2012 | pp. 1–12，DOI 10.1109/DSN.2012.6263942 [R13] | 正确 |
| D4 | Dewri 等 CCS 2007, 204–213 | DOI 10.1145/1315245.1315272 [R14] | 正确 |
| D5 | Homer & Ou, JSAC 27(3) 2009 | pp. 315–322，DOI 10.1109/JSAC.2009.090407 [R15] | 正确，补页码 |
| D6 | Durkota 等 IJCAI 2015：敏感性分析只扰动利用概率、代价和事实奖励，不扰动结构；三者同时扰动至多 30% 时，蜜罐部署至多差 17% | 读原文 PDF 第 5 节核实 [R1]：扰动 δp、δc、δr；在 6 个蜜罐、δ=0.3 时，相对 regret 约 17%；单独扰动时对概率最敏感（δp=0.95 时 regret 达 0.8）。最优响应 NP 难引自 Greiner 等 2006，不是本文自证。另有期刊版 Computers & Security 87 (2019) 101578 [R2] | 正确。补：期刊版也要引，摘要中"输入不精确时仍稳健"的说法应同样是参数扰动【推断，正文未读】 |
| D7 | Poolsappasit 等 TDSC 9(1) 2012 | pp. 61–74，DOI 10.1109/TDSC.2011.34 [R16] | 正确 |
| D8 | Almohri 等 TDSC 13(4) 2016, 474–487 | DOI 10.1109/TDSC.2015.2411264 [R17] | 正确 |
| D9 | Bhuiyan 等 IJCIP 2021 | 卷 32，文章号 100408，DOI 10.1016/j.ijcip.2021.100408 [R18] | 正确，补卷号 |
| D10 | [D13] 作者未核对 | Keith, Castillo-Villar, Bhuiyan，C&IE 2024 [R19] | 补作者 |
| D11 | Khouzani 等 EJOR 2019：2 万节点通常不到 4 分钟 | EJOR 278(3):894–903；摘要原意如此 [R20] | 正确 |
| D12 | Guo 等 AAAI 2022：路径长度为常数时对预算仍 W[1]-hard；有树分解与"分叉节点少"两个 FPT 算法，以及 GCN 启发式 | arXiv 摘要逐项确认，另有"入口节点少时 FPT" [R3] | 正确 |
| D13 | Jha–Sheyner–Wing CSFW 2002：最小关键集 NP 完全 | 摘要原话是"与最小碰撞集多项式等价"，并给出有界的贪心近似 [R4] | 正确（NP 完全由等价推出） |
| D14 | label cut：O(√m) 近似；难近似到 2^{(log n)^{1−1/log log^c n}}（c<1/2）；动机引用了 Jha–Sheyner–Wing | 读原文 PDF 确认，D 笔记标的"摘要损坏"已解决。期刊版 JOCO 21(2):192–208（2009 在线），预印本另有作者 Angsheng Li [R5] | 正确 |
| D15 | MMSA 难近似（Alekhnovich 等 JSL 2001） | JSL 66(1):171–191，DOI 10.2307/2694916 [R6]。常被引用的 2^{log^{1−o(1)} n} 下界来自 Dinur–Safra 对 MMSA_3 的结果（据二手文献）[R7] | 书目正确；**近似因子要引 Dinur–Safra，不是 Alekhnovich 等**【未读原文】 |
| D16 | Guruswami 等 2026 | APPROX/RANDOM 2026，LIPIcs vol. 392 [R7] | 由"未核实"改为【已接收】 |
| D17 | Barrère 等期刊名未核实 | *Journal of Information Security and Applications* 52 (2020) 102471，CC BY [R8] | 补刊名 |
| D18 | Amarilli 等 PODS 2025 | DOI 10.1145/3725245；arXiv 版作者另有 Martín Muñoz [R9] | 正确，作者以 ACM 版为准 |
| D19 | EPSS 期刊名未核实 | *Digital Threats: Research and Practice* 2(3) 2021，DOI 10.1145/3436242 [R47] | 补刊名 |
| D20 | Gurobi 学术版"单人单机、不能用于容器" | Named-User 学术许可确实不能用于 Docker；**Academic WLS 许可专为容器设计**，90 天有效、可续；Singularity/Apptainer 下 WLS 暂不可用，HPC 上可用站点令牌许可 [R53] | **部分错误，要改** |
| D21 | Krause & Guestrin JAIR 2009：VoI 优化在多叉树上 NP^PP-hard；决策论 VoI 在朴素贝叶斯上 #P 完全 | 摘要确认 [R45] | 正确 |
| D22 | HEC（AISTATS 2014，PMLR 33:430–438） | 确认 [R46] | 正确 |
| D23 | PySAT、OR-Tools、HiGHS、clingo 的许可证 | GitHub 页面：PySAT MIT（底层 SAT 求解器在安装时下载，各自许可未逐个核实）；OR-Tools Apache-2.0；HiGHS MIT，含 HiPO 的二进制包和 `highspy-extras` 为 Apache-2.0；clingo MIT [R54] | 正确 |

### 1.2 复杂度结论：同意与不同意

记号沿用 D 笔记 §1.2：动作 a 删除事实集 Δ(a)，代价 c_a；修复 R 要求 T ∩ M(F\Δ(R)) = ∅。

#### 1.2.1 命题 4a 的条件不充分【推断】

D 笔记的条件是：(i) 去掉规则 0；(ii) 每个动作只删一条叶子；(iii) 每条可删叶子的全部消费 AND 节点推出同一个结论。构造是把每条可删叶子拆成带权顶点，接在"唯一的派生前提"和"结论"之间。

**问题**：一个 AND 节点可能同时含两个以上可删叶子。规则 2 就同时有 vulExists（可打补丁）和 networkServiceInfo（可停服务）。为每条叶子只建一个共享顶点时，必须给 AND 节点里的叶子定一个串联顺序；一旦共享关系"交叉"，任何顺序都会引入虚假路径。

**反例**（同一个结论 h，各派生前提 p_i 可以分别被切断，f、f′、g、g′ 都是单头可删叶子）：

- a1 = (p1, f, g) → h
- a2 = (p2, f, g′) → h
- a3 = (p3, f′, g) → h

f 由 a1、a2 共享，g 由 a1、a3 共享。

- 按"先 g 后 f"串联，会出现 p1→g→f′→h 和 p3→g→f→h，对应原图里不存在的 p1∧g∧f′ 与 p3∧g∧f。
- 按"先 f 后 g"串联，会出现 p2→f→g→h，对应不存在的 p2∧f∧g。

流模型高估了可推导性，算出的割可行，但不一定最优。只要给"切断 p_i"的代价配上合适的数值，就能让流模型的最优值严格大于真实最优值。

**修正后的充分条件**（替代 D 笔记的 (iii)）：
- 线性（目标相关子图里没有规则 0 节点）；
- 每条可删叶子单头；
- 对每个结论，消费它的 AND 节点的可删叶子集合呈"层状/完全二部"结构。最简单的情形是每个 AND 节点至多一个可删叶子。

**MulVAL 的好消息**：对固定的（主机 H, 软件 Sw, 权限 Perm），规则 2 的 AND 节点是"Sw 的全部 CVE × Sw 的全部监听端口"的完全二部组合。所以可以用"端口侧叶子 → 合并点 M_{H,Sw,Perm} → CVE 侧叶子 → execCode(H, Perm)"的两层结构精确编码。依据：本地规则文件里，规则 2 的三个前提是 vulExists/5、networkServiceInfo、netAccess【本地核对】。

**动作目录与可编码性**【本地核对 + 推断】：

| 动作 | 删除的叶子 | 消费它的规则（结论） | 单头？ | 线性片段内能否用最大流精确求解 |
|---|---|---|---|---|
| 删一条 hacl | hacl(H1,H2,P,Port) | 规则 5 multi-hop、规则 6 direct access，结论都是 netAccess(H2,P,Port) | 是 | 能 |
| 按（主机, CVE）打补丁 | vulExists/3 → 经规则 19 得 vulExists/5 | 规则 1 或规则 2（由 vulProperty 决定，一个 CVE 只走其一），结论都是 execCode(H, ·) | 一般是 | 能（服务不可删时） |
| 停一个服务 | networkServiceInfo | 规则 2（execCode）和规则 13/14（logInService） | **否**（既是漏洞服务又是登录服务时） | 否，属于 label 型 |
| 删一个账户 | hasAccount | 规则 0（execCode）、规则 11/12（principalCompromised） | 否 | 否，属于 label 型 |
| 按软件包打补丁 / 按区域对封锁 | 一组叶子 | 多个 | 成组 | 否，属于 label cut |

#### 1.2.2 单事实动作下，规则 0 本身就带来 NP 难【推断，化归草图】

**化归**：从最小顶点覆盖出发。给定无向图 G = (V, E)，构造如下 MulVAL 输入。只写谓词层面的结构。

- 每个顶点 u 对应一台主机 h_u 和一个"外部暴露"叶子 b_u = hacl(外部区域, h_u, ·)。b_u 是**唯一可删的事实**，代价 1。h_u 上配一个可远程利用、以 root 运行的服务（不可删），所以 execCode(h_u, root) 成立当且仅当 b_u 在场（规则 6 → 规则 2）。
- 每个顶点 u 对应一个主体 v_u，有 hasAccount(v_u, h_u, root)（不可删）。由规则 11，principalCompromised(v_u) 在 execCode(h_u, root) 成立时成立。
- 每条边 e = {u, v} 任取方向 u→v，加不可删事实 hasAccount(v_u, h_v, acct_e)，目标 t_e = execCode(h_v, acct_e)。由规则 0，t_e ⇐ principalCompromised(v_u) ∧ hasAccount(v_u, h_v, acct_e) ∧ canAccessHost(h_v)。
- 不设主机之间的 hacl，不设登录服务，也不设本地漏洞。

**断言**：对任意删除集 D ⊆ {b_u}，t_e ∈ M 当且仅当 u ∉ D 且 v ∉ D。

- "⇐"直接成立。
- "⇒"：b_u 被删后，{execCode(h_u,·), netAccess(h_u,·), principalCompromised(v_u)} 和 {execCode(h_w, acct_{uw})} 之间只有相互依赖，没有来自外部的推导。canAccessHost(h_v) 只能经 execCode(h_v, ·) 得到，后者在 b_v 被删后同样只能循环依赖自身。最小不动点不含循环中无根据的事实，所以结论成立。

**推论**：
- 最小修复 = 最小顶点覆盖。问题 NP 难；任何 ρ-近似都能转成顶点覆盖的 ρ-近似，所以近似难度不低于顶点覆盖（经典结论：P≠NP 下不能优于约 1.36，UGC 下不能优于 2−ε【经典结论，本轮未复核】）。
- 这个实例里每条可删叶子都单头、每个 AND 节点至多一个可删叶子，所以**困难完全来自规则 0**。
- 这和 D 笔记 4c 的 FPT 参数 k（规则 0 节点数）完全吻合：此处 k = |E|。

**与 D 笔记 4d 的关系**：D 笔记说的"对偶电路上的 MMSA"对一般 AND/OR 图成立，但 MulVAL 只有 34 条固定规则，能否编码任意单调电路还没有证明。所以对 MulVAL 本身，目前能写的是"NP 难且 APX 难（经由顶点覆盖）"，不能直接写"难近似到 2^{log^{1−ε} n}"。

#### 1.2.3 其余几条

- **4b（成组 → label cut）**：结论成立，但化归有两个细节。
  - 用"区域对封锁"实现任意 label 时，要给不属于 label 的跨区域连接设高代价或做复制，否则切这些连接可能更便宜。
  - 规模参数应写成"label 数"。CAGE 4 有 9 个子网 [R52]，区域对动作至多 72 个（有向）。精确 MILP 在这个规模上没有压力，所以"成组 NP 难"在 CAGE 4 上只是理论结论，不是实际障碍。
- **4c（FPT）**：证明思路正确。替换后的闭包等于原闭包；本笔记复核时的论证是：原最小模型 C 在替换规则下仍然闭合，所以替换后的最小模型 ⊆ C；替换规则只会推得更多，所以反向包含也成立。有一个前提 D 笔记没写：**替换后的线性图要满足 §1.2.1 的流可编码条件**。如果规则 0 节点里的 hasAccount 可删，它同时喂给规则 11/12，就是多头叶子，线性部分也不再是最大流可解。
- **"最小（minimum）"与"极小（subset-minimal）"要分开说**：
  - 极小修复（去掉任何一个动作就不再可行）可以在多项式时间内求出：从一个可行修复出发，逐个尝试删掉动作，每次做一次闭包检查。
  - 最小代价修复才是 NP 难的。
  - 数据库的 resilience 文献有同样的区分，也提供现成的 ILP 与 LP 松弛工具：Makhija & Gatterbauer 给出覆盖全部合取查询的统一 ILP，并证明已知的易解情形下 LP 松弛就是整的 [R10]；RPQ 上的部分二分 [R9]。MulVAL 的线性片段类似 RPQ 里的"局部语言"情形，规则 0 对应把两条路径连接起来的非局部结构【推断，可写成猜想】。
- **"7.4 万 netAccess 里最多 27 个与目标相关"**：同意。本地 `depth_out.txt` 显示有 27 个 netAccess 节点的产生者 ≥ 10 个，正好对应规则 2 的 17 个和规则 9 的 10 个消费 AND 节点【本地核对】。但这张图的 hacl 只取了配置判定为 allow 的关系，换成真正的 M(U)（把 5,102 条 unknown 也放进来）后，相关 netAccess 的数量不变（仍由服务决定），产生者会变多。

#### 1.2.4 复杂度地图（替代 D 笔记命题 4 的写法）【推断，需正式证明】

单世界最小修复（全断设定）在不同动作目录和规则 0 数量下的复杂度：

| 动作目录 \ 目标相关子图中的规则 0 节点数 k | k = 0（线性片段） | k 有界 | k 无界 |
|---|---|---|---|
| 单事实、单头、满足 §1.2.1 的可编码结构（例如删 hacl、按主机加 CVE 打补丁，服务和账户不可删） | 多项式：在拆点图上求最大流 | FPT：O(2^k · T_maxflow)（D 笔记 4c，前提见 §1.2.3） | NP 难、APX 难（§1.2.2 的顶点覆盖化归） |
| 单事实，但存在交叉共享或多头可删叶子（停服务、删账户） | 朴素流编码失效（§1.2.1）；是否 NP 难**未证** | 同左 | NP 难（由上一行推出） |
| 成组动作（区域对封锁、按软件包打补丁） | NP 难，难近似到 2^{(log n)^{1−1/log log^c n}}，有 O(√m) 近似（label cut [R5]）；参数取 label 数时可精确枚举，CAGE 4 上至多 72 个 | 同左 | 同左 |
| 不受 MulVAL 规则限制的一般 AND/OR 图 | — | — | 等价于对偶电路上的 MMSA，难近似（D 笔记 4d；因子见 [R7] 的二手转述） |

另外两点：
- **预算设定**（c(R) ≤ B，最小化残余）包含全断设定为特例（取 B = OPT 并检查残余是否为 0），所以上表的难度原样继承。
- **S 个场景的 SAA**：即使每个场景都落在第一行第一列，"同时切断全部场景"也可能失去单图最大流结构，复杂度未定（§2.5 的 P6）。

### 1.3 指标与检查点：不同意的地方

1. **choke point 真值不能只用单点支配分。**
   - 问题：AND/OR 图里目标常有多条推导，单个动作往往一个目标也切不断，大量动作的 s(a; F\*) 并列为 0，recall@k 主要由并列决定。
   - 建议预注册两层真值：
     - 主：I\*_k = {a : a 属于 F\* 上某个预算 k 最优修复}。对每个 a 强制 a=1 再解一次，和最优值比较即可判定，共 |A| 次求解，在剪枝后的子图上可以接受。recall@k = |top-k ∩ I\*_k| / min(k, |I\*_k|)，天然处理并列。
     - 次：用单点边际下降 μ\*(a) = ρ(F\*,∅) − ρ(F\*,{a}) 算 NDCG@k。
2. **"最近最优 Jaccard"不必靠枚举 100 个最优解，可以一次精确求出。**
   - 求解 min |R △ R'|，约束为 R' 在 F\* 上可行且 c(R') = OPT(F\*)（预算设定下改为残余等于最优残余）。一次 MaxSAT/ILP 就能得到汉明距离最近的最优解。
   - 需要严格的 Jaccard 时，用 Dinkelbach 迭代处理分式目标。
   - 这样指标不受"最优解有指数多个"的影响。
3. **主判据换成决策论指标。**
   - 跨方法比较必须"等代价"或"等漏切率"，否则过修的方法天然漏切少。
   - 建议主终点是等漏切率（≤α）下的修复代价比 c(R)/OPT(U)，以及等预算下的归一化 regret。recall@k 和 Jaccard 作次要终点。
   - 相应地，建议把 README 的 A 检查点判据 (ii) 改为"同信息量对照下，等预算归一化 regret 的场景级 bootstrap 改进下界 > 0"。
4. **AIT 只有 8 个场景，不适合用 bootstrap 下界作判据。** 8 个配对差值的 bootstrap 置信区间不可靠。建议：
   - AIT 用精确符号翻转检验，2^8 = 256 种翻转，单侧最小 p 值 1/256，并逐场景报告；
   - 检查点的统计判据放在合成族（每族 ≥ 50 个网络）和 CAGE 4（≥ 50 个随机拓扑的 episode）上。

### 1.4 DFL：不同意 D 笔记 B12 的写法

D 笔记 B12 写的是"以 SAA 修复质量为训练损失（Mandi 等 JAIR 2024）"。有三个问题：

- 这里预测的是事实概率，事实决定约束是否成立。SPO+ 的凸代理只适用于"线性目标里的系数未知"[R33]，不能直接用。
- "约束参数未知"的 DFL 是另一支：Hu–Lee–Lee 在 AAAI 2023 处理带未知约束参数的 packing/covering LP，用修正函数加惩罚项 [R37]；Mandi 等在 NeurIPS 2025 提出可行性感知的 DFL，不要求 LP/ILP 形式 [R38]。两者都没有处理"递归 Horn 闭包 + MaxSAT"这类约束。
- 黑盒组合求解器的梯度要靠扰动或黑盒微分估计，方差大，又会破坏校准。

建议见 §2.6。

---

## 2. 事实后验上的稳健决策（本笔记主体）

### 2.1 形式化

- 观测 O；事实宇集 U、确证集 L，L ⊆ F\* ⊆ U。
- 后验 q(F | O) 由 B 笔记给出，样本 F^(1..S)，用位向量传播一次评估全部样本。
- 动作集 A，代价 c，删除映射 Δ；目标 T，权重 w。
- 残余 ρ(F, R) = Σ_t w_t·1[t ∈ M(F\Δ(R))]；漏切 m(F, R) = 1[ρ(F, R) > 0]。
- 校准集：n 个与测试网络可交换的网络 (O_i, F\*_i)，各有独立真值（合成族、CAGE 4 的 episode）。
- 两种运营设定：
  - **全断设定**：要求以高概率切断全部目标，最小化代价；
  - **预算设定**：c(R) ≤ B，最小化残余。"修复产能有限"主要对应这一种。

### 2.2 决策规则谱

| 规则 | 定义 | 保证类型 | 依赖的假设 | 代价位置 |
|---|---|---|---|---|
| D1 包络鲁棒 | R_U = argmin{c(R) : m(U, R) = 0} | 确定性：m(F\*, R_U) = 0 | 只要 L ⊆ F\* ⊆ U（D 笔记命题 3） | 最高，OPT(U) |
| D2 只信确证 | 在 M(L) 上求最优 | 无（只是下界） | — | 最低，OPT(L) |
| D3 插值（MAP / EEV） | 在 M(F̂) 上求最优 | 无 | — | 中 |
| D4 SAA 期望 | min c(R) + λ Σ_s ρ(F^s, R)，或带预算约束的版本 | 后验期望意义下的最优性（SAA 一致性 [D26]） | q 设定正确 | 中 |
| D5 机会约束 / 场景法 | Σ_s w_s m(F^s, R) ≤ β | **后验概率**意义：P_q(m=1) ≤ ε（§2.3） | q 设定正确 | 随 β 单调 |
| D6 CVaR | min c + λ·CVaR_β(ρ) | 后验尾部风险 | q 设定正确 | 随 β 单调 |
| D7 Γ-鲁棒 | 对所有 \|F\L\| ≤ Γ、F ⊆ U 的 F 都切断 | 确定性（在 Γ 预算集内） | 真值离 L 不超过 Γ 条 | 随 Γ 单调；内层就是 k-zero-day 式的计数问题 [R21] |
| D8 conformal 集合鲁棒（B 笔记） | 在 M(Ŝ_λ̂) 上求鲁棒修复，λ̂ 按锥内覆盖校准 | **频率**意义：P(m=1) ≤ α | 校准单元可交换 | 偏保守（§2.4） |
| **D9 决策校准（推荐）** | 嵌套修复路径 R_θ 加上 θ̂ 的 CRC/LTT 校准，见 §2.4 | **频率**意义：E[m] ≤ α，或高概率版本 | 校准单元可交换，加包络假设 | 在保证下最省 |

D7 的求解：用约束生成，主问题在已收集的反例世界上求修复；子问题求"在 R 下，最少还需要几条未确证事实为真，目标才可达"，这是一次 MaxSAT。Γ 小时可行，可作基线。"最少需要几条未确证事实"这个数可以作为每个目标的附加稳健指标，即 k-zero-day safety 的事实层版本。

### 2.3 后验保证和频率保证不是一回事

- **场景法的样本量**【推断，标准的 PAC 一致学习论证】：设动作数 |A|。对任一后验漏切概率 > ε 的修复，它同时切断 N 个独立后验样本的概率 ≤ (1−ε)^N。对至多 2^{|A|} 个候选修复取并集界，可知"切断全部 N 个样本"的解以 ≥ 1−β 的置信度满足 P_q(m=1) ≤ ε，条件是 N ≥ (|A|·ln2 + ln(1/β))/ε。

  | \|A\| | ε=0.10 | ε=0.05 |
  |---|---|---|
  | 50 | 416 | 832 |
  | 200 | 1,456 | 2,911 |
  | 1,000 | 7,001 | 14,002 |

  （β = 10⁻³，本笔记计算。）位向量传播可以一次评估上万个世界，样本量不是瓶颈；瓶颈是把这些场景放进求解器（§4）。更紧的界有两种：用 Campi–Garatti–Ramponi 的"支撑子样本"做事后评估 [R48]；允许违约时用 Luedtke–Ahmed 的先验样本量估计 [D27]。
- **要害**：上面的 P_q 是对后验而言的。只有 q(·|O) 恰好是 F\* 在给定 O 时的真实条件分布，它才等于真实漏切频率。条件独立的事实模型会过度自信（B 笔记 §1.4），对 F\* 的真实漏切率可以远高于 ε。
- **对策**：把 D5/D6 的 β 当成保守度旋钮，在校准网络上对真实漏切做 conformal 校准（D9）。后验负责把解排好序、让解更省；conformal 负责保证。
- **SAA 解的质量证书**：用 Mak–Morton–Wood 的多重复制法估计候选解的最优性间隙置信区间，配合公共随机数降方差 [R41]。B 笔记的 stable_hash 正好可以提供公共随机数。

### 2.4 与 conformal 集合的三种结合方式

**(a) 覆盖穿透（B 笔记的做法）**：
- 单元分数 s_i = min{p(f) : f ∈ (F\*_i ∩ C_i)\L_i}，C 是目标在 M(U) 图上影响锥里的叶子。取 λ̂ 为 s_i 的 ⌊α(n+1)⌋ 小值，在 M(Ŝ_λ̂) 上求鲁棒修复，由决策穿透得 P(m=1) ≤ α。
- 弱点：锥内**每一条**真事实都要落进 Ŝ，分数取的是最小值，λ̂ 会很低，Ŝ_λ̂ 接近 U，修复接近 OPT(U)。

**(b) 决策校准（推荐，D9）**：
1. 取一维保守度网格 θ_1 < … < θ_J。θ 可以是机会约束水平 β（推荐，因为它用到后验的联合相关性）、CVaR 水平，也可以是 Ŝ_λ 的阈值。
2. **强制嵌套**：
   - R_{θ_1} 取最省的后验解；
   - R_{θ_j} = R_{θ_{j−1}} ∪ R′，其中 R′ 是在固定 R_{θ_{j−1}} 已选的条件下，满足水平 θ_j 的最小增量（一次增量 MaxSAT/CP-SAT，热启动）；
   - 最后一步把路径补到能切断 M(U) 为止，所以 R_{θ_J} 必然切断 M(U)；因为要包含前面已选的动作，它的代价可能高于 OPT(U)。
3. 损失取 ℓ_i(θ) = m(F\*_i, R_θ(O_i))，或归一化残余 ρ/ρ_max。由于 M 与 Δ 都单调，嵌套保证 ℓ_i(θ) 随 θ 不增。
4. **CRC**：θ̂ = inf{θ : (n/(n+1))·R̂_n(θ) + 1/(n+1) ≤ α}，可得 E[ℓ_{n+1}(θ̂)] ≤ α（[R26]；B 笔记 §1.3）。CRC 要求 θ_max 处的损失 ≤ α，包络正好保证它为 0：**L ⊆ F\* ⊆ U 时，切断 M(U) 的终点 R_{θ_J} 不会漏切**。
5. 需要高概率版本，即 P(真实漏切率 ≤ α) ≥ 1−δ 时，改用 LTT 加固定顺序检验 [R25]；不嵌套时也只能用 LTT。
6. 嵌套的代价：c(R_θ) ≥ 各水平独立最优的代价。这个"嵌套代价"要在实验里报告（X12）。

**(c) 残余证书（任何决策规则都能加）**：
- 对选定的修复 R(O)，用任意残余预测 ρ̂(O)（例如后验均值）做 split conformal：s_i = ρ(F\*_i, R(O_i)) − ρ̂(O_i)，得到 P(ρ(F\*, R(O)) ≤ ρ̂(O) + q̂) ≥ 1−α。
- 运营上可以直接表述为："这套修复之后，以 ≥ 90% 的概率，仍可达的皇冠资产目标至多 X 个"。
- 预算设定下这比漏切率更有用。

**校准单元数**（本笔记计算；二元损失）：

| 要求 | α = 0.10 | α = 0.05 |
|---|---|---|
| CRC 可行的最少单元数（零失败） | 9 | 19 |
| CRC 在 n = 50 时允许的校准失败数 | 4 | 1 |
| LTT（二项检验，δ = 0.1）零失败所需单元数 | 22 | 45 |
| LTT（δ = 0.1）在 n = 100 / 200 时允许的失败数 | 5 / 14 | 1 / 5 |

推论：
- AIT 的 8 个场景连 α = 0.1 的 CRC 都不够；
- 校准必须用合成族或 CAGE 4。CAGE 4 每个区域 1–6 台服务器、3–10 台用户主机，按官方说明是随机化的 [R52]，能提供大量可交换的拓扑实例。是不是每个 episode 都重新随机化，文档没有写明【未核实】。

**整条流水线的有效性**：如果部署时先按某个策略补采数据（§3），再做决策，那么校准网络也要走完全相同的"补采策略 + 决策"流程，可交换性才对整条流水线成立【推断】。

### 2.5 需求 1 要证明的命题（D 笔记命题 1–5 之外）【推断，需写证明】

- **P1（复杂度地图）**：把 D 笔记命题 4 改写成二维表（§1.2.4）。包括 §1.2.1 修正后的多项式条件、§1.2.2 的顶点覆盖化归、label cut 的成组难度，以及以 k 为参数的 FPT。
- **P2（决策校准有效性）**：设 {R_θ} 嵌套，只依赖 O 和与校准集不相交的训练数据，且 R_{θ_max} 切断 M(U)。在 L_i ⊆ F\*_i ⊆ U_i 且 (O_i, F\*_i) 可交换时，CRC 选出的 θ̂ 满足 E[m(F\*, R_θ̂)] ≤ α，并且 c(R_θ̂) ≤ c(R_{θ_max})。包络假设被破坏时，保证的退化量不超过违例单元所占的比例【推断】。
- **P3（决策校准不劣于覆盖校准）**：对同一个嵌套族，逐点有 m(F\*, R_λ) ≤ 1[F\* ∩ C ⊄ Ŝ_λ]，这是决策穿透的逆否命题。所以在同一 α 下，按漏切校准得到的阈值不比按锥内覆盖校准的更保守，修复代价不更高。
- **P4（后验保证不等于频率保证）**：场景法和机会约束给的是 P_q 下的界（§2.3）。存在后验误设的例子使真实漏切率任意接近 1；conformal 化以后的 D9 在可交换前提下不受影响。
- **P5（残余证书）**：§2.4(c) 的 split conformal 区间，对任何预先固定的决策规则都成立。
- **P6（SAA 的上下界夹逼）**：max_s OPT(F^s) ≤ "同时切断全部样本"的最优值 ≤ OPT(∪_s F^s) ≤ OPT(U)。
  - 注意：即使在线性片段里，同时切断多个场景也不等于切断它们的并图。并图里可能有跨场景拼接出的路径，所以"切断全部样本"的问题可能失去单图最大流结构【推断，复杂度未定】。
  - 这组界可以作为实验里的上下界参照线。

### 2.6 预测后优化与决策导向学习：建议的位置

- **主线用 ETO，只学一个保守度。**
  - 事实模型照常用似然或 PU 损失训练，追求校准；
  - 决策层只对 θ 做决策导向的选择，也就是上一节的 conformal 校准。
  - 这可以叫"决策导向校准"，不是"决策导向学习"。一维参数的选择统计上便宜，还有有限样本保证。
- **理由**：
  - Elmachtoub 等的随机占优结果：设定正确时 ETO 优于 IEO，误设时 IEO 优于 ETO [R34]【预印本】；
  - 约束未知的 DFL 方法刚刚起步 [R37][R38]；
  - 安全领域的 DFL 先例都是目标函数类问题：Stackelberg 安全博弈中攻击者模型的博弈导向学习（AAAI 2020）[R39]，以及用 GCN 加随机块更新扩展到网络安全博弈（AAMAS 2020）[R40]。
- **DFL 只作消融**：
  - 在合成族上，用扰动或得分函数梯度，以 SAA regret 微调事实模型最后一层；
  - 报告 regret 的变化，同时报告 SmoothECE 的恶化；
  - 想说明的是"决策上可能略好，但会破坏校准和保证叙事"。
- **库**：PyEPO 只支持"目标系数预测"的 LP/IP（Mathematical Programming Computation 16(3) 2024）[R36]，不直接适用，许可证【未核实】。综述可引 Sadana 等 EJOR 2025 [R35] 和 D 笔记的 Mandi 等 JAIR 2024 [D59]。

### 2.7 补引的近邻工作（D 笔记未列）

| 工作 | 会刊 | 与需求 1 的关系 |
|---|---|---|
| Wang, Jajodia, Singhal, Cheng, Noel, *k-Zero Day Safety* | IEEE TDSC 11(1) 2014, 30–44【已接收】[R21] | 计数"需要几个未知漏洞才能攻陷资产"，并分析计算难度、给出启发式（据摘要）。就是"未知事实上的 Γ 预算不确定集"，可作 D7 基线和附加指标；A 的差异是有包络、有后验、有频率保证 |
| Sawilla & Ou, *Identifying Critical Attack Assets in Dependency Attack Graphs*（AssetRank） | ESORICS 2008, LNCS 5283, 18–34【已接收】[R22] | MulVAL 原生的 AND/OR 感知 PageRank，可融合 CVSS，用于对措施排序。**应作 choke point 的主图启发式基线**，比度或介数中心性更公平 |
| Borrero, Prokopyev, Sauré, *Sequential Interdiction with Incomplete Information and Learning* | Operations Research 67(1) 2019, 72–89【已接收】[R23] | 拦截方不完全了解对方的网络参数，通过观察对方的反应来学习；以"多少期后与全知 oracle 一致"衡量。是"图不全时的加固"的运筹学先例；A 的差异是从遥测学习，并且有包络 |
| Durkota 等, *Hardening networks against strategic attackers using attack graph games* | Computers & Security 87 (2019) 101578【已接收】[R2] | IJCAI 2015 的期刊版。"不完全信息"版本（GameSec 2015）讲的是**攻击者**不确定网络结构，不是防守方 |
| Bertsimas & Sim, *The Price of Robustness* | Operations Research 52(1) 2004, 35–53【已接收】[R24] | Γ 预算不确定集的出处，D7 的方法学来源 |
| Johnstone & Cox, *Conformal uncertainty sets for robust optimization* | COPA 2021, PMLR 152【已接收】[R27] | 最早把 conformal 集合当鲁棒优化不确定集的工作之一（椭球集合） |
| Patel, Rayan, Tewari, *Conformal Contextual Robust Optimization* | AISTATS 2024, PMLR 238:2485–2493【已接收】[R28] | 用生成模型构造非凸 conformal 区域，再做鲁棒优化；实验里有图上路由。与 D8 同构，但集合是连续空间里的区域 |
| Yeh 等, *End-to-End Conformal Calibration for Optimization Under Uncertainty* | TMLR 2025【已接收】[R29] | 端到端学习不确定集，同时保留 conformal 保证；只处理凸集合，不适用于离散事实集 |
| Kiyani, Pappas, Roth, Hassani, *Decision Theoretic Foundations for Conformal Prediction* | ICML 2025【已接收】[R30] | 证明对风险厌恶的决策者，预测集是充分统计量，最优策略是 max-min。为"在 M(Ŝ) 上做鲁棒修复"提供决策论依据 |
| Lekeufack 等, *Conformal Decision Theory* | arXiv 2310.05921【预印本；常被称为 ICRA 2024，未核实】[R32] | **直接校准决策而不是预测集**，用一个"保守度"控制变量，与 D9 的思路最接近；它是在线设定，D9 是批量 split 设定 |
| Zhao 等, *Conformal Predictive Programming for Chance Constrained Optimization* | arXiv 2402.07407【预印本】[R31] | 用 conformal 分位数引理把机会约束改写成确定性问题，并给出 MIP 重写；与 D5 + conformal 最接近，但假设样本来自真实参数分布，没有"后验误设"这一层 |
| Goel & Grossmann, *A class of stochastic programs with decision dependent uncertainty* | Math. Programming 108(2–3) 2006, 355–394【已接收】[R42] | "先选补采、再修复"是决策依赖信息的两阶段问题；精确解很难，所以 §3 用短视 EVSI 近似 |
| Ngo, *Practical Graph Optimisation and AI-Driven Models for Active Directory Security Hardening* | arXiv 2607.22009，博士论文【预印本】[R51] | AD 加固：考虑动态图、最坏情况响应时间，以及"逐条向管理员询问高风险路径能否修"的自适应模型。后者与"询问—修复"有相似之处，但询问的是可行性，不是事实 |

---

## 3. "下一步该补哪块数据"：只补 D 笔记 §2.2 没有的部分

D 笔记已经覆盖 EC²、HEC、自适应次模性、EVPI，以及网络安全里的传感器放置文献，并且是逐条事实做验证。用户问的是"先补哪**类**事实"（配置、资产清单、漏洞元数据），这是**成批揭示**的问题，D 笔记没有展开。

### 3.1 建模

- **补采动作 g**：代价 κ_g，执行后揭示一组事实的真值 Y_g = F\* ∩ U_g。三类动作的 U_g：
  - **拉取区域 Z 的防火墙/ACL 配置**：U_g = 源或目的在 Z 中的全部未确证 hacl。AIT 的 5,102 条 unknown 端点级记录（B 笔记 §2.2）是主要对象。
  - **主机 H 的资产清单查询**（从配置管理库或代理读取已装软件与版本，不是主动探测）：U_g = H 上的 vulExists 候选和 networkServiceInfo 候选。
  - **补全漏洞元数据**（NVD 或厂商公告里某 CVE 的利用范围与后果）：U_g = 该 CVE 的 vulProperty。它会改变规则 1 或规则 2 是否适用。
  - **账户审计**：U_g = 主机上的 hasAccount 候选。
- **价值**：EVSI(g) = V(q) − E_{y∼q}[V(q | Y_g = y)]，V 是 §2.2 任一决策规则下的期望损失。损失可以取等代价的残余，也可以取"代价 + λ·残余"。
- **样本估计**：
  1. 把后验样本按"在 U_g ∩ C 上的投影"分组；只看目标锥 C 内的部分，因为锥外事实不影响决策。
  2. 对每组样本重解，热启动。
  3. 组数过多时，先对投影做聚类，或者只取频率最高的 K 个模式。
- **选择**：
  - 短视贪心：按 EVSI(g)/κ_g 排序；
  - 一次补采多个时，用 Chen & Krause 的批量自适应次模框架（ICML 2013）[R43]。它要求自适应次模，修复决策的 EVSI 一般不满足，所以只能作启发式，要如实写【推断】；
  - 非短视版本用 HEC 的决策区域，即"最优修复相同"的样本归为一个区域 [R46]。
- **决策感知的摊销**：Huang 等 NeurIPS 2024 的 TNDP 在提出下一个实验的同时推断下游决策 [R44]。补采动作类型固定、网络很多时，可以作摊销加速的备选，不作主方法。

### 3.2 AIT 漏洞层正好是检验 VoI 估计的干净场景

- AIT 的 vulExists 真值是 Bernoulli(0.1) 冻结抽样（README 跨轮修正），先验恰好正确，所以基于先验的 EVSI 估计是无偏的。
- 实验可以直接比较"预测的 EVSI"和"实际揭示后 regret 的下降"，检验 VoI 估计是否校准。
- 这也是 AIT 漏洞层唯一干净的用法：它不能检验学习，但能检验补采决策。

### 3.3 已有工作

- 本轮检索没有找到"成批补采网络配置、资产或漏洞元数据，以修复决策为目标"的已有工作【推断，检索有限】。
- 最近的是：
  - 传感器放置（D 笔记 [D7][D37]–[D39]）；
  - 噪声传感信号下预防与响应投资的分配：Shojaeighadikolaei, Xu, Paarporn，Allerton 2025（据 arXiv 注明）[R58]。它的结论是传感质量越高，预防投资越多；没有攻击图。
  - 厂商与专利材料承认"资产清单不全会让攻击路径不全、修复排序出错"，但没有形式化方法【厂商自述】。

---

## 4. 求解与预处理：只补充

### 4.1 许可证与选型（在 D 笔记 §1.4 上修正）

| 工具 | 许可 | 本笔记的补充 |
|---|---|---|
| PySAT / RC2 | MIT；底层 SAT 求解器在安装时下载，各自许可【未逐个核实】[R54] | 单世界精确解、最近最优解（§1.3）、增量嵌套路径（§2.4）都能做 |
| OR-Tools CP-SAT、最大流 | Apache-2.0 [R54] | SAA、机会约束、嵌套路径的首选；线性片段的最大流对拍（§1.2.1） |
| HiGHS | MIT；含 HiPO 的包为 Apache-2.0 [R54] | CVaR、LP 下界 |
| clingo | MIT [R54] | 业务可达约束（正向可达） |
| Gurobi | 商业；学术 Named-User 不能用于容器，**Academic WLS 可以**（90 天，可续），Singularity 下暂不可用 [R53] | 大规模 SAA 时备用 |
| MaxPre | 2017 版 MIT（论文自述）；2.x 版的 LICENSE 未核实 [R55] | MaxSAT 预处理：子句消去、标签合并等 |
| CASHWMaxSAT 等新求解器 | 许可未核实 | 据作者自述，在 MaxSAT Evaluation 2024 精确加权赛道包揽前两名 [R56]；2025 年那届据称停办（单一来源）。RC2 不够快时再对拍 |

### 4.2 MulVAL 决策子图的预处理流水线【推断，各步需单元检验】

1. **目标锥剪枝**：在 M(U) 图上从 T 反向可达，锥外节点全部删掉。
2. **确证与常量化**：不可删叶子替换为真；用 D 笔记命题 2 固定必修动作，删除已证明安全的目标。
3. **并行 AND 合并**：同一结论、同一组派生前提的 AND 节点，合并为一个 AND，挂一个"叶子析取"。
   - 典型：规则 1 的 3,158 个本地提权 AND 节点（`depth_out.txt`【本地核对】）挂在 30 个 execCode 上，合并后 ≤ 30 个。对应的动作就成了"该主机全部本地漏洞一起修"的组；如果允许逐个 CVE 修，析取叶子就展开成 OR。
4. **权限合并**：multi-hop 的 execCode(H1, user/root) 共用同一条 hacl，用一个"任意权限"的 OR 节点代替，hacl 的消费者减半。
5. **单链压缩**：只有一个产生者的 OR 节点，和只有一个派生前提、没有可删叶子的 AND 节点，串联压缩。
6. **被支配动作删除**：Δ(a) ⊆ Δ(b) 且 c_a ≥ c_b 时删掉 a；消费集相同的单事实动作只保留代价最低的。
7. **场景去重**：后验样本投影到锥内叶子后去重，合并成 S_eff 个带权场景（D 笔记已提）。
8. **线性片段分流**：满足 §1.2.1 条件的子问题直接用最大流；其余交给 MaxSAT/CP-SAT。两者在线性实例上必须逐例对拍。
9. **位向量 what-if**：对全部单动作 × 全部后验样本一次传播，得到 μ_q(a) 和 π_q(a)（§5 X9）。剪枝后的子图只有千级节点，|A| × S 达百万级的世界数也能在秒级完成【推断】。

**规模估计**（russellmitchell，M(U_vul)，hacl 只取 allow）【推断】：
- 30 个 execCode、7 个 principalCompromised、9 个 canAccessHost、27 个相关 netAccess、21 个规则 0 节点；
- 产生者 ≥ 10 的 27 个 netAccess 合计约数百个 multi-hop AND，和对应的 hacl 叶子；
- 合并后的 ≤ 30 个本地提权 AND。

单世界约数百到两千个布尔变量。S_eff = 1,000 时，SAA 复制后达到 10⁵–10⁶ 量级，这是 CP-SAT 的压力区间。备选是场景分解（渐进对冲在攻击图 SAA 上有先例 [R19]），或者用位向量局部搜索给初解，再用 MMW 间隙检验。把 unknown hacl 加进 U 之后，这些数字要重测（X1）。

---

## 5. 需求 1 缺失的实验（D 笔记 §3 之外）

共同设置沿用 D 笔记 §3.0：数据、动作目录两档、代价、目标、统计。下表只列新增或改动的部分。

| 编号 | 实验 | 目的 | 设计 | 主要指标 | 通过标准（建议预注册） |
|---|---|---|---|---|---|
| **X1** | 真值重建与包络松紧闸门 | 判断学习层在决策上有没有发挥空间；量化"把全候选图当真值"的偏差 | AIT：用冻结 10% 漏洞（1,134 条事实、19 台主机、远程提权 318 条，见 MulVAL/README【本地核对】）加配置 hacl 重算 M(F\*)；用 allow ∪ unknown 重算 M(U)。CAGE 4：用真值转换器生成 F\*。在 M(L)、M(F\*)、M(U) 和现有 40 万节点图上分别求最优修复 | OPT(U)/OPT(F\*)、OPT(F\*)/OPT(L)；目标数；修复集差异 | **闸门**：OPT(U)/OPT(F\*) 的中位数 ≥ 1.2 才值得做学习层。否则需求 1 的主张收缩为"包络两层 + 认证"。这个阈值是本笔记的建议 |
| **X2** | 决策校准主实验 | D9 的频率保证与经济性 | 合成族与 CAGE 4，按网络切成训练、校准、测试（≥ 50 / ≥ 50 / ≥ 200）；α ∈ {0.05, 0.1, 0.2}；对比 D1–D9；随机重分 100 次 | 测试集漏切率（含 Clopper–Pearson 区间）对 α 的曲线；c(R)/OPT(U)；c(R)/OPT(F\*) | 漏切率的跨分割均值 ≤ α；D9 的代价显著低于 D1（场景级 bootstrap 下界 > 0）；D3/D5 在误设时漏切 > α |
| **X3** | 后验误设扫描 | 支撑命题 P4 | 对后验做温度缩放 τ ∈ {0.5, 1, 2}，打乱事实相关性（联合样本对比独立边缘），把缺失机制从训练时的 SAR 换成测试时的 MNAR | D5 名义 β 对实际漏切；D9 的实际漏切 | 误设下 D5 的实际漏切明显 > β，而 D9 仍 ≤ α（可交换时）；跨族漂移时两者都退化，D9 触发回退到 R_U 的比例要报告 |
| **X4** | 观测比例扫描 | 学习在哪个区间有价值 | 遮盖比例 10%–90%，三种真实缺失机制分别做 | 等预算归一化 regret；OPT(U)/OPT(L) | 画出 L 端、U 端和本文三条曲线，标出"学习有效区间" |
| **X5** | AIT 漏洞层负对照 | 泄漏检测 | AIT 上只把 vulExists 设为未知；所有方法只能用先验 0.1 或遥测 | 漏洞维度上的修复 regret | 学习方法 **不显著优于** 先验（等价性检验，±5% regret 界）；显著优于时就是泄漏 |
| **X6** | 残余证书覆盖 | 命题 P5 | 预算 B ∈ {1, 3, 5, 10}；对每种决策规则做 split conformal | 证书覆盖率、证书宽度 | 覆盖率 ≥ 1−α，宽度可以作为风险上界报告 |
| **X7** | SAA 质量与样本数 | 决策不能被采样误差主导 | S ∈ {64, 256, 1,024, 4,096}；MMW 多重复制 [R41] | 最优性间隙的 95% 置信区间；不同样本集之间修复集的最近最优 Jaccard | 主结果使用的 S 下，间隙上界 ≤ OPT 的 2% |
| **X8** | 复杂度实例族 | 命题 P1 的经验面 | 合成族里分别调节"账户复用密度"（规则 0 节点数 k）和动作粒度；另构造 §1.2.1 的交叉反例族 | 求解时间对 k 和对 label 数的曲线；线性片段上最大流与 MaxSAT 的逐例一致性；交叉族上朴素流模型的最优性误差 | 线性片段逐例相等；朴素流模型在交叉族上出现非零误差（验证 §1.2.1） |
| **X9** | choke 真值定义的敏感性和后验 choke 分 | 解决 §1.3 的并列问题 | 真值取 I\*_k（主）和 μ\*（次）；方法分取后验包含概率 ι_q(a) = P_q(a ∈ R\*_k(F))、后验边际下降 μ_q(a)；基线为 AssetRank [R22]、介数、CVSS、EPSS | tie-aware recall@k；NDCG@k | 预注册 I\*_k；两种真值下结论方向一致 |
| **X10** | 决策稳定性（抖动） | 运营可用性 | AIT 相邻窗口、CAGE 4 相邻步，**真值不变**时 | 推荐修复的最近最优 Jaccard、翻转率；用公共随机数与不用公共随机数对比 | 真值不变时翻转率 ≤ 5%（建议值） |
| **X11** | 类别级补采的信息价值 | §3 | 补采动作三类加账户审计，代价分异质和单位两种；预算 b ≤ 20 次 | 预算—regret 曲线；预测 EVSI 与实际 regret 下降的校准（AIT 漏洞层，§3.2）；EVPI 占比 | 本文排序的 AUC 优于"按事实熵""按 CVSS""随机"；EVSI 预测误差报告置信区间 |
| **X12** | 嵌套代价 | D9 的额外代价 | 同一网格上，嵌套路径与各水平独立最优解对比 | c(R_θ^nested)/c(R_θ^indep) | 报告中位数与 90% 分位 |

**统计补充**（在 D 笔记 §3.0 之外）：
- 漏切率一律报告 Clopper–Pearson 区间。单侧 95% 上界的量级：n = 200、观测 0.10 时约 0.142；n = 100 时约 0.164；n = 50 时约 0.199（本笔记计算）。所以要证明"≤ 0.1 附近"，测试网络至少要 200 个。
- conformal 实验报告的是跨随机分割的边际保证。同时要画"给定一次校准集时的条件漏切率"分布，说明单次部署的波动。
- AIT 用精确符号翻转检验（§1.3），逐场景报告。
- 主终点（等代价漏切、等预算 regret）事先写进预注册，次要终点用 Holm 校正。

**消融**（补 D 笔记 E6）：
1. 去掉学习：后验换成"U\L 上均匀 0.5"或手设先验，看 D9 是否退化为接近 D1。
2. 去掉 conformal：直接用 D5 名义 β，即 X3 的对照。
3. 去掉嵌套：改用 LTT 加不嵌套的独立最优解。
4. 换求解器：精确（RC2/CP-SAT）、贪心、LP 舍入、带时限的 anytime，看决策是否被求解质量主导。
5. 去掉预处理：验证 §4.2 各步不改变最优值。
6. 包络被破坏：向 L 注入 1–5% 假阳性（D 笔记 E6.6 已有），这里额外看 P2 保证退化的实际幅度。

---

## 6. 结论：需求 1 接入论文 A 的推荐方案

**问题形式化**
- 预算设定为主：c(R) ≤ B，最小化 E[ρ(F\*, R)]。全断设定为辅：P(m=1) ≤ α，最小化代价。
- 动作目录分两档，对应复杂度地图：单事实档（删 hacl、按主机加 CVE 打补丁）和成组档（停服务、删账户、按包打补丁、区域对封锁）。
- 输出四样东西：
  1. 修复集 R；
  2. 残余证书；
  3. choke 排序（后验包含概率）；
  4. 补采建议（类别级 EVSI）。

**算法**
1. 在 M(U) 图上做目标锥剪枝和 §4.2 的预处理；
2. 用包络认证必修项和安全目标（D 笔记命题 2）；
3. 取 B 笔记的事实后验样本，去重；
4. 按机会约束水平 β 构造嵌套修复路径，终点是一个切断 M(U) 的修复；
5. 在合成族或 CAGE 4 校准网络上用 CRC 选 β̂（需要高概率保证时用 LTT）；
6. 对选定的修复做 split conformal 残余证书；
7. 预算内按 EVSI/κ 推荐下一步补采哪类数据。

**要证明的命题**
- D 笔记命题 1–3（包络夹逼、认证、鲁棒等于 OPT(U)）；
- P1 复杂度地图：修正后的多项式条件、规则 0 的顶点覆盖化归、label cut、以 k 为参数的 FPT；
- P2 决策校准有效性，加 P3 不劣于覆盖校准；
- P4 后验保证不等于频率保证；
- P5 残余证书。

正文放 P1、P2、P3；P4、P5 放附录。

**实验**
- 主结果：X1（闸门）→ X2 → X3 → D 笔记 E1（基线全表，choke 真值按 §1.3 修改）；
- 形式化证据：X8 加 D 笔记 E2；
- 补采：X11 加 D 笔记 E3；
- 稳健性：X4、X5、X6、X7、X10、X12 和消融。
- 基线在 D 笔记 B1–B11 之外，再加 AssetRank 和 Γ-鲁棒（D7）。

**工具**
- PySAT/RC2：单世界精确解和最近最优解；
- CP-SAT：嵌套路径和 SAA；
- HiGHS：CVaR 和 LP 下界；
- OR-Tools 最大流：线性片段；
- MAPIE 或自写 CRC/LTT（B 笔记）；
- 位向量传播器（B 笔记）：what-if 和场景评估；
- Gurobi 只作大规模备选，容器内用 Academic WLS。

**最大风险**（按严重程度）
1. **包络本身可能已经很紧。** AIT 的 hacl 可能大部分已由配置确定，漏洞层又是随机先验，OPT(U) 可能接近 OPT(F\*)，学习层就没有决策价值。要在 Stage 0 先跑 X1。
2. **保证有效但无用。** 后验质量一般时，D9 会把 θ̂ 推到接近 R_U，保证成立，代价却和 D1 差不多。论文的卖点必须是"在保证下比 R_U 省多少"，这一项要在 2027-04 检查点前看到。
3. **可交换校准单元不足。** AIT 不能校准；CAGE 4 是否每个 episode 重新随机化拓扑还没核实；跨族漂移会让保证失效，只能靠鲁棒 conformal 或回退到 R_U。
4. **真值转换器。** CAGE 4 真值能否生成 MulVAL 事实还没核实（README 未核实项），它决定 X1、X2 能否在 CybORG 上做。
5. **复杂度证明的细节。** §1.2.1 的反例和 §1.2.2 的化归是本笔记的推导，要逐条写成正式证明，并在 X8 里用小实例实测。

---

## 7. 未核实与风险

- §1.2.1 的反例、§1.2.2 的顶点覆盖化归、P1–P6 都是本笔记的推导，没有经过同行检查。
- 顶点覆盖的近似下界（约 1.36；UGC 下 2−ε）是经典结论，本轮没有复核原文。MMSA 的 2^{log^{1−o(1)} n} 下界只来自二手文献，没有读 Dinur–Safra 原文。
- Conformal Decision Theory 的会议归属（ICRA 2024）没有核实；Elmachtoub 等 ETO/IEO 一文的正式发表情况没有核实。
- CAGE 4 拓扑是否每个 episode 重新随机化没有核实；文档只说"随机化以鼓励稳健智能体"。
- PyEPO、MaxPre 2.x、CASHWMaxSAT 的许可证没有核实。
- §4.2 的规模估计只基于 russellmitchell 一张图（hacl 取 allow、漏洞取全候选），没有实测。
- `data/GroundTruth/graphml` 下现有的 192 个逐窗口图很小（抽查第 100 个窗口只有 27 个节点，全是 netAccess、hacl 一类），由观测窗口生成，属于 M(E(T)) 一类，**不能作需求 1 的真值**【本地核对，只读】。
- "事实层不全 + 可证明包络 + 修复决策"和"类别级补采 VoI"两项空白判断都只来自检索，2025–2026 年未被索引的工作无法排除。
- 本轮没有向任何外部服务提供邮箱或个人信息。dblp 的机器人检查页（Anubis）拦截了请求，没有尝试绕过，改用 Crossref 公共接口核对书目。

---

## 8. 参考文献

[R1] K. Durkota, V. Lisý, B. Bošanský, C. Kiekintveld, *Optimal Network Security Hardening Using Attack Graph Games*, IJCAI 2015, 526–531.【已接收】https://ijcai.org/proceedings/2015/80 ；作者 PDF（第 5 节敏感性分析）https://www.cs.utep.edu/kiekintveld/papers/2015/klbp_attack_graphs.pdf
[R2] K. Durkota, V. Lisý, B. Bošanský, C. Kiekintveld, M. Pěchouček, *Hardening networks against strategic attackers using attack graph games*, Computers & Security 87 (2019) 101578.【已接收】https://doi.org/10.1016/j.cose.2019.101578
[R3] M. Guo, J. Li, A. Neumann, F. Neumann, H. Nguyen, *Practical Fixed-Parameter Algorithms for Defending Active Directory Style Attack Graphs*, AAAI 2022, 36:9360–9367.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/21167 ；https://arxiv.org/abs/2112.13175
[R4] S. Jha, O. Sheyner, J. Wing, *Two formal analyses of attack graphs*, CSFW 2002.【已接收】https://pages.cs.wisc.edu/~jha/jha-papers/security/CSFW_2002_1.html
[R5] P. Zhang, J.-Y. Cai, L.-Q. Tang, W.-B. Zhao, *Approximation and hardness results for label cut and related problems*, J. Combinatorial Optimization 21(2) 192–208（2009 在线）.【已接收】https://doi.org/10.1007/s10878-009-9222-0 ；预印本（另有作者 A. Li）https://pages.cs.wisc.edu/~jyc/papers/label-cut.pdf
[R6] M. Alekhnovich, S. Buss, S. Moran, T. Pitassi, *Minimum propositional proof length is NP-hard to linearly approximate*, J. Symbolic Logic 66(1) (2001) 171–191.【已接收】https://doi.org/10.2307/2694916
[R7] V. Guruswami, B. Lin, X. Ren, X. Zheng, *On the Approximability of Parameterized Minimum Monotone Satisfying Assignment*, APPROX/RANDOM 2026, LIPIcs vol. 392, 20.【已接收】https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.APPROX/RANDOM.2026.20 ；MMSA 层级与 Dinur–Safra 下界的二手转述：https://hal.archives-ouvertes.fr/hal-01377704/file/IPL-2016.pdf
[R8] M. Barrère, C. Hankin, N. Nicolaou, D. G. Eliades, T. Parisini, *Measuring cyber-physical security in industrial control systems via minimum-effort attack strategies*, J. Information Security and Applications 52 (2020) 102471.【已接收】https://doi.org/10.1016/j.jisa.2020.102471 ；https://spiral.imperial.ac.uk/handle/10044/1/78054
[R9] A. Amarilli, W. Gatterbauer, N. Makhija, M. Monet（arXiv 版另有 M. Muñoz）, *Resilience for Regular Path Queries: Towards a Complexity Classification*, PODS 2025.【已接收】https://doi.org/10.1145/3725245 ；https://arxiv.org/abs/2412.09411
[R10] N. Makhija, W. Gatterbauer, *A Unified Approach for Resilience and Causal Responsibility with Integer Linear Programming (ILP) and LP Relaxations*, Proc. ACM Manag. Data 1(4), Article 228, 2023（SIGMOD 2024）.【已接收】https://doi.org/10.1145/3626715 ；https://arxiv.org/abs/2212.08898
[R11] S. Noel, S. Jajodia, B. O'Berry, M. Jacobs, *Efficient minimum-cost network hardening via exploit dependency graphs*, ACSAC 2003, 86–95.【已接收】https://doi.org/10.1109/CSAC.2003.1254313 ；摘要 https://acsac.org/2003/abstracts/98.html
[R12] L. Wang, S. Noel, S. Jajodia, *Minimum-cost network hardening using attack graphs*, Computer Communications 29(18) (2006) 3812–3824.【已接收】https://doi.org/10.1016/j.comcom.2006.06.018
[R13] M. Albanese, S. Jajodia, S. Noel, *Time-efficient and cost-effective network hardening using attack graphs*, DSN 2012, 1–12.【已接收】https://doi.org/10.1109/DSN.2012.6263942
[R14] R. Dewri, N. Poolsappasit, I. Ray, D. Whitley, *Optimal security hardening using multi-objective optimization on attack tree models of networks*, ACM CCS 2007, 204–213.【已接收】https://doi.org/10.1145/1315245.1315272
[R15] J. Homer, X. Ou, *SAT-solving approaches to context-aware enterprise network security management*, IEEE JSAC 27(3) (2009) 315–322.【已接收】https://doi.org/10.1109/JSAC.2009.090407
[R16] N. Poolsappasit, R. Dewri, I. Ray, *Dynamic security risk management using Bayesian attack graphs*, IEEE TDSC 9(1) (2012) 61–74.【已接收】https://doi.org/10.1109/TDSC.2011.34
[R17] H. M. J. Almohri, L. T. Watson, D. Yao, X. Ou, *Security optimization of dynamic networks with probabilistic graph modeling and linear programming*, IEEE TDSC 13(4) (2016) 474–487.【已接收】https://doi.org/10.1109/TDSC.2015.2411264
[R18] T. H. Bhuiyan, H. R. Medal, A. K. Nandi, M. Halappanavar, *Risk-averse bi-level stochastic network interdiction model for cyber-security risk management*, IJCIP 32 (2021) 100408.【已接收】https://doi.org/10.1016/j.ijcip.2021.100408
[R19] K. Keith, K. K. Castillo-Villar, T. H. Bhuiyan, *Attack graph-based stochastic modeling approach for enabling cybersecure semiconductor wafer fabrication*, Computers & Industrial Engineering, 2024.【已接收；作者据索引】https://www.sciencedirect.com/science/article/abs/pii/S0360835224000330
[R20] M. H. R. Khouzani, Z. Liu, P. Malacaria, *Scalable min-max multi-objective cyber-security optimisation over probabilistic attack graphs*, EJOR 278(3) (2019) 894–903.【已接收】https://ideas.repec.org/a/eee/ejores/v278y2019i3p894-903.html
[R21] L. Wang, S. Jajodia, A. Singhal, P. Cheng, S. Noel, *k-Zero Day Safety: A Network Security Metric for Measuring the Risk of Unknown Vulnerabilities*, IEEE TDSC 11(1) (2014) 30–44.【已接收】https://doi.org/10.1109/TDSC.2013.24 ；https://csrc.nist.gov/pubs/journal/2014/01/kzero-day-safety-network-security-metric-for-measu/final
[R22] R. E. Sawilla, X. Ou, *Identifying Critical Attack Assets in Dependency Attack Graphs*, ESORICS 2008, LNCS 5283, 18–34.【已接收】https://link.springer.com/chapter/10.1007/978-3-540-88313-5_2 ；https://cse.usf.edu/~xou/publications/esorics08.pdf
[R23] J. S. Borrero, O. A. Prokopyev, D. Sauré, *Sequential Interdiction with Incomplete Information and Learning*, Operations Research 67(1) (2019) 72–89.【已接收】https://doi.org/10.1287/opre.2018.1773
[R24] D. Bertsimas, M. Sim, *The Price of Robustness*, Operations Research 52(1) (2004) 35–53.【已接收】https://doi.org/10.1287/opre.1030.0065
[R25] A. N. Angelopoulos, S. Bates, E. J. Candès, M. I. Jordan, L. Lei, *Learn then Test: Calibrating Predictive Algorithms to Achieve Risk Control*, Annals of Applied Statistics, 2025, 1641–1662（卷号未核实，据 DOI 推断为 19）.【已接收】https://doi.org/10.1214/24-AOAS1998 ；https://arxiv.org/abs/2110.01052
[R26] A. N. Angelopoulos, S. Bates, A. Fisch, L. Lei, T. Schuster, *Conformal Risk Control*, ICLR 2024（B 笔记已引）.【已接收】https://proceedings.iclr.cc/paper_files/paper/2024/hash/f3549ef9b5ff520a7e41ff3cc306ab2b-Abstract-Conference.html
[R27] C. Johnstone, B. Cox, *Conformal uncertainty sets for robust optimization*, COPA 2021, PMLR 152:72–90.【已接收】https://proceedings.mlr.press/v152/johnstone21a.html
[R28] Y. Patel, S. Rayan, A. Tewari, *Conformal Contextual Robust Optimization*, AISTATS 2024, PMLR 238:2485–2493.【已接收】https://proceedings.mlr.press/v238/patel24a.html
[R29] C. Yeh, N. Christianson, A. Wu, A. Wierman, Y. Yue, *End-to-End Conformal Calibration for Optimization Under Uncertainty*, TMLR 2025.【已接收】https://arxiv.org/abs/2409.20534 ；https://mlanthology.org/tmlr/2025/yeh2025tmlr-endtoend
[R30] S. Kiyani, G. Pappas, A. Roth, H. Hassani, *Decision Theoretic Foundations for Conformal Prediction: Optimal Uncertainty Quantification for Risk-Averse Agents*, ICML 2025.【已接收】https://icml.cc/virtual/2025/poster/45101 ；https://arxiv.org/abs/2502.02561
[R31] Y. Zhao, X. Yu, J. V. Deshmukh, L. Lindemann（v2 另有 M. Sesia）, *Conformal Predictive Programming for Chance Constrained Optimization*, arXiv 2402.07407.【预印本】https://arxiv.org/abs/2402.07407
[R32] J. Lekeufack, A. N. Angelopoulos, A. Bajcsy, M. I. Jordan, J. Malik, *Conformal Decision Theory: Safe Autonomous Decisions from Imperfect Predictions*, arXiv 2310.05921.【预印本；会议归属未核实】https://arxiv.org/abs/2310.05921
[R33] A. N. Elmachtoub, P. Grigas, *Smart "Predict, then Optimize"*, Management Science 68(1) (2022) 9–26.【已接收】https://doi.org/10.1287/mnsc.2020.3922
[R34] A. N. Elmachtoub, H. Lam, H. Zhang, Y. Zhao, *Estimate-Then-Optimize versus Integrated-Estimation-Optimization versus Sample Average Approximation: A Stochastic Dominance Perspective*, arXiv 2304.06833（v4, 2025-05）.【预印本；正式发表未核实】https://arxiv.org/abs/2304.06833
[R35] U. Sadana, A. Chenreddy, E. Delage, A. Forel, E. Frejinger, T. Vidal, *A survey of contextual optimization methods for decision-making under uncertainty*, EJOR 320(2) (2025) 271–289.【已接收】https://doi.org/10.1016/j.ejor.2024.03.020
[R36] B. Tang, E. B. Khalil, *PyEPO: a PyTorch-based end-to-end predict-then-optimize library for linear and integer programming*, Mathematical Programming Computation 16(3) (2024) 297–335.【已接收；软件许可未核实】https://doi.org/10.1007/s12532-024-00255-x
[R37] X. Hu, J. C. H. Lee, J. H. M. Lee, *Predict+Optimize for Packing and Covering LPs with Unknown Parameters in Constraints*, AAAI 2023, 37(4):3987–3995.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/25513
[R38] J. Mandi, M. Defresne, S. Berden, T. Guns, *Feasibility-Aware Decision-Focused Learning for Predicting Parameters in the Constraints*, NeurIPS 2025（poster 页面）.【已接收】https://neurips.cc/virtual/2025/poster/116915 ；https://arxiv.org/abs/2510.04951
[R39] A. Perrault, B. Wilder, E. Ewing, A. Mate, B. Dilkina, M. Tambe, *End-to-End Game-Focused Learning of Adversary Behavior in Security Games*, AAAI 2020.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/5494
[R40] K. Wang, A. Perrault, A. Mate, M. Tambe, *Scalable Game-Focused Learning of Adversary Models: Data-to-Decisions in Network Security Games*, AAMAS 2020, 1449–1457.【已接收】https://aamas.csc.liv.ac.uk/Proceedings/aamas2020/pdfs/p1449.pdf
[R41] W.-K. Mak, D. P. Morton, R. K. Wood, *Monte Carlo bounding techniques for determining solution quality in stochastic programs*, Operations Research Letters 24(1–2) (1999) 47–56.【已接收】https://doi.org/10.1016/S0167-6377(98)00054-6 ；https://calhoun.nps.edu/bitstream/10945/38421/1/MakMortonWood.pdf
[R42] V. Goel, I. E. Grossmann, *A class of stochastic programs with decision dependent uncertainty*, Mathematical Programming 108(2–3) (2006) 355–394.【已接收】https://doi.org/10.1007/s10107-006-0715-7
[R43] Y. Chen, A. Krause, *Near-optimal Batch Mode Active Learning and Adaptive Submodular Optimization*, ICML 2013, PMLR 28:160–168.【已接收】https://proceedings.mlr.press/v28/chen13b.html
[R44] D. Huang, Y. Guo, L. Acerbi, S. Kaski, *Amortized Bayesian Experimental Design for Decision-Making*, NeurIPS 2024.【已接收】https://proceedings.neurips.cc/paper_files/paper/2024/hash/c59f05d7ab3638b138cc61f32e1a7cd1-Abstract.html
[R45] A. Krause, C. Guestrin, *Optimal value of information in graphical models*, JAIR 35 (2009) 557–591.【已接收】https://jair.org/index.php/jair/article/view/10616
[R46] S. Javdani, Y. Chen, A. Karbasi, A. Krause, J. A. Bagnell, S. Srinivasa, *Near Optimal Bayesian Active Learning for Decision Making*, AISTATS 2014, PMLR 33:430–438.【已接收】https://proceedings.mlr.press/v33/javdani14.html
[R47] J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, M. Roytman, *Exploit Prediction Scoring System (EPSS)*, Digital Threats: Research and Practice 2(3) (2021) 1–17.【已接收】https://doi.org/10.1145/3436242
[R48] M. C. Campi, S. Garatti, F. A. Ramponi, *A general scenario theory for nonconvex optimization and decision making*, IEEE TAC, 2018.【已接收】https://re.public.polimi.it/bitstream/11311/1047028/1/Campi_Garatti_Ramponi_IEEETAC_2018.pdf
[R51] H. Q. Ngo, *Practical Graph Optimisation and AI-Driven Models for Active Directory Security Hardening*, arXiv 2607.22009（2026-07，博士论文）.【预印本】https://arxiv.org/abs/2607.22009
[R52] CAGE Challenge 4 官方文档：SUBNET 枚举（9 个子网）https://cage-challenge.github.io/cage-challenge-4/pages/reference/hosts_and_networking/subnet ；仓库 README（区域结构、每区 1–6 台服务器与 3–10 台用户主机、随机化、任务阶段）https://github.com/cage-challenge/cage-challenge-4 ；Control Traffic 教程 https://cage-challenge.github.io/cage-challenge-4/pages/tutorials/03_Actions/B_Blue_Actions/6_Control_Traffic .【官方文档】
[R53] Gurobi 支持论坛与文档：Docker 中使用学术许可的说明（标准学术许可不适用于 Docker，WLS 为容器设计）https://support.gurobi.com/hc/en-us/community/posts/4406485885841-Installing-Gurobi-on-a-Docker-container-Ubuntu/comments/4406948254737 ；学术多机使用说明 https://support.gurobi.com/hc/en-us/articles/360040995151-How-do-I-use-Gurobi-on-multiple-computers-for-my-academic-research- ；Singularity 下 WLS 的限制 https://support.gurobi.com/hc/ja/community/posts/6598455238545-Using-Gurobi-in-an-Apptainer-Singularity-Container .【官方文档（支持论坛，可能过时）】
[R54] 许可证（GitHub 仓库页）：PySAT https://github.com/pysathq/pysat （MIT）；HiGHS https://github.com/ERGO-Code/HiGHS （MIT；HiPO 包 Apache-2.0）；clingo https://github.com/potassco/clingo （MIT）；OR-Tools https://github.com/google/or-tools （Apache-2.0）.【官方文档】
[R55] T. Korhonen, J. Berg, P. Saikko, M. Järvisalo, *MaxPre: An Extended MaxSAT Preprocessor*, SAT 2017（MIT，据论文）.【已接收】https://doi.org/10.1007/978-3-319-66263-3_28 ；https://cs.helsinki.fi/group/coreo/maxpre
[R56] Pan 等, *An Efficient Core-Guided Solver for Weighted Partial MaxSAT*, IJCAI 2025（自述在 MSE 2024 精确加权赛道包揽前两名）.【已接收；名次为作者自述】https://mlanthology.org/ijcai/2025/pan2025ijcai-efficient/ ；"2025 年停办"仅见一份幻灯片 https://docs.google.com/presentation/d/1EOpk_td15LWDYJoLeRyd0qDbF_LL6LlK/htmlpresent【未核实】
[R58] F. Shojaeighadikolaei, S. Xu, K. Paarporn, *Optimizing Preventive and Reactive Defense Resource Allocation with Uncertain Sensor Signals*, Allerton 2025（据 arXiv 注明）.【已接收（待核）】https://arxiv.org/abs/2508.02881

**本地核对项（只读）**：
- `MulVAL/upstream/kb/interaction_rules.P`：规则 0（三个前提，含两个派生前提）、规则 2（vulExists/5、networkServiceInfo、netAccess）、规则 5（multi-hop，`advances` 为 meta 谓词，不进图）、规则 11/12（password sniffing）、规则 13/14（logInService 由 networkServiceInfo 推出）。
- `reports/03_…/分析脚本/输出/depth_out.txt`：按规则编号的 AND 计数（规则 1 有 3,158 个、规则 0 有 21 个、规则 2 有 17 个、规则 9 有 10 个）；AND 前提数分布（2 个前提的 235,827 个，3 个前提的 38 个）；产生者 ≥ 10 的 netAccess 有 27 个。
- `MulVAL/README.txt`：40 万节点图使用全部漏洞候选，hacl 只取配置判定为 allow 的关系；冻结 10% 漏洞为 1,134 条事实，涉及 534 个 CVE、19 台主机，其中本地提权 224 条、远程拒绝服务 592 条、远程提权 318 条。
- `data/GroundTruth/graphml/`：192 个逐窗口图，共 6.1 MB；抽查第 100 个窗口只有 27 个节点，由观测窗口生成。
- `cage-challenge-2-main/.../Scenario2.yaml`：Blue 的允许子网与主机信息（D 笔记已核对 Blue 动作集）。
