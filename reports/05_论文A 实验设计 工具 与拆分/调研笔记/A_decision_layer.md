# 调研笔记：论文 A 的决策层（需求 1 修复优先级，需求 2 验证与复测）

> 日期：2026-11-14。范围：04 报告第 1 节的需求 1、2 怎样接进论文 A。只写问题建模、算法、评估与工具。"验证"一律指在 CybORG 仿真或隔离靶场里做的防御评估，不涉及任何攻击步骤。
> 标注：【已接收】【预印本】【厂商自述】【二手】（经厂商或媒体转述）【官方文档】【本地核对】（只读核对项目里的代码或已有输出）【推断】（本笔记自己的推导或判断）【未核实】。方括号数字对应 §6 参考文献。
> 与同目录 `B_reliable_generation.md`（下称 B 笔记）的分工：B 笔记负责事实层采样、conformal 覆盖和缺失机制；本笔记直接使用它产出的后验样本和集合，只负责其上的决策、验证和复测。

## 0. BLUF

1. **经典加固工作都假设事实已知。** Wang–Noel–Jajodia、Homer–Ou（MinCostSAT，基于 MulVAL）、Albanese DSN 2012、Dewri CCS 2007 都在确定的攻击图上求最小代价加固 [1]–[5]。考虑不确定性的工作只把不确定性放在三处：利用成功概率（贝叶斯攻击图、随机网络拦截 [8][10]–[13]）、攻击者预算或目标（Letchford–Vorobeychik、Bhuiyan 等 [12][14]）、连通性的概率（Almohri TDSC 2016 [16]）。Durkota IJCAI 2015 的鲁棒性分析只扰动概率、代价和奖励，**不扰动图结构** [6]。本轮检索没有找到"事实层不全、带可证明包络的修复决策"的已有工作【推断，检索有限】。

2. **单调包络能直接推出决策层的"两层"版本**【推断，证明简单，需写进论文】：
   - L 给出三样：已证明的暴露、修复代价的下界 OPT(L) ≤ OPT(F\*)、必修动作（L 上每个可行修复都包含的动作，在 F\* 上也必然要修）。
   - U 给出三样：已证明安全的目标、已证明充分的修复集（切断 M(U) 的修复也切断 M(F\*)）、已证明的 choke point（单独就能切断 M(U) 的动作）。
   - 在全部可能事实集上做最坏情况鲁棒优化，结果恰好就是"在 M(U) 上求最小修复"，所以它是最保守的一端；用 MAP 补全求修复是最乐观的一端。后验上的期望残余、机会约束、CVaR 修复介于两者之间。

3. **复杂度结论**：
   - 一般情形 NP-hard，且难以近似。依据：Jha–Sheyner–Wing 2002 证明最小关键集 NP 完全 [19]；HornMaxSAT NP-hard [23]；label cut 难以近似、已知最好近似比 O(√m) [20]。
   - 对 MulVAL 规则本身的结构【本地核对 + 推断】：
     - 现行规则里只有规则 0（`execCode :- principalCompromised, hasAccount, canAccessHost`）在递归核心里有两个派生前提，其余规则对核心都是线性的。
     - 若动作是"删一条叶子事实"，且叶子只喂给同一个结论，最小修复等价于有向图最小顶点割，可在多项式时间求解。
     - 若动作成组（打一个补丁去掉多个 CVE、按区域对封锁流量），问题退化为 label cut，NP-hard 且难以近似。
     - 对规则 0 的 AND 节点数 k 做 2^k 分支，可以得到 FPT 精确算法。
   - russellmitchell 图（漏洞维度为上界 M(U_vul)）里 k = 21。
   - **这条"动作粒度决定复杂度"的二分是 A 走 AAAI 条件路线最现成的形式化结果。**

4. **规模不是问题的主体**【推断，基于 03 轮统计】。russellmitchell 图里只有规则 2（远程利用，17 个 AND）和规则 9（登录服务，10 个 AND）消费 netAccess，所以 7.4 万个 netAccess 里最多 27 个与 execCode、principalCompromised 目标相关。做一次目标相关性剪枝后，决策子图与 3,530 个节点的环状核心同量级。求解器建议：
   - 单图精确修复：PySAT/RC2，用 Horn 闭包编码。
   - 后验 SAA、机会约束、CVaR：CP-SAT 或 HiGHS/Gurobi 的 MILP。
   - 线性特例与 LP 下界：最大流。
   - 需要"业务可达必须保留"这类正向可达约束时：clingo。

5. **验证**：
   - 学术上最直接的证据是 Sommestad & Sandström（Information & Computer Security 2015）：把 MulVAL 的预测和攻防演练中实际观测到的攻击对照，预测准确度很弱，主因是扫描器不准和 MulVAL 对漏洞信息的解释 [40]。这正好支撑"待验证层"的必要性。
   - 业界 AEV/BAS 的问题定义是"持续、自动地给出攻击能否成功的证据，并在修复后复测"【二手】[43]。评估口径是"阻断 / 记录 / 告警"三率【厂商自述】[44]。

6. **信息价值**：
   - 理论工具现成。决策区域判定（HEC，AISTATS 2014）和 EC²（NIPS 2010）给出"只为确定决策而采样"的近似最优保证 [33][34]，自适应次模性是它们的理论基础 [32]。
   - 网络安全里只见监控器或传感器放置 [7][37]–[39] 和 POMDP 防御 [35]。没有见到"以修复决策为目标、对逻辑攻击图事实做 VoI"的工作【推断，检索有限】。

7. **检测覆盖可以作为同一机制里的一层事实**：
   - 把"未覆盖"写成正向叶子 `blind(H, 数据组件)`，给每条规则加一条影子规则，得到"未被检测地到达目标"的推导。
   - 程序仍然单调，包络照样成立，传感器放置就成了同一个割问题。
   - 资源：CTID Sensor Mappings to ATT&CK（基于 ATT&CK v13.1，站点声明 Apache-2.0）[47]；DeTT&CT（GPL-3.0）[49]。
   - 要注意 ATT&CK v18（2025-10）已经废弃 Data Sources，改用 Detection Strategies 和 Analytics [48]，映射有版本漂移。
   - AIT-ADS 给出 AIT 八个场景的 Suricata、Wazuh、AMiner 告警，可以当检测侧的部分真值 [52]。

8. **复测**：
   - 增量引擎在复测里负责两件事：对大量候选修复做 what-if 闭包，以及逐窗口维护 M(L_t\Δ)、M(U_t\Δ)。
   - "修复确认延迟"定义为修复生效到目标进入"已证明断开"（t ∉ M(U_t\Δ(R))）的时间，并同时报告误确认率。
   - CAGE 2 的 Blue 动作里没有防火墙或补丁类动作【本地核对】，配置级修复的复测只能在 CAGE 4（BlockTrafficZone）和合成时序流上做。

9. **最大不确定点**：
   - 成组动作下求解器在 M(U) 和 S 个后验场景上的实际规模，还没实测。
   - 修复集 Jaccard 因为最优解不唯一而定义不良，建议改用"与最近最优解的 Jaccard"，再配一个以 regret 为主的指标。
   - 检测映射横跨三个 ATT&CK 版本（v9 / v13.1 / v18），质量存疑。
   - 本笔记没有逐篇读全文，下文的"空白"判断都只来自检索。

---

## 1. 需求 1：事实不全、只有后验时的稳健修复与 choke point

### 1.1 已有工作核实

| 工作 | 会刊 | 做了什么 | 不确定性放在哪 | 与 A 的关系 |
|---|---|---|---|---|
| Wang, Noel, Jajodia, *Minimum-cost network hardening using attack graphs* | Computer Communications 2006【已接收】[1] | 把加固写成逻辑命题，一遍算法推出命题后取最小代价解；解只由"初始满足的条件"（叶子）组成 | 无 | "动作 = 删叶子"的建模与 A 一致；A 的新意在叶子本身不确定 |
| Noel, Jajodia, O'Berry, Jacobs, *Efficient minimum-cost network hardening via exploit dependency graphs* | ACSAC 2003【已接收】[2] | 在利用依赖图上按加固措施代价求最小代价赋值 | 无 | 前驱 |
| Albanese, Jajodia, Noel, *Time-efficient and cost-effective network hardening using attack graphs* | DSN 2012【已接收】[3] | 加固策略建模为允许动作的集合，代价模型考虑动作间相互依赖；给出随图规模线性增长的近似算法 | 无 | 成组动作建模的先例，对应 §1.2 的 label cut 情形 |
| Dewri, Poolsappasit, Ray, Whitley, *Optimal security hardening using multi-objective optimization on attack tree models of networks* | ACM CCS 2007, pp. 204–213【已接收】[4]；期刊版 IJIS 11 (2012) 167–188 | 在代价与残余损害之间用进化算法求 Pareto 前沿；期刊版加入攻防共同进化 | 无（多目标，不是不确定性） | "修复代价—残余可达"曲线可以照搬它的双目标形式 |
| Homer & Ou, *SAT-solving approaches to context-aware enterprise network security management* | IEEE JSAC 27(3) 2009【已接收】[5] | 在 MulVAL 攻击图上把加固、可用性需求和动作代价统一写成 SAT，用 MinCostSAT 求代价最优的缓解 | 无 | **A 的确定性求解层直接继承它**；它的"可用性需求"就是 §1.4 说的正向可达约束 |
| Durkota, Lisý, Bošanský, Kiekintveld, *Optimal Network Security Hardening Using Attack Graph Games* | IJCAI 2015【已接收】[6] | 防守方部署蜜罐，攻击者按攻击图做多阶段规划；最优响应 NP-hard，转成 MDP 求解 | 敏感性分析只扰动利用成功概率、动作代价、事实奖励，**不扰动图结构**；以相对 regret 衡量，三者同时扰动至多 30% 时防守损失约差 17%（据原文） | 最近的"鲁棒"先例。A 的差异：扰动的是事实层，而且有包络保证 |
| Noel & Jajodia, *Optimal IDS sensor placement and alert prioritization using attack graphs* | J. Network and Systems Management 16 (2008) 259–275【已接收】[7] | 传感器放置写成集合覆盖（覆盖攻击图的边），贪心求解；按到关键资产的图距离给告警排序 | 无 | 需求 2 检测覆盖的直接前驱，见 §2.3 |
| Poolsappasit, Dewri, Ray, *Dynamic security risk management using Bayesian attack graphs* | IEEE TDSC 9(1) 2012【已接收】[8] | 贝叶斯攻击图上做静态与动态风险评估，用多目标优化选缓解措施 | 利用成功概率（CPT） | 概率放在边或规则上，不放在事实是否存在上 |
| Muñoz-González, Sgandurra, Barrère, Lupu, *Exact inference techniques for the analysis of Bayesian attack graphs* | IEEE TDSC（在线 2017，各索引年份不一）【已接收】[9] | 用 Junction Tree 等精确推理；在聚类网络上动态推理随节点数线性扩展 | 同上 | A 不需要在 CPT 上做精确推理，事实层采样加精确推导就够（见 B 笔记 §1.2） |
| Cormican, Morton, Wood, *Stochastic network interdiction* | Operations Research 46(2) 1998 184–197【已接收】[10] | 拦截成功与否是随机的，最小化期望最大流；两阶段随机整数规划，用 Jensen 界和序贯逼近 | 拦截成功率 | 随机拦截的方法学源头 |
| Nandi, Medal, Vadlamani, *Interdicting attack graphs to protect organizations from cyber attacks: A bi-level defender–attacker model* | Computers & OR 75 (2016) 118–131【已接收】[11] | 攻击图上的 Stackelberg 双层拦截，攻击者完全理性或有限理性 | 攻击者行为 | 双层拦截在攻击图上的先例 |
| Bhuiyan, Medal, Nandi, Halappanavar, *Risk-averse bi-level stochastic network interdiction model for cyber-security risk management* | IJCIP 2021【已接收】[12] | 攻击者预算不确定，目标是期望最大损失加 **CVaR** 加权，有精确算法 | 攻击者预算 | **CVaR 用在攻击图修复上的直接先例** |
| *Attack graph-based stochastic modeling approach for enabling cybersecure semiconductor wafer fabrication* | Computers & Industrial Engineering 2024【已接收；作者未核对】[13] | 两阶段模型，弧拦截有预算；SAA 配合渐进对冲或 Benders 分解，大实例上渐进对冲更好 | 攻击成功概率 | **SAA 用在攻击图加固上的直接先例** |
| Letchford & Vorobeychik, *Optimal interdiction of attack plans* | AAMAS 2013, pp. 199–206【已接收】[14] | 拦截规划式攻击计划，写成大规模整数规划，有 oracle 式解法和贪心启发式；扩展到攻击者能力、代价、目标和执行的不确定性 | 攻击者能力与目标 | 规划式攻击模型上的拦截，可作为 AAMAS/AAAI 的定位参照 |
| Khouzani, Liu, Malacaria, *Scalable min-max multi-objective cyber-security optimisation over probabilistic attack graphs* | EJOR 278(3) 2019 894–903【已接收】[15] | 在预算内最小化流向目标的最大流，写成 MILP；2 万节点的图通常不到 4 分钟（据摘要） | 概率攻击图 | 规模参照：MILP 在万级节点上可行 |
| Almohri, Watson, Yao, Ou, *Security optimization of dynamic networks with probabilistic graph modeling and linear programming* | IEEE TDSC 13(4) 2016 474–487【已接收】[16] | 动态网络中防守方对主机连通性和可用性只有不完全知识；在概率攻击图上用序贯线性规划放置安全产品 | **连通性的概率**（最接近 A） | 最近邻工作。差异：连通性概率是手设或统计的，没有包络，也不从遥测学习 |
| Guo et al., *Practical fixed-parameter algorithms for defending Active Directory style attack graphs* | AAAI 2022【已接收】[17] | AD 图上最短路边拦截写成 Stackelberg 博弈；攻击路径长度为常数时对预算参数仍是 W[1]-hard；给出基于树分解和"分叉节点少"的 FPT 算法，以及 GCN 启发式 | 攻击入口由自然选择 | **"复杂度刻画 + FPT + 学习启发式"正是 AI 主会接收攻击图论文的写法**，§1.2 的 FPT 结果仿照这一模式 |
| Speicher et al., *Stackelberg Planning* | AAAI 2018【已接收】[18] | 防守方选缓解措施，最小化攻击者的最大成功 | 无（最坏情况） | 最坏情况的先例 |

小结【推断】：
- 不确定性的位置是 A 的差异点。上表把不确定性放在利用概率、攻击者参数或连通概率上，没有一项把它放在"原始事实是否存在"上，也没有一项给出"已证明 / 待验证"式的保证。
- 最近的两篇是 Almohri TDSC 2016（概率连通性）和 Durkota IJCAI 2015（输入不准时的 regret）。
- 引用时要注意：Durkota 扰动的是参数，不是结构，不能说它已经做过事实层鲁棒。

### 1.2 AND/OR 图上最小修复集的复杂度

**记号**：
- P：MulVAL 规则集，正 Datalog。
- F：原始事实集；M(F)：最小模型；T：目标集合（例如皇冠资产上的 execCode(h, root)，以及管理员账户的 principalCompromised）。
- 动作 a 有代价 c_a，执行后删除事实集合 Δ(a)。修复集 R 是 F\Δ(R) 能切断 T 的动作集合。
- 残余暴露 ρ(F, R) = Σ_{t∈T} w_t·1[t ∈ M(F\Δ(R))]。OPT(F) 是切断全部 T 的最小代价。

#### 已知结论（文献）

| 结论 | 出处 | 可信度 |
|---|---|---|
| 最小关键攻击集 / 最小安全措施集 NP 完全，与最小碰撞集多项式等价，可用贪心集合覆盖近似 | Jha, Sheyner, Wing, *Two formal analyses of attack graphs*, CSFW 2002 [19] | 【已接收】。它的图是状态式攻击图，不是逻辑 AND/OR 图；碰撞集化归要先枚举路径，规模是指数级 |
| Label s–t cut（边带标签，删最少的标签使 s、t 断开）NP-hard；常数 c < 1/2 时难以近似到 2^{(log n)^{1−1/log log^c n}} 一类的界（摘要原式在检索结果中损坏，要看原文）；有 O(√m) 近似；参考文献引用了 Jha–Sheyner–Wing 的攻击图工作 | Zhang, Cai, Tang, Zhao, *Approximation and hardness results for label cut and related problems*, J. Comb. Optim. 21(2) 2011 192–208 [20] | 【已接收】，具体界【未核实】 |
| 最小单调电路满足赋值（MMSA）难以近似 | Alekhnovich, Buss, Moran, Pitassi, JSL 2001 [21]；参数化版本见 Guruswami 等 2026 [22] | 【已接收】。近似因子在页面上以图片显示，没有从原文读到；[22] 为【预印本】，DROPS 链接显示 APPROX/RANDOM 2026【未核实】 |
| Horn 子句上的 MaxSAT（HornMaxSAT）NP-hard；很多优化问题可化归为 HornMaxSAT，并有利用 Horn 结构的 MaxHS 类算法 | Marques-Silva, Ignatiev, Morgado, EPIA 2017 [23] | 【已接收】 |
| 一般 AND/OR 图上的最小加权顶点割 NP 完全；OR 图可以用最大流，AND/OR 图不行；改写成加权部分 MaxSAT 求解 | Barrère, Hankin 等（ICS 安全指标；arXiv 1905.04796 及期刊版，期刊名【未核实】）[24] | 【预印本/已接收待核】。这是"AND/OR 割 + MaxSAT"在安全领域的直接先例 |
| 正则路径查询的 resilience（删最少的边使查询为假）：局部语言可化归 MinCut 求解，多项式时间；若干语言类在数据复杂度下 NP-hard | Amarilli, Gatterbauer, Makhija, Monet, PODS 2025 [25] | 【已接收】。数据库里的 resilience 就是"最小修复集"，可以借它的术语和证明技术 |

#### 对 MulVAL 规则的结构分析【本地核对 + 推断】

**本地核对**（`MulVAL/upstream/kb/interaction_rules.P`）：
- 现行规则里，只有规则 0 `execCode(Host,Perm) :- principalCompromised(Victim), hasAccount(Victim,Host,Perm), canAccessHost(Host)` 有两个前提落在递归核心（execCode / netAccess / canAccessHost / principalCompromised / accessFile / accessMaliciousInput）里。
- 其余规则对核心都只有一个前提，另外的前提是叶子，或者是只由叶子推出的派生事实，即 vulExists/5、logInService、canAccessFile。
- Insider threat 规则在注释块里，没有启用。

**规则编号与计数**：03 轮 `分析脚本/输出/depth_out.txt` 给出按规则编号的 AND 节点数。按规则文件里启用规则的顺序对号，各谓词的节点数能对上：
- logInService 24 = 规则 13 的 22 + 规则 14 的 2；
- canAccessFile 4 = 规则 18 的 4；
- canAccessHost 的 9 个节点由规则 8（30 个 AND）和规则 9（10 个 AND）产生。

由此得到：
- 规则 0 有 **21** 个 AND 节点。
- 规则 2（远程利用服务端程序）有 17 个，规则 9 有 10 个。
- 按 README 的跨轮修正，这张图在漏洞维度上约等于 M(U_vul)。

**命题 1：代价与残余包络**【推断，证明一行】。若 L ⊆ F\* ⊆ U，则：
- 对任意 R，有 ρ(L,R) ≤ ρ(F\*,R) ≤ ρ(U,R)；
- OPT(L) ≤ OPT(F\*) ≤ OPT(U)；
- 切断 M(U) 的 R 必切断 M(F\*)；
- 切断 M(F\*) 的 R 必切断 M(L)。

证明：F\\Δ(R) 对 F 单调，再由 M 单调即得。

**命题 2：认证的必修项与 choke point**【推断】。
- 必修项：若动作 a 满足"执行其余全部动作后，L 仍推出某个 t"，那么 L 上每个可行修复都含 a；F\* 上每个可行修复也是 L 上的可行修复，所以同样含 a。也就是说，**必修项由 L 认证**。
- choke point：若 T ∩ M(U\Δ(a)) = ∅，那么 a 单独就能切断包络内每一个可能的事实集。也就是说，**单点 choke point 由 U 认证**。
- 计算：两者都只需要每个动作一次闭包（what-if），正好是增量引擎的用途。

**命题 3：鲁棒最优等于 M(U) 上的最小修复**【推断】。

  min_R { c(R) : ∀F, L ⊆ F ⊆ U, T ∩ M(F\Δ(R)) = ∅ } 的最坏情形是 F = U。所以纯鲁棒解就是 OPT(U)，它会过修；后验方法的价值就是在 OPT(L) 与 OPT(U) 之间按风险取舍。

**命题 4：复杂度分级**【推断，需写正式证明】。

(a) **多项式特例**。同时满足三条：
   - 只保留对核心线性的规则（去掉规则 0）；
   - 每个动作只删一条叶子；
   - 每条可删叶子的所有消费 AND 节点都推出同一个结论。

   这时把每条可删叶子拆成一个带权顶点，接在"唯一的派生前提"和"结论"之间，最小修复就是有向图的最小 s–t 顶点割，最大流可解。线性情形下闭包 LP 的约束矩阵是网络矩阵，LP 本身就是整的。

   MulVAL 里满足"单头"的典型叶子：
   - hacl(H1,H2,P,Port)：在 R5、R6 里都只推出 netAccess(H2,P,Port)；
   - 按 (主机, CVE) 打补丁时的 vulExists/3：每个软件只对应一个权限时，结论唯一。

   不满足"单头"的叶子：hasAccount（规则 0、3、11、12 共用）、networkServiceInfo（规则 2 与 13、14 共用）、NFS 和客户端规则里的 hacl。

(b) **成组动作 NP-hard**。只用远程利用、multi-hop、direct access 三条规则，再让每台主机都有一个可远程利用的服务，execCode 的可达性就等于 hacl 图上的 s–t 可达。此时"按区域对封锁"或"一个补丁去掉多个 CVE"这类成组动作，恰好就是 label cut 的标签。所以即使只用 MulVAL 规则的一个片段，问题也继承 label cut 的 NP-hard 性和难近似性 [20]。
   - CAGE 4 的 BlockTrafficZone 按子网对封锁 [62]，正是这种情形。
   - 证明只需把 label cut 实例实现为 MulVAL 事实。

(c) **FPT**。设 k 为目标相关部分里规则 0 的 AND 节点数。对每个这样的节点，把 "AND(p1,p2)→h" 替换为 "p1→h" 或 "p2→h"，两种选择都偏保守（高估可推导性），得到的割都可行。最优修复 R\* 至少使某一前提不可推，或者两个前提都可推；在后一种情况下，两种替换下 R\* 都可行。所以 2^k 个分支的线性最小割取最小值就是精确最优，复杂度 O(2^k · T_maxflow)。

   russellmitchell 上 k = 21，直接 2^21 分支偏多。实际做法有三种：
   - 只对目标相关的那部分规则 0 节点分支；
   - 用分支定界；
   - 直接交给 MILP。

   与 Guo 等按"分叉节点数"参数化 [17] 是同一类写法。

(d) **一般情形**：等价于 HornMaxSAT 的一个子类，NP-hard [23]。无环 AND/OR 图上，"删最少的叶子使目标为假"等价于对偶电路（AND 与 OR 互换）上的 MMSA，所以难近似性可以从 [21] 迁移过来【推断，需核对 [21] 的确切因子并写出化归】。

**命题 5：闭包编码对环正确**【推断，标准结论】。
- 编码：对每个 AND 节点写 Horn 子句 (p1 ∧ … ∧ pk → h)；对每条叶子写 (f ∨ 删除它的动作们)；对每个目标写 ¬t。
- 可满足当且仅当存在一个包含 F\Δ(R)、不含 t 的闭集。最小模型是全部闭集的交，所以这等价于 t ∉ M(F\Δ(R))。
- 这不需要断环，正好适用于 MulVAL 图里含全部 execCode 的那个非平凡 SCC（03 轮统计）。
- 注意：一旦加入"某业务流必须保持可达"这类**正向**可达约束，闭包编码就不再充分，要编码最小模型。可以用 ASP（clingo 原生处理正环的无根基集）或 level-mapping 的 MILP。Homer & Ou 的"可用性需求" [5] 属于这一类。

**规模判断**【推断，基于 03 轮 russellmitchell 统计，需脚本实测】：
- 消费 netAccess 的只有规则 2 和规则 9，合计 27 个 AND 节点。所以对 T = {execCode, principalCompromised} 而言，7.4 万个 netAccess 里最多 27 个相关。
- 目标相关性剪枝（从 T 反向可达）之后，决策子图大约是规则 1 的 3,158 个本地利用 AND 加上少量 netAccess 链，和那个 3,530 节点的 SCC 同量级，约为全图的 1%。
- 在 M(U) 上 hacl 更宽松，相关部分会变大，具体多少要实测。

### 1.3 后验样本上的随机与稳健优化

**输入**：B 笔记给出的后验世界 F^(1..S)，每个都满足 L ⊆ F^(s) ⊆ U，带权 w_s；用位向量传播可一次评估上万个世界（B 笔记 §1.2）。

**场景去重**：只按目标相关子图里的事实去重，合并成 S_eff 个带权场景。很多世界在相关子图上是相同的【推断】。

| 形式 | 目标 / 约束 | 线性化或求解 | 出处 |
|---|---|---|---|
| 插值（MAP / plug-in） | 在 M(F̂) 上求 OPT | 单图 MaxSAT | 对应随机规划里的 EEV（期望值问题）[30] |
| 期望残余（SAA） | min c(R) + λ Σ_s w_s ρ(F^s,R) | 每个场景复制一组派生变量 d^s，共享 r；最小化 Σ d^s_t 时 d^s 自动取最小模型 | Kleywegt, Shapiro, Homem-de-Mello, SIAM J. Optim. 12(2) 2002 [26]；攻击图上的先例 [13] |
| 机会约束 | min c(R) s.t. P(T 全断) ≥ 1−α | 场景违约指示 z_s，d^s_t ≤ z_s，Σ w_s z_s ≤ α | Luedtke & Ahmed, SIAM J. Optim. 19(2) 2008（给出先验样本量界；用比 α 更小的风险水平求解时，以高概率得到原问题可行解）[27]；非凸与离散决策的场景理论见 Campi, Garatti, Ramponi, IEEE TAC 2018 [28] |
| CVaR | min c(R) + λ·CVaR_β(ρ) | Rockafellar–Uryasev 线性化：η + (1/((1−β))) Σ_s w_s u_s，u_s ≥ ρ_s − η，u_s ≥ 0 | Rockafellar & Uryasev, J. Risk 2000 [29]；攻击图上的先例 [12] |
| 鲁棒（最坏情况） | 对包络内所有 F 都切断 | 等价于 M(U) 上的 OPT（命题 3） | — |
| 统计上界版 | 在 B 笔记的 Ŝ_λ̂ 上求 OPT | 单图 MaxSAT；以 ≥ 1−α 的概率充分（即 B 笔记的"决策穿透"） | B 笔记 §0 第 3、4 点 |

**两个可以直接写进论文的量**（Birge & Louveaux 第 4 章 [30]）：
- **EVPI = RP − WS**：完全信息相对随机解的期望收益。WS 用 F\* oracle 逐场景求最优，RP 是 SAA 解。它是"把数据补齐"这件事价值的上界，可以当信息价值实验（§2.2）的天花板。
- **VSS = EEV − RP**：随机解相对插值解的收益。它直接回答"为什么不用 MAP 补全后直接求最小割"。

**两阶段的真正版本**【推断，可选】：
- 第一阶段：在预算 B1 内选修复 R1 和验证集合 V。
- 第二阶段：观察 V 的结果后再选 R2。
- 这是决策相关信息（内生不确定性）的随机规划，精确求解很难。§2.2 用短视 EVSI 或决策区域判定来近似。

### 1.4 求解工具选型（目标规模：全图约 40.7 万节点，其中 netAccess 约 7.4 万）

| 工具 | 适合的子问题 | 对本规模的判断 | 许可证 |
|---|---|---|---|
| **PySAT + RC2** | 单图精确最小修复（加权部分 MaxSAT，闭包编码）；用阻塞子句枚举多个最优解（供 Jaccard 指标用） | 剪枝后的子图是千到万级子句，轻松；即便不剪枝，40 万变量、50 万子句也在核心引导 MaxSAT 的常见范围内【推断，未实测】。RC2 曾在 MaxSAT Evaluation 2018 主赛道的加权和非加权两个类别夺冠 [60] | MIT（GitHub）[60] |
| **OR-Tools CP-SAT** | SAA、机会约束（布尔加线性约束）；带业务约束的多目标 | 场景复制后变量数约为 S_eff × 相关子图，十万到百万布尔量可以接受【推断】；对整数和逻辑约束的混合最自然 | Apache-2.0 [61] |
| **HiGHS** | CVaR（含连续 η）、LP 松弛下界、线性特例的 LP | 开源 MILP 中性能较好；CVaR 和 LP 下界首选 | MIT（`*-mit` 包；带 HiPO 的包是 Apache）[61] |
| **Gurobi** | 大规模 SAA、Benders 或场景分解 | 最快的选择，学术版免费、功能完整；但只能单人单机，不能用于容器，不能商用 [61] | 商业，学术免费 |
| **SCIP** | 同 HiGHS，可做分支定价或自定义分支（命题 4c 的分支） | 8.0.3 起整套主体为 Apache-2.0（Zimpl、UG 为 LGPL）[61] | Apache-2.0 |
| **clingo（ASP）** | 带正向可达约束（业务流必须保留）的修复；快速原型；直接把 MulVAL 规则改写成 ASP | 在全图上接地会很大；建议只在剪枝后的子图上用，或直接把 MulVAL 输出的 AND/OR 图当作已接地事实 | MIT [61] |
| **最大流**（OR-Tools SimpleMaxFlow；NetworkX） | 命题 4a 的多项式特例；所有情形的快速下界和启发式 | 线性时间级 | Apache-2.0；NetworkX BSD-3【未核实】 |

**推荐组合**【推断】：
- 确定性层：PySAT/RC2（实现最简单，可枚举最优解）。
- 随机层：CP-SAT（布尔约束多）或 HiGHS（需要 CVaR 或 LP 下界）；规模上不去时换 Gurobi。
- 特例与基线：最大流。
- 业务可达约束：clingo。
- E2 实验（§3）里把这些编码在同一组实例上对拍，作为可扩展性证据，不作为速度卖点。

**代码草图**（闭包编码；未运行，只示意接口）：

```python
# pip install python-sat
from pysat.formula import WCNF, IDPool
from pysat.examples.rc2 import RC2

def min_repair(and_nodes, leaves, actions, targets, cost):
    """and_nodes: [(head, [premise...])]，premise 可以是 OR 节点或叶子；
    leaves: 事实集 F 中的叶子 id；actions: {a: 删除的叶子集合}；
    targets: 目标 OR 节点；cost: {a: 正整数代价}。返回最小代价修复集或 None。"""
    pool, w = IDPool(), WCNF()
    v = lambda n: pool.id(('n', n))
    r = lambda a: pool.id(('a', a))
    removers = {}
    for a, fs in actions.items():
        for f in fs:
            removers.setdefault(f, []).append(a)
    for f in leaves:                         # 叶子在场，除非被某个动作删除
        w.append([v(f)] + [r(a) for a in removers.get(f, [])])
    for head, prem in and_nodes:             # Horn 闭包，环无需特殊处理（命题 5）
        w.append([-v(p) for p in prem] + [v(head)])
    for t in targets:                        # 目标不可推出
        w.append([-v(t)])
    for a, c in cost.items():                # 软子句：不执行动作 a
        w.append([-r(a)], weight=c)
    with RC2(w) as solver:
        model = solver.compute()
    if model is None:                        # 目标由不可修复的事实推出
        return None
    lits = set(model)
    return {a for a in actions if r(a) in lits}
```

SAA 和机会约束版本：每个场景 s 复制一份 `v(·)`（共享 `r(·)`）；每个目标 t 加 (¬t^s ∨ z_s)；再加一条带权基数约束 Σ w_s z_s ≤ α。CP-SAT 用 `AddBoolOr` 和 `AddImplication` 写起来最直接。

---

## 2. 需求 2："已证明 / 待验证"两层怎样接验证、检测覆盖与复测

### 2.1 学术上的路径验证与业界 AEV/BAS

| 来源 | 内容 | 对 A 的用法 |
|---|---|---|
| Sommestad & Sandström, *An empirical test of the accuracy of an attack graph analysis tool*, Information & Computer Security 23(5) 2015 516–531【已接收】[40] | 用 Nexpose 扫描结果和 8 个虚构组织共 199 台机器的拓扑喂给 MulVAL，再与攻防演练中观测到的攻击对照。自称首个此类实证；预测准确度弱，被判为"不可达"的主机反而比"可攻陷"的主机更常被攻陷；主因是扫描器不准和 MulVAL 对漏洞信息的解释 | **论文 A 动机段的最强学术证据**：事实层错误直接导致图错，需要"待验证层"和校准 |
| Stan et al., *Extending attack graphs to represent cyber-attacks in communication protocols and modern IT networks*, IEEE TDSC 19(3) 2022【已接收】[41] | 扩展 MulVAL 规则覆盖协议类攻击，在小型 IT/工控测试床上演示；作者承认缺少对真实痕迹或渗透结果的系统性实证 | 说明"在测试床上验证 MulVAL 推出的路径"至今仍是空缺 |
| Sarraute, Buffet, Hoffmann, *POMDPs make better hackers*, AAAI 2012【已接收】[36] | 把"扫描即感知动作"纳入渗透规划的 POMDP；单机 POMDP 组合成网络级策略 | 只借它对"感知动作与信息价值"的建模（攻击方视角），A 换成防守方的事实验证动作 |
| Gartner AEV Market Guide（2025-03、2026-03）【二手】[43] | 经厂商转述的定义：持续、自动地给出攻击能否成功的证据；在 CTEM 里属于"验证"阶段，修复后复测，闭合"动员"环 | 问题定义："待验证层"对应 AEV 的输入，"修复确认"对应复测 |
| Picus Blue Report 2025【厂商自述】[44] | 在客户生产环境里运行安全模拟（1.6 亿次以上），按 ATT&CK 记录每次是被阻断、被记录还是告警；2025 年阻断率 62%，记录率 54%，告警率 14% | 评估口径借用"阻断 / 记录 / 告警"三层，对应 §2.3 的"可见"与"告警"两层检测事实 |
| CardinalOps 2025【厂商自述】[45] | SIEM 平均覆盖约 21% 的 ATT&CK 技术，13% 的规则从不触发 | 检测覆盖缺口的动机 |
| Horizon3 NodeZero 的"修复后一键复测"【厂商自述】[46] | 以 proof of exploit 和 fix verification 为卖点 | 复测需求的业界证据 |

**验证在 A 里的落地方式**【推断】：分成两级动作，都只在仿真或用 oracle 模拟。

1. **事实级验证**（廉价）：核对一条事实是否属于 F\*，例如拉取防火墙配置确认一条 hacl、清点软件版本确认 vulExists、审计账户确认 hasAccount。
   - 实验里用 F\* oracle 模拟，代价按事实类型设定。
   - 现实中这类动作都是防守方的配置核查，不需要任何攻击行为。
2. **路径级验证**（昂贵）：确认 M(U)\M(L) 里一条推导在环境中是否走得通。
   - 只在 CybORG 中执行：用脚本红方在仿真里限定于该推导对应的抽象动作。
   - AIT 和合成网络上用 oracle 判断推导的全部叶子是否 ⊆ F\*。
   - 这对应 AEV 的"证明可利用"，但不接触真实系统。

### 2.2 信息价值与主动感知：下一步验证或补采哪条事实

**理论工具**：

| 工作 | 会刊 | 要点 | 用法 |
|---|---|---|---|
| Krause & Guestrin, *Optimal value of information in graphical models* | JAIR 35 (2009) 557–591【已接收】[31] | 链状模型上有最优算法；即使在多叉树上，优化 VoI 也是 NP^PP-hard，决策论 VoI 在朴素贝叶斯上就是 #P 完全 | 说明为什么要用基于样本的近似和贪心，而不是精确 VoI |
| Golovin & Krause, *Adaptive submodularity* | JAIR 42 (2011) 427–486【已接收】[32] | 自适应次模时，自适应贪心近似最优，且一般情形下多项式算法无法更好 | 近似保证的理论基础 |
| Golovin, Krause, Ray, *Near-optimal Bayesian active learning with noisy observations*（EC²） | NIPS 2010【已接收】[33] | 假设分成等价类，目标是确定所属类而不是确定假设本身；期望代价与最优策略竞争，支持非均匀测试代价 | **把后验样本当假设，把"最优修复集相同"当等价类，事实验证当测试**：EC² 直接给出"为确定修复决策而验证"的近似保证 |
| Javdani et al., *Near optimal Bayesian active learning for decision making*（HEC） | AISTATS 2014【已接收】[34] | 决策区域可以重叠，目标是尽快把不确定性压进单个决策区域 | 最优修复集往往不唯一，决策区域会重叠，用 HEC 比 EC² 更贴切 |

**网络安全里的相关工作**：

| 工作 | 会刊 | 与"决策导向 VoI"的距离 |
|---|---|---|
| Noel & Jajodia 2008 [7] | JNSM【已接收】 | 传感器覆盖攻击路径，没有 VoI |
| Thakore, Weaver, Sanders, *A quantitative methodology for security monitor deployment* | DSN 2016【已接收】[37] | 按覆盖、冗余、置信等指标做代价敏感的监控器选择，0-1 非线性整数规划；目标是检测能力，不是修复决策 |
| Modelo-Howard, Bagchi, Lebanon, *Determining placement of intrusion detectors for a distributed application through Bayesian network modeling* | RAID 2008【已接收；会议名据 Springer ISBN 推断，作者列表各来源不一】[38] | 从攻击图建贝叶斯网络，按检测性能选探测器的位置和配置，用贪心 |
| Li, Ma, Han, Fu, *Synthesis of proactive sensor placement in probabilistic attack graphs* | ACC 2023（单一来源）；arXiv 2210.07385【预印本/待核】[39] | 概率攻击图上用 MILP 分配隐蔽传感器 |
| Miehling, Rasouli, Teneketzis, *A POMDP approach to the dynamic defense of large-scale cyber networks* | IEEE TIFS 13(10) 2018【已接收】[35] | 贝叶斯攻击图上的部分观测防御，信念跟踪加在线选动作；观测是告警，不是"补采事实" |
| Sommestad, Ekstedt, Johnson, *Cyber security risks assessment with Bayesian defense graphs and architectural models* | HICSS 2009【会议名未核实】[42] | 只提到"敏感性与信息价值问题很自然"，没有展开 |

**结论**【推断，检索有限】：
- 没有找到"对逻辑攻击图的原始事实做 VoI，目标是修复决策"的工作。
- 最近的是传感器放置 [7][37]–[39] 和 POMDP 防御 [35]，二者的目标都是检测或攻防价值，不是修复集。
- 这块可以作为 A 的独立贡献点，即 04 报告 §3.3 第 2 条的具体化。

**A 里的具体算法**【推断】：
1. **候选集**：只考虑 U\L 里落在目标相关子图中的事实，即待验证层的支撑。
2. **便宜的筛选分**：决策翻转概率。对候选 f，按 f 的取值把后验样本分成两组，看当前修复 R_cur 在 f=0 和 f=1 两组中的残余差异，以及在 f=1 组中 R_cur 是否仍然充分。
3. **精确 EVSI**：只对筛选分前 m 名计算。
   - EVSI(f) = E_y[ min_R E[loss | O, f=y] ] 相对当前解的改进。
   - 每个候选需要 2 次重解。用 warm start 和增量闭包降低成本。
4. **非短视的决策区域判定**：
   - 假设取 S_eff 个去重后验场景；
   - 决策区域 = {s : 修复集 R 在场景 s 上可行且 c(R) ≤ (1+ε)·OPT(F^s)}；
   - 用 HEC/EC² 的贪心选择测试。
   - 前提是测试结果在给定场景下是确定的（f ∈ F^s），满足 [33] 的无噪设定；带扫描器漏报时用它的噪声版本。
5. **上界**：EVPI（§1.3）给出"全部补齐"能带来的最大收益，画在预算—regret 曲线的底部，作为参照线。

### 2.3 检测覆盖：作为攻击图上的一层事实

**映射资源**：

| 资源 | 内容 | 版本与许可 | 局限 |
|---|---|---|---|
| CTID *Sensor Mappings to ATT&CK*（SMAP）[47] | 把 ATT&CK 数据源和数据组件映射到具体传感器：Auditd、CloudTrail、OSQuery、Sysmon、WinEvtx、Zeek；提供 STIX 2、Python 工具、Navigator 层 | 基于 ATT&CK v13.1；GitHub Pages 声明 Apache-2.0【官方文档；LICENSE 文件未直接打开】 | 映射的是"可见性"（能记录），不是"告警"；数据组件在新版本里有变化 |
| ATT&CK v18（2025-10）[48] | 技术里的 Detections 换成 Detection Strategies 和 Analytics；Data Components 大改，Data Sources 废弃；Enterprise v18 有 691 个 Detection Strategies、1,739 个 Analytics、106 个 Data Components | 官方 | SMAP（v13.1）和 CTID 的 CVE 映射（v9.0）都早于 v18，需要做版本对齐 |
| DeTT&CT [49] | 用 YAML 管理数据源、可见性和检测，给每项技术的可见性和检测打 0–4 分，输出 Navigator 层 | GPL-3.0（据 ecosyste.ms，未直接读 LICENSE） | 只按技术计覆盖，不看路径；有评论指出它没有映射到具体的 Windows 事件日志 |
| CTID *Mapping ATT&CK to CVE for Impact* / Mappings Explorer [50] | 用 ATT&CK 描述漏洞可能造成的影响；CVE 映射已并入 Mappings Explorer | 2024-12 时基于 ATT&CK v9.0，计划升级到 v15.1；旧仓库标 Apache-2.0，Mappings Explorer 的许可证【未核实】 | 只覆盖部分 CVE |
| MITRE D3FEND [51] | 防御措施知识图谱 | 官方 ToU 授予非独占、免版税的许可，可用于研究和商用 | 可以把"修复动作"标注成 D3FEND 类别，便于和业界对齐 |
| AIT-ADS（Landauer, Skopik, Wurzenberger, CSET 2024）[52] | AIT-LDS v2 八个场景上 Suricata、Wazuh、AMiner 的告警，外加各攻击阶段的起止时间（labels.csv） | Zenodo 公开【已接收·workshop】 | 只对实际执行过的攻击步骤有正例，没有执行的步骤不知道是否能被检测 |

**建模**【推断】：
1. **映射表**：MulVAL 规则实例（AND 节点）→ ATT&CK 技术 τ → 能观察 τ 的数据组件集合 C(τ) → 传感器或日志源。
   - 规则到技术的映射只涉及 14 条已触发规则，需要人工建表，由第二人复核。
   - 利用类规则可以借 CTID 的 CVE 映射 [50]。
2. **正向编码"未覆盖"**：新增叶子 `blind(H, c)`，表示主机 H 上数据组件 c 未采集或没有告警规则。为保持规则集无否定，"覆盖"用它的补写成正事实。
3. **影子规则**：对每条规则 r 生成影子版本，结论是"未被检测地推出"。
   - 形式：`ud_head :- ud_前提…, 原叶子前提…, blind(h, c1), …, blind(h, cm)`，其中 {c1..cm} = C(τ(r))。只要有一个组件覆盖就算被检测，所以未检测要求全部组件都 blind。
   - C(τ) 为空的规则（技术本身不可观测）不加 blind 前提。
   - `ud_t` 可推当且仅当存在一条每一步都没被看见的推导。
4. **包络照样成立**：
   - L_B = 已确认的盲区（无代理、日志关闭）；
   - U_B = 一切没有确认覆盖且有效的 (h, c)；
   - M_ud(L ∪ L_B) ⊆ M_ud(F\* ∪ B\*) ⊆ M_ud(U ∪ U_B)。
5. **传感器放置是同一个割问题**：部署动作删除 blind 事实，目标是 ud_t 对全部 t 不可推。修复与传感器还可以合成一个 MaxSAT，统一分配预算。
   - 语义：要么切断路径，要么路径上至少有一步被检测。这与 Noel & Jajodia 的"每条路径至少被一个传感器覆盖"一致 [7]，但推广到了 AND/OR 图和不确定事实。
6. **两层检测事实**：
   - 可见：`unlogged`，数据被采集；
   - 告警：`unalerted`，有检测规则且会触发。
   - Picus 的记录率 54% 与告警率 14% 之间的落差 [44] 说明两层必须分开。
   - VoI 在这里对应"在仿真中运行哪一个检测有效性测试"。

**能否用同一机制回答"传感器该放在哪"**：能，前提是接受"至少一步被检测即算覆盖"的语义，以及映射表的质量。检测概率不是 0/1 时会退出纯逻辑框架，需要用后验样本处理（把每一步的检测设成伯努利事实），机制不变。

### 2.4 修复后复测

**增量引擎的作用**：
1. **what-if**：为命题 2 的必修项和 choke point 认证，以及 VoI 的重解，对大量候选 R 计算 M(·\Δ(R))。
   - 可以用 DRed 或 FBF 做删除维护，它们能处理递归规则，FBF 改进了"多重推导"情形 [53]。
   - 剪枝后的子图上直接重跑也可以。
   - 不作速度主张。
2. **逐窗口维护三态**：修复 R 在 t_r 生效后，每个窗口 t 把每个目标 g 判为下列三态之一：
   - 已证明仍可达：g ∈ M(L_t\Δ(R))；
   - 已证明断开：g ∉ M(U_t\Δ(R))；
   - 未定：其余情况，附后验 P(g 可达 | O_t, R)。
3. ThreatWeaver 的许可证禁止修改和衍生（01、03 报告引 PyPI）[55]，只能原样当基线，不能改造成本文的引擎。

**指标定义**【推断】：

| 指标 | 定义 | 说明 |
|---|---|---|
| 修复确认延迟（认证版）RCL_cert | t_conf − t_r，其中 t_conf 是 g 第一次进入"已证明断开"的窗口 | 依赖观测何时能把 U 收紧（例如配置拉取或流量消失），可能永不确认，按截尾处理 |
| 修复确认延迟（统计版）RCL_ε | 第一次满足 P(g 可达) ≤ ε 的窗口 | 与认证版一起报告 |
| 误确认率 | 宣布断开、但真值 g ∈ M(F\*_t\Δ(R)) 的比例 | 只要 L ⊆ F\* ⊆ U 成立，认证版应为 0；统计版要报告；这是"保证"的经验检验 |
| 复测成本 | 达到确认前用掉的事实级和路径级验证次数（按代价加权） | 与 §2.2 的 VoI 联动 |
| 残余可达数 | \|T ∩ M(F\*\Δ(R))\| | 修复是否真的全断 |
| 回归发现延迟 | 路径重新打开（例如 AllowTrafficZone 或新漏洞）到被标为"已证明可达"或 P ≥ 1−ε 的时间 | 即暴露驻留时间，与需求 7 和增量部分共用 |

**数据可行性**【本地核对】：
- CAGE 2 Blue 的动作集是 Sleep、Monitor、Analyse、Remove、Decoy\*、Restore（`Scenario2.yaml`），没有防火墙或补丁动作。所以配置级修复的复测只能在 CAGE 4（BlockTrafficZone / AllowTrafficZone，按子网对封锁，其效果模拟防火墙规则）[62] 和合成时序流上做。
- AIT 的配置是静态的，没有修复事件。

---

## 3. 实验设计（可直接放进论文 A）

### 3.0 公共设置

**数据与真值**：

| 数据 | 真值 F\* 来源 | 不确定的事实类型 | 用于 |
|---|---|---|---|
| 合成多族（A：AIT 式三区；B：NASim 式；C：流量优先 SBM） | 按构造精确 | 全部 | E1–E6 主体，含规模外推 |
| AIT-LDS v2（8 场景） | 测试床规格：servers.yml、facts.json、防火墙配置（03 报告） | **hacl、服务、账户**；vulExists 是 p=0.1 的合成抽样，只能当已知输入或先验（README 跨轮修正） | E1、E3、E4（同族未见实例） |
| CAM-LDS | configs 和 facts.json；防火墙规则集是否齐全【未核实】 | 视防火墙数据而定 | E1 跨源测试（只在 hacl 真值可得时报告 hacl 相关结论） |
| CybORG CAGE 4 | 真值接口（03 报告引官方文档） | 子网可达随任务阶段变化 | E1、E3、E5（真值动态，配置级修复） |
| CybORG CAGE 2 | `get_agent_state('True')`【本地核对】 | 主机状态 | E4、E5 的会话级动态（Remove、Restore），不做配置级修复 |

**部分观测**：沿用 Stage 0 的三种真实缺失机制和 flowSeen ⊆ hacl，这里不再展开。

**动作目录**（两档，对应命题 4 的复杂度二分）：
- 单事实档：按（主机, CVE）打补丁；删除单条 hacl。
- 成组档：
  - 按软件包打补丁（去掉该包的全部 CVE）；
  - 按子网对封锁（CAGE 4 语义）；
  - 停用服务（删 networkServiceInfo）；
  - 删除账户（删 hasAccount）。

**代价**：两种设置。
- 单位代价。
- 异质代价：补丁按主机重要度计价；封锁的代价是被阻断的良性流量。良性流量来自 AIT 的正常用户日志和 CybORG 的 green agent，因此可用性有真实依据。

**目标 T**：皇冠资产上的 execCode(h, root)，加上管理员账户的 principalCompromised。
- AIT：内网服务器。
- CAGE 2：Op_Server0。
- CAGE 4：操作区服务器。

**后验**：用 B 笔记的事实层后验，S = 4,096–16,384 个世界，去重成 S_eff 个场景。

**统计**：
- 单位：网络实例、场景或种子。所有方法跑在同一批实例上，作配对比较。
- 规模：合成每族至少 50 个网络；CybORG 至少 20 个种子；学习模型至少 5 个训练种子。
- 置信区间：主要用场景级 cluster bootstrap（10,000 次）求差值的 95% CI；有训练种子时用两层 bootstrap（种子嵌在场景内）。
- 显著性：Wilcoxon 符号秩检验加 Holm 校正。
- AIT 只有 8 个场景，逐场景报告。
- 延迟类指标用 Kaplan–Meier 曲线和 log-rank 检验，地平线处截尾。
- 主要终点按 Stage 0 的预注册划分协议事先写定。

### 3.1 E1 不确定性下的稳健修复与 choke point（需求 1，主实验）

**任务**：给定 O，输出修复集 R，分两种设定。
- 预算设定：预算 B ∈ {1, 2, 3, 5, 10}，加上 OPT(F\*) 的 0.5、1、1.5 倍。
- 全断设定：要求以 ≥ 1−α 的概率切断全部目标。

**评估**：在真值上评估，即对 F\*\Δ(R) 重跑 MulVAL。

**方法**：
- **本文**：
  - SAA 期望残余；
  - 机会约束（α ∈ {0.05, 0.1}）；
  - CVaR（β = 0.9）；
  - 统计上界版（在 Ŝ_λ̂ 上求解）。
  - 四者都先用命题 2 固定必修项，并剔除已证明安全的目标。
- **基线**（全部拿同一份 O；修复一律用同一个精确求解器，以隔离"事实估计"的作用）：

| # | 基线 | 回答的问题 |
|---|---|---|
| B1 | M(L) + 精确最小修复 | 只信已证明的事实，会漏切多少 |
| B2 | M(U) + 精确最小修复（即鲁棒解，命题 3） | 宽松默认会过修多少 |
| B3 | MAP 补全 + 精确最小修复（EEV） | 不用后验、只用点估计会怎样（对应 VSS） |
| B4 | 按 CVSS 基础分排序打补丁，直到用完预算 | 传统漏洞管理；在 AIT 上漏洞是已知输入，仍可运行 |
| B5 | 按 EPSS 排序 [56] | 同上，用利用预测替代 CVSS |
| B6 | 在 M(U) 的动作集合里随机选 | 下界 |
| B7 | 按 M(U) 上的介数或度中心性排序 | 图启发式 |
| B8 | MulVAL 自带的概率风险评估（Homer 等 JCS 2013 [58]；`utils/risk_assessment.py`【本地核对】）按贡献排序 | 已有的概率式 MulVAL 排序 |
| B9 | 同信息量学习基线：拓扑 GNN 预测事实 → MulVAL → 精确修复 | 学习的增量是否来自事实层与引擎 |
| B10 | 同信息量学习基线：无引擎 GNN 直接预测派生事实和节点重要度，取前 k 个动作 | 精确推导层的价值 |
| B11 | ProbLog 手设先验（CVSS 式）→ 同一个 SAA 求解器 | 学到的后验是否优于手设概率 |
| B12（可选） | 决策导向学习变体：以 SAA 修复质量为训练损失（Mandi 等 JAIR 2024 综述 [59]） | 预测再优化与决策导向的差别 |
| UB | M(F\*) + 精确修复 | 上界（oracle） |

**指标**：

| 指标 | 定义 | 主次 |
|---|---|---|
| 修复后残余可达 execCode 数 | \|T ∩ M(F\*\Δ(R))\|，按皇冠资产权重加权 | **主** |
| 全断成功率 | 1[残余 = 0] | 主 |
| 过修比 | c(R) / OPT(F\*) | 主（与漏切成对报告） |
| 预算—残余曲线 AUC | 跨预算积分 | 主 |
| choke point recall@k | 真值 choke 分 s(a; F\*) = Σ_t w_t·1[t ∈ M(F\*) ∧ t ∉ M(F\*\Δ(a))]（单点支配）取前 k 个；与方法给出的前 k 个比较，k ∈ {5, 10}，并列时按代价打破 | 主（**对应 A 检查点**） |
| 修复集 Jaccard | 与 F\* 上最近的那个最优修复集的 Jaccard（用 RC2 加阻塞子句枚举至多 100 个最优解） | 主（**对应 A 检查点**；必须这样定义，否则最优解不唯一时指标会失真） |
| 必修项与 choke point 认证的精确率 | 命题 2 认证出的动作在 F\* 上是否确实必修或充分；理论值 100%，用于检验包络假设 | 次（"保证"的经验检验） |
| 包络紧度 | OPT(U) / OPT(L)，以及 \|M(U)\M(L)\| ∩ T | 次 |
| "修复后仍可达"的校准 | 预测 P(t 仍可达 \| R) 的 Brier 分数和可靠性图 | 次 |
| 求解时间 | 工程报告 | 次（不作主张） |

### 3.2 E2 复杂度与可扩展性（需求 1；AAAI 条件路线的形式化证据）

**内容**：
1. 在单事实档上验证命题 4a：最大流与 MaxSAT 的最优值逐例相等。
2. 在成组档上，按规模比较 RC2、CP-SAT、HiGHS、Gurobi 的求解时间和最优性间隙，规模：合成 5–200 台主机，以及 AIT 全图 40.7 万节点。
3. 报告命题 4c 的 FPT 分支在 k 上的扩展曲线（k 取剪枝后的规则 0 节点数）。
4. 剪枝效果：相关子图占全图的比例，在 M(L)、M(F̂)、M(U) 上分别统计。
5. SAA 中 S_eff 与求解时间的关系。

**指标**：时间、间隙、可解实例比例；SAA 解的稳定性（不同样本集之间修复集的 Jaccard）。

### 3.3 E3 验证预算下的信息价值（需求 1 + 需求 2）

**任务**：顺序选择验证动作，并在每次揭示后更新后验、重解修复。
- 事实级验证：代价 1，用 F\* oracle 回答。
- 路径级验证：代价 c_p ∈ {5, 20}。CybORG 中用仿真红方执行，其余数据集用 oracle。
- 总预算 b ≤ 50。

**方法**：
- 本文：EVSI 贪心；HEC/EC² 决策区域判定。
- 基线：随机；不确定性采样（事实后验熵最大）；按 CVSS/EPSS；按中心性；按"经过该事实的推导数"；按事实层信息增益（不看决策）。
- 上界：用 F\* 的贪心 oracle；EVPI 参照线。

**指标**：

| 指标 | 定义 | 需求 |
|---|---|---|
| 预算—regret 曲线及其 AUC | regret = 当前修复在 F\* 上的（残余惩罚 + 过修代价）− UB | 1 |
| 验证预算下的发现率 | 预算 b 内确认的真待验证目标数 / 真值中 M(F\*)\M(L) 里的目标数 | 2 |
| 假待验证排除率 | 预算 b 内排除的 M(U)\M(F\*) 里的目标比例 | 2 |
| 决策确定步数 | 修复集不再变化且已认证（或 ≥ 1−α）所需的验证次数 | 1、2 |
| EVPI 占比 | 已获得的收益 / EVPI | 1 |

### 3.4 E4 检测覆盖层与传感器放置（需求 2）

**任务**：
- (a) 估计"未被检测地到达目标"的两层：M_ud(L ∪ L_B) 与 M_ud(U ∪ U_B)。
- (b) 在预算内选择（主机, 数据组件）的部署。
- (c) 修复与传感器的联合预算分配。

**真值**：
- 合成：B\* 按构造精确。
- AIT：用各主机的日志源清单得到"可见"层；用 AIT-ADS 告警加攻击阶段标签得到已执行步骤的"告警"层 [52]。只有正例，报告时要写明。
- CybORG 的检测模型能否读出【未核实】。

**方法与基线**：
- 本文：影子规则加同一个割求解器，有确定性版和 SAA 版。
- 基线：
  - Noel–Jajodia 式的贪心集合覆盖（在 M(U) 的推导上）[7]；
  - DeTT&CT 式"覆盖技术数最多"（不看路径）[49]；
  - 按"覆盖技术最多的数据组件"排序，相当于 DeTT&CT 的 `generic -ds`；
  - 随机；
  - oracle。

**指标**：
- 真值上未被检测即可达的目标数（主）；
- 真盲区的召回率；
- 部署代价；
- 修复与传感器的预算分配曲线。

**消融**：只用"可见"层与"可见 + 告警"两层的对比；映射表扰动（随机删去 10%、20% 的技术—组件映射）。

### 3.5 E5 修复后复测与修复确认延迟（需求 2）

**数据**：
- CAGE 4 episode：Blue 按脚本或回放执行 BlockTrafficZone、AllowTrafficZone、Restore。
- 合成时序流：随机插入补丁、规则变更和回归事件。

**方法**：
- 本文认证版（基于 U）和统计版（基于后验 ε）。
- 基线：
  - 只用 M(L)：会过早宣布断开，误确认；
  - 只用 M(U)：直到数据补齐才确认，延迟长；
  - 定期全量重扫：每 k 个窗口一次全量核查，相当于把全部事实级验证一次做完，按代价计；
  - ThreatWeaver 在观测事实上原样运行；
  - 沿用上一窗口。

**指标**：
- RCL_cert 与 RCL_ε 的分布（Kaplan–Meier）；
- 误确认率；
- 复测成本；
- 残余可达数；
- 回归发现延迟。

**行为检查**（只在仿真中）：修复后在 CybORG 里运行 N 次脚本红方 rollout，看经验成功率是否与预测的残余一致。这是第二种独立真值。

### 3.6 E6 消融（需求 1、2）

1. 去掉学习，只用包络（B1、B2 与本文的差值）。
2. 后验里的事实相关性：联合样本与独立边缘重采样对比，后者模拟独立性假设导致的过度自信。
3. 风险形式：期望、机会约束、CVaR 三者对比；α、β 的扫描。
4. S 与 S_eff：后验样本数对修复稳定性的影响。
5. 缺失机制：分别只开一种真实缺失机制；随机遮盖对照。
6. **包络假设被破坏**：向 L 注入 1–5% 的假阳性，模拟 CPE 误配，观察认证项精确率和误确认率怎样退化。这是保证的边界条件，审稿人一定会问。
7. 动作粒度：单事实档与成组档对比，对应命题 4 的二分。
8. 跨源划分：AIT 训练 → CAM-LDS 或 CAGE 4 测试，与同族留一对比。
9. 校准：对后验做温度缩放，看对 E1 和 E3 主指标的影响。

### 3.7 实验与需求的对应

| 实验 | 需求 | 论文 A 中的位置 |
|---|---|---|
| E1 | 1 | 主结果；A 检查点（ii）用它的 recall@k 和最近最优 Jaccard |
| E2 | 1 | 形式化与可扩展性节；AAAI 条件路线所需的"复杂度刻画 + 可扩展算法" |
| E3 | 1、2 | "下一步该补哪块数据"的主结果 |
| E4 | 2 | 检测覆盖扩展，可放在正文后半或期刊扩展版 |
| E5 | 2（并与增量部分共享） | 增量与复测节，用"修复确认延迟"代替"重算快多少" |
| E6 | 1、2 | 消融 |

---

## 4. 工具清单

| 工具 | 用途 | 许可证 | 与 MulVAL 输出的对接难度 |
|---|---|---|---|
| MulVAL（本地 `MulVAL/upstream`） | 推导；输出 AttackGraph.xml/.txt，以及 VERTICES.CSV（id、标签、AND/OR/LEAF、度量）和 ARCS.CSV（弧，`--reverse` 控制方向，`--arclabel` 输出弧标签）【本地核对 README】 | GPL-3.0【本地核对 LICENSE】 | — |
| MulVAL `utils/risk_assessment.py` | 概率风险评估基线 B8（处理环） | 同上 | 低（MulVAL 自带；Python 2 写法，需要移植） |
| PySAT / RC2 [60] | 精确最小修复、枚举最优解 | MIT | **低**：VERTICES 和 ARCS 直接转成 Horn 子句（§1.4 草图） |
| OR-Tools CP-SAT、SimpleMaxFlow [61] | SAA、机会约束、业务约束；最大流特例 | Apache-2.0 | 低到中：每个场景复制一组变量 |
| HiGHS [61] | CVaR MILP、LP 下界 | MIT（`*-mit` 包） | 中：需要自写建模层，或通过 PuLP、Pyomo、highspy 调用 |
| Gurobi [61] | 大规模 SAA、分解 | 商业，学术免费（单人单机，不能用于容器） | 中 |
| SCIP / PySCIPOpt [61] | 命题 4c 的自定义分支 | Apache-2.0（Zimpl、UG 为 LGPL） | 中到高 |
| clingo [61] | 带正向可达约束的修复；MulVAL 规则的 ASP 原型 | MIT | 中：MulVAL 规则基本可以直接改写，`:- table` 去掉，`#minimize` 写代价 |
| NetworkX / igraph | 剪枝、SCC、支配树、中心性基线 | BSD-3 / GPL-2【均未核实】 | 低 |
| ProbLog（B11 基线） | 手设先验的概率推导 | Apache-2.0【未核实】 | 中：rule_desc 里已有规则概率（例如 multi-hop 0.5）【本地核对】 |
| B 笔记的位向量传播器（自写） | 一次评估上万个后验世界上 R 的残余；SAA 局部搜索和评估 | — | 低：在 M(U) 的 AND/OR 图上直接实现 |
| ThreatWeaver [55] | 精确增量基线（原样运行） | 禁止修改和衍生（PyPI） | 中：输入和输出格式按它自己的 MulVAL 格式；不能改造 |
| Batfish（03 报告引 NSDI 2015） | hacl 真值复核；防火墙修复后的可达性差分（配置层复测） | Apache-2.0【未核实】 | 中：输出的可达性要转换成 hacl |
| CTID SMAP [47] | 数据组件到传感器的映射（E4） | Apache-2.0（站点声明） | 中到高：需要先建 MulVAL 规则到 ATT&CK 技术的表，并与 v18 对齐 |
| DeTT&CT [49] | E4 的技术覆盖基线、可见性评分格式 | GPL-3.0（据 ecosyste.ms） | 中：YAML 到 blind 事实 |
| CTID CVE→ATT&CK / Mappings Explorer [50] | 利用类规则的技术标注 | 旧仓库 Apache-2.0；Explorer【未核实】 | 中：基于 ATT&CK v9 |
| AIT-ADS [52] | E4 的告警真值（AIT） | Zenodo（许可以记录页为准【未核实】） | 中：按时间窗与攻击阶段对齐到 AND 节点 |
| CybORG CAGE 2 / CAGE 4 | 真值动态、配置级修复（CAGE 4）、仿真中的行为检查 | MIT（本地 CAGE 2 与 CybORG 仓库 LICENSE）【本地核对】 | 高：要写从真值状态到 MulVAL 事实的转换器（Stage 0 已列） |
| EPSS / CVSS [56][57] | 基线 B4、B5 | EPSS 数据公开；CVSS 为 FIRST 规范【未核实使用条款】 | 低：按 CVE 关联 vulExists |

---

## 5. 风险与未核实

1. **规模**：成组动作、M(U)、S_eff 个场景三者叠加后的 MILP 规模没有实测。§1.2 的"决策子图约占 1%"只基于 russellmitchell 一张图（而且是 M(U_vul)）和规则计数推断。第一件事是用脚本统计 8 个 AIT 场景和 CAGE 4 上的相关子图大小与规则 0 的节点数 k。
2. **指标定义**：修复集 Jaccard 和 choke point 的真值都依赖定义。A 检查点（ii）要在预注册里写死成"最近最优 Jaccard"和"单点支配分前 k"，否则审稿人可以质疑指标是挑出来的。
3. **包络假设**：L ⊆ F\* 一旦被 CPE 误配破坏，命题 1、2 的认证会失效。E6 第 6 条必做，并在威胁模型里写清楚。
4. **检测映射质量**：MulVAL 规则到技术的映射是人工的；SMAP（v13.1）、CVE 映射（v9）、ATT&CK v18 三个版本不一致；可见不等于告警。E4 建议放在期刊版或作为扩展，不要放在会议版主结果里。
5. **CybORG**：CAGE 4 的检测模型和真值字段是否足以生成 MulVAL 事实【未核实】；CAGE 4 封装层"忙碌标志"的审计问题（04 报告）同样影响 E5。
6. **文献空白的判断**：本轮只做了检索，没有读全文。有三条结论属于"检索未见"，2025–2026 年未被索引的工作无法排除：
   - "事实层鲁棒修复"无先例；
   - "决策导向的事实 VoI"无先例；
   - "路径验证"学术空缺。
7. **未直接核实的书目细节**：
   - label cut 的确切近似下界 [20]；
   - MMSA 的近似因子 [21]；
   - Barrère 等期刊版的刊名 [24]；
   - Modelo-Howard 的会议名和作者 [38]；
   - Li 等的 ACC 2023 [39]；
   - EPSS 的期刊名（DOI 10.1145/3436242 指向 ACM，页面返回 403）[56]；
   - 多个工具的许可证（表中已标）。
8. **命题 1–5 都是本笔记的推导**，形式化前要逐条写证明。命题 4b 的 label cut 化归需要确认"每台主机都有可远程利用服务"的构造在 MulVAL 事实里合法。

---

## 6. 参考文献

[1] L. Wang, S. Noel, S. Jajodia, *Minimum-cost network hardening using attack graphs*, Computer Communications, 2006.【已接收】https://doi.org/10.1016/j.comcom.2006.06.018
[2] S. Noel, S. Jajodia, B. O'Berry, M. Jacobs, *Efficient minimum-cost network hardening via exploit dependency graphs*, ACSAC 2003.【已接收】https://acsac.org/2003/abstracts/98.html
[3] M. Albanese, S. Jajodia, S. Noel, *Time-efficient and cost-effective network hardening using attack graphs*, DSN 2012.【已接收】https://doi.org/10.1109/DSN.2012.6263942
[4] R. Dewri, N. Poolsappasit, I. Ray, D. Whitley, *Optimal security hardening using multi-objective optimization on attack tree models of networks*, ACM CCS 2007, 204–213.【已接收】https://dblp.uni-trier.de/rec/conf/ccs/DewriPRW07.html ；期刊版 IJIS 11 (2012) 167–188：https://cs.du.edu/~rdewri/data/MyPapers/Journals/2012IJIS.pdf
[5] J. Homer, X. Ou, *SAT-solving approaches to context-aware enterprise network security management*, IEEE JSAC 27(3), 2009.【已接收】https://www.cs.ksu.edu/~xou/publications/jsac09.pdf （DOI 10.1109/JSAC.2009.090407）
[6] K. Durkota, V. Lisý, B. Bošanský, C. Kiekintveld, *Optimal Network Security Hardening Using Attack Graph Games*, IJCAI 2015.【已接收】https://ijcai.org/proceedings/2015/80 ；GameSec 2015 不完全信息版：https://www.cs.utep.edu/kiekintveld/papers/2015/dlbk_approximate_attack_graphs_GameSec.pdf
[7] S. Noel, S. Jajodia, *Optimal IDS sensor placement and alert prioritization using attack graphs*, J. Network and Systems Management 16 (2008) 259–275.【已接收】https://doi.org/10.1007/s10922-008-9109-x
[8] N. Poolsappasit, R. Dewri, I. Ray, *Dynamic security risk management using Bayesian attack graphs*, IEEE TDSC 9(1), 2012.【已接收】https://doi.org/10.1109/tdsc.2011.34
[9] L. Muñoz-González, D. Sgandurra, M. Barrère, E. Lupu, *Exact inference techniques for the analysis of Bayesian attack graphs*, IEEE TDSC（在线 2017，各索引年份不一）.【已接收】https://arxiv.org/abs/1510.02427 ；https://pure.royalholloway.ac.uk/en/publications/exact-inference-techniques-for-the-analysis-of-bayesian-attack-gr/
[10] K. J. Cormican, D. P. Morton, R. K. Wood, *Stochastic network interdiction*, Operations Research 46(2) (1998) 184–197.【已接收】https://pubsonline.informs.org/doi/10.1287/opre.46.2.184
[11] A. K. Nandi, H. R. Medal, S. Vadlamani, *Interdicting attack graphs to protect organizations from cyber attacks: A bi-level defender–attacker model*, Computers & Operations Research 75 (2016) 118–131.【已接收】https://dblp1.uni-trier.de/rec/journals/cor/NandiMV16.html
[12] T. H. Bhuiyan, H. R. Medal, A. K. Nandi, M. Halappanavar, *Risk-averse bi-level stochastic network interdiction model for cyber-security risk management*, Int. J. Critical Infrastructure Protection, 2021.【已接收】https://www.osti.gov/biblio/1756756
[13] *Attack graph-based stochastic modeling approach for enabling cybersecure semiconductor wafer fabrication*, Computers & Industrial Engineering, 2024.【已接收；作者未核对】https://www.sciencedirect.com/science/article/abs/pii/S0360835224000330 ；OSTI：https://www.osti.gov/pages/servlets/purl/2576481
[14] J. Letchford, Y. Vorobeychik, *Optimal interdiction of attack plans*, AAMAS 2013, 199–206.【已接收】https://ifaamas.csc.liv.ac.uk/Proceedings/aamas2013/docs/p199.pdf
[15] M. H. R. Khouzani, Z. Liu, P. Malacaria, *Scalable min-max multi-objective cyber-security optimisation over probabilistic attack graphs*, EJOR 278(3) (2019) 894–903.【已接收】https://ideas.repec.org/a/eee/ejores/v278y2019i3p894-903.html
[16] H. M. J. Almohri, L. T. Watson, D. Yao, X. Ou, *Security optimization of dynamic networks with probabilistic graph modeling and linear programming*, IEEE TDSC 13(4) (2016) 474–487.【已接收】https://cse.usf.edu/~xou/publications/almohri_tdsc15.pdf
[17] M. Guo, J. Li, A. Neumann, F. Neumann, H. Nguyen, *Practical fixed-parameter algorithms for defending Active Directory style attack graphs*, AAAI 2022.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/21167
[18] M. Speicher, M. Steinmetz, M. Backes, J. Hoffmann, R. Künnemann, *Stackelberg Planning: Towards Effective Leader-Follower State Space Search*, AAAI 2018.【已接收】https://cdn.aaai.org/ojs/12090/12090-13-15618-1-2-20201228.pdf
[19] S. Jha, O. Sheyner, J. Wing, *Two formal analyses of attack graphs*, CSFW 2002.【已接收】https://pages.cs.wisc.edu/~jha/jha-papers/security/CSFW_2002_1.html
[20] P. Zhang, J.-Y. Cai, L.-Q. Tang, W.-B. Zhao, *Approximation and hardness results for label cut and related problems*, J. Combinatorial Optimization 21(2) (2011) 192–208.【已接收；具体界未核实】https://link.springer.com/doi/10.1007/s10878-009-9222-0 ；PDF：https://pages.cs.wisc.edu/~jyc/papers/label-cut.pdf
[21] M. Alekhnovich, S. Buss, S. Moran, T. Pitassi, *Minimum propositional proof length is NP-hard to linearly approximate*, J. Symbolic Logic, 2001.【已接收；近似因子未从原文核实】https://www.cambridge.org/core/product/7C88CC0C74063E5CDC0D613EFC876BCA
[22] V. Guruswami, B. Lin, X. Ren, X. Zheng, *On the Approximability of Parameterized Minimum Monotone Satisfying Assignment*, arXiv 2607.06852.【预印本；APPROX/RANDOM 2026 未核实】https://arxiv.org/abs/2607.06852
[23] J. Marques-Silva, A. Ignatiev, A. Morgado, *Horn maximum satisfiability: reductions, algorithms and applications*, EPIA 2017, LNCS 10423, 681–694.【已接收】https://arxiv.org/abs/1705.05335
[24] M. Barrère, C. Hankin 等，ICS 中基于 AND/OR 图与 MaxSAT 的最小代价割集：*Identifying security-critical cyber-physical components in industrial control systems*（arXiv 1905.04796）；期刊版 *Measuring cyber-physical security in industrial control systems via minimum-effort attack strategies*（刊名未核实）；*Fault Tree Analysis: Identifying Maximum Probability Minimal Cut Sets with MaxSAT*（arXiv 2005.03003）.【预印本/已接收待核】https://arxiv.org/abs/1905.04796 ；https://spiral.imperial.ac.uk/handle/10044/1/78054
[25] A. Amarilli, W. Gatterbauer, N. Makhija, M. Monet, *Resilience for Regular Path Queries: Towards a Complexity Classification*, PODS 2025.【已接收】https://arxiv.org/abs/2412.09411
[26] A. J. Kleywegt, A. Shapiro, T. Homem-de-Mello, *The sample average approximation method for stochastic discrete optimization*, SIAM J. Optim. 12(2) (2002) 479–502.【已接收】https://optimization-online.org/wp-content/uploads/2002/01/424.pdf
[27] J. Luedtke, S. Ahmed, *A sample approximation approach for optimization with probabilistic constraints*, SIAM J. Optim. 19(2) (2008) 674–699.【已接收】https://optimization-online.org/2007/09/1779/
[28] M. C. Campi, S. Garatti, F. A. Ramponi, *A general scenario theory for nonconvex optimization and decision making*, IEEE TAC, 2018.【已接收】https://re.public.polimi.it/handle/11311/1047028
[29] R. T. Rockafellar, S. Uryasev, *Optimization of conditional value-at-risk*, Journal of Risk 2 (2000) 21–42（期号各记录不一）.【已接收】https://ideas.repec.org/a/rsk/journ4/2161159.html
[30] J. R. Birge, F. Louveaux, *Introduction to Stochastic Programming*, 2nd ed., Springer 2011, Ch. 4（EVPI 与 VSS）.【教材】https://link.springer.com/chapter/10.1007/978-1-4614-0237-4_4
[31] A. Krause, C. Guestrin, *Optimal value of information in graphical models*, JAIR 35 (2009) 557–591.【已接收】https://jair.org/index.php/jair/article/view/10616
[32] D. Golovin, A. Krause, *Adaptive submodularity: Theory and applications in active learning and stochastic optimization*, JAIR 42 (2011) 427–486.【已接收】https://arxiv.org/abs/1003.3967
[33] D. Golovin, A. Krause, D. Ray, *Near-optimal Bayesian active learning with noisy observations*, NIPS 2010.【已接收】https://arxiv.org/abs/1010.3091
[34] S. Javdani, Y. Chen, A. Karbasi, A. Krause, J. A. Bagnell, S. Srinivasa, *Near optimal Bayesian active learning for decision making*, AISTATS 2014, PMLR 33, 430–438.【已接收】https://proceedings.mlr.press/v33/javdani14.html
[35] E. Miehling, M. Rasouli, D. Teneketzis, *A POMDP approach to the dynamic defense of large-scale cyber networks*, IEEE TIFS 13(10) (2018) 2490–2505.【已接收】https://dblp.org/rec/journals/tifs/MiehlingRT18.html
[36] C. Sarraute, O. Buffet, J. Hoffmann, *POMDPs make better hackers: Accounting for uncertainty in penetration testing*, AAAI 2012, 1816–1824.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/8363
[37] U. Thakore, G. A. Weaver, W. H. Sanders, *A quantitative methodology for security monitor deployment*, DSN 2016.【已接收】https://assured-cloud-computing.illinois.edu/files/2014/03/A-Quantitative-Methodology-for-Security-Monitor-Deployment.pdf
[38] G. Modelo-Howard, S. Bagchi, G. Lebanon, *Determining placement of intrusion detectors for a distributed application through Bayesian network modeling*, RAID 2008.【已接收；会议名据 Springer ISBN 推断，作者列表各来源不一】https://link.springer.com/chapter/10.1007/978-3-540-87403-4_15
[39] L. Li, H. Ma, S. Han, J. Fu, *Synthesis of proactive sensor placement in probabilistic attack graphs*, ACC 2023（单一来源）.【预印本/待核】https://arxiv.org/abs/2210.07385
[40] T. Sommestad, F. Sandström, *An empirical test of the accuracy of an attack graph analysis tool*, Information & Computer Security 23(5) (2015) 516–531.【已接收】https://doi.org/10.1108/ICS-06-2014-0036
[41] O. Stan et al., *Extending attack graphs to represent cyber-attacks in communication protocols and modern IT networks*, IEEE TDSC 19(3) (2022) 1936–1954.【已接收】https://doi.org/10.1109/TDSC.2020.3041999
[42] T. Sommestad, M. Ekstedt, P. Johnson, *Cyber security risks assessment with Bayesian defense graphs and architectural models*（HICSS 2009，会议名未核实）.【未核实】https://www.researchgate.net/publication/224373064_Cyber_Security_Risks_Assessment_with_Bayesian_Defense_Graphs_and_Architectural_Models
[43] Gartner, *Market Guide for Adversarial Exposure Validation*（2026-03，经厂商转述）.【二手】https://www.attackiq.com/resources/report/2026-gartner-guide-for-aev/ ；https://hadrian.io/blog/what-the-2026-gartner-r-market-guide-for-adversarial-exposure-validation-means-for-offensive-security
[44] Picus, *Blue Report 2025*（媒体转述）.【厂商自述】https://www.helpnetsecurity.com/2025/08/18/ciso-cybersecurity-prevention-effectiveness/ ；https://www.picussecurity.com/resource/press-release/picus-launches-blue-report-2025
[45] CardinalOps 2025 → 见 04 报告 [32].【厂商自述】https://www.helpnetsecurity.com/2025/06/09/siem-detection-coverage/
[46] Horizon3.ai NodeZero → 见 04 报告 [33].【厂商自述】https://horizon3.ai/intelligence/blogs/fix-what-matters-most-six-new-nodezero-capabilities-that-redefine-risk-based-vulnerability-management/
[47] MITRE CTID, *Sensor Mappings to ATT&CK*.【官方文档】https://center-for-threat-informed-defense.github.io/sensor-mappings-to-attack/overview ；https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack
[48] MITRE ATT&CK, *Updates – October 2025*（v18）.【官方文档】https://attack.mitre.org/resources/updates/updates-october-2025/
[49] Rabobank CDC, *DeTT&CT*.【开源项目】https://github.com/rabobank-cdc/DeTTECT ；许可证见 https://awesome.ecosyste.ms/projects/github.com%2Frabobank-cdc%2FDeTTECT
[50] MITRE CTID, *Mapping ATT&CK to CVE for Impact*；*Mappings Explorer*.【官方文档】https://ctid.mitre.org/projects/mapping-attck-to-cve-for-impact/ ；https://ctid.mitre.org/blog/2024/12/13/best-defense-is-a-security-capability-mapped-to-attack/
[51] MITRE D3FEND, *Terms of Use*.【官方文档】https://d3fend.mitre.org/tou
[52] M. Landauer, F. Skopik, M. Wurzenberger, *Introducing a New Alert Data Set for Multi-Step Attack Analysis*, CSET 2024（AIT-ADS）.【已接收·workshop】https://zenodo.org/records/8263181 ；https://arxiv.org/abs/2308.12627
[53] B. Motik, Y. Nenov, R. Piro, I. Horrocks, *Maintenance of datalog materialisations revisited*, Artificial Intelligence 269 (2019) 76–136.【已接收】https://www.cs.ox.ac.uk/boris.motik/pubs/mnph19maintenance-revisited.pdf
[55] ThreatWeaver, Computers & Security 2026；许可证见 PyPI.【已接收】https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586 ；https://pypi.org/project/threat-weaver/
[56] J. Jacobs, S. Romanosky, B. Edwards, M. Roytman, I. Adjerid, *Exploit Prediction Scoring System (EPSS)*；DOI 10.1145/3436242（期刊名未核实）.【已接收待核】https://arxiv.org/abs/1908.04856
[57] FIRST, *Common Vulnerability Scoring System*.【官方规范，未核实】https://www.first.org/cvss/
[58] J. Homer et al., *Aggregating vulnerability metrics in enterprise networks using attack graphs*, J. Computer Security, 2013（03 轮笔记经 Crossref 核实题目与 DOI）.【已接收】https://doi.org/10.3233/jcs-130475
[59] J. Mandi et al., *Decision-Focused Learning: Foundations, State of the Art, Benchmark and Future Opportunities*, JAIR 80 (2024) 1623–1701（03 轮笔记）.【已接收】https://jair.org/index.php/jair/article/view/15320
[60] A. Ignatiev, A. Morgado, J. Marques-Silva, *PySAT: A Python toolkit for prototyping with SAT oracles*, SAT 2018；*RC2: an efficient MaxSAT solver*, JSAT 11(1) 2019.【已接收】https://github.com/pysathq/pysat ；https://content.iospress.com/articles/journal-on-satisfiability-boolean-modeling-and-computation/sat190116
[61] 求解器许可：OR-Tools（Apache-2.0）https://en.wikipedia.org/wiki/OR-Tools ；HiGHS（MIT）https://highs.dev/ ，https://github.com/ERGO-Code/HiGHS ；SCIP（8.0.3 起 Apache-2.0）https://scipopt.org/ ；clingo（MIT）https://potassco.org/guide/ ；Gurobi 学术许可 https://www.gurobi.com/academia/academic-program-and-licenses/ .【官方文档】
[62] CAGE Challenge 4 文档，*Control Traffic*（BlockTrafficZone / AllowTrafficZone）.【官方文档】https://cage-challenge.github.io/cage-challenge-4/pages/tutorials/03_Actions/B_Blue_Actions/6_Control_Traffic
[63] 本地核对项（只读）：
   - `MulVAL/upstream/kb/interaction_rules.P`：规则结构、rule_desc 概率、Insider threat 处于注释中；
   - `MulVAL/upstream/LICENSE`：GPL-3.0；
   - `MulVAL/upstream/README.md`：输出格式；
   - `reports/03_…/分析脚本/输出/depth_out.txt`：按规则编号的 AND 计数；
   - `cage-challenge-2-main/CybORG/CybORG/CybORG.py:139–147`：`get_agent_state('True')`；
   - `cage-challenge-2-main/CybORG/CybORG/Shared/Scenarios/Scenario2.yaml`：Blue 动作集；
   - `cage-challenge-2-main/LICENSE`、`CybORG-main/LICENSE`：MIT。
