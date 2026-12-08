# 各方向 SOTA 与论文组织

> 日期：2026-11-14。依据：本目录 `调研笔记/` 下五份笔记（A 需求 1、B 需求 7、C 需求 4、D 需求 3、E 需求 2），以及主会话对关键文献、arXiv 编号和 GitHub 仓库的复核（§7）。
> 更新（2026-11-14 晚）：用户用学校权限下载了四篇全文，正文核对记在 `调研笔记/F_四篇全文核对.md`。四篇是 Gao TDSC 2026、ThreatWeaver（C&S 2026）、k-Zero Day Safety（TDSC 2014）和 Zhang Computer Networks 2025。据此改了 §0、§1、§2.1、§2.4、§3.1、§3.2、§4.1、§6.2、§6.3、§7–9。总体判断：论文组织的建议不变；A 的三个空位由"读摘要推断"升级为"正文确认"；ThreatWeaver 的几个数字要改口径。
> 前提：端到端学习完整 MulVAL 图已经不是有意义的贡献（03、04 轮结论，用户认同）。需求编号沿用 04 报告 §1：1 修复优先级，2 防守方验证与检测覆盖，3 自适应对手下的稳健性，4 跨拓扑泛化与真实观测，7 数据不全下的估计。1、4、7 是论文 A 要考虑的，2、3 是可选的。
> 范围：只讨论防守方的研究问题、模型、评估和会刊。对手只作为仿真对象或博弈模型里的抽象玩家出现。
> 标注：【已接收】【预印本】【厂商自述】【二手】【推断】【未核实】。表中"代码"一栏的 GitHub 仓库都在 2026-11-14 打开确认过，标【未核实】的除外。

## 0. BLUF

**问题 1：各方向的 SOTA 与没解决的问题**
- **最大的变化**：ThreatWeaver 那一组已经在 TDSC 发表了"审计日志 → MulVAL → 贝叶斯攻击图 → 修复优先级"（Gao et al., TDSC 23(2), 2026）。"日志驱动的动态 MulVAL 图 + 修复排序"这个组合已经被占了。正文读完后，确认论文 A 还能占的三个位置都空着（§1）：
  - **事实缺失**：hacl 只取观测到的连接，同子网和跨网段的通信被主动排除。作者把"日志缺失或延迟"列为第一条局限，但没有处理。
  - **独立真值**：没有任何准确率评估，数据私有，没有代码。
  - **保证**：概率是 EPSS 乘专家系数，风险值会超过 1，近似推断没有误差界。
  - 另外，它的"修复优先级"只是三个单漏洞修复后的风险曲线比较，需求 1 和它的距离比摘要显示的大。
  - ThreatWeaver 那篇（C&S 2026）同样是闭世界。06 初稿转述的"精确、快 740 倍、覆盖全部"要按正文改口径：
    - 等价性没有证明；
    - 740 倍是单条更新对完整重算，完整生成时它反而更慢；
    - 真实数据上对 MulVAL 节点的覆盖率是 85%，"100%"是去掉含特殊字符的条目之后的结果。
- **需求 1**：事实已知、图已给定时的加固优化已经很成熟（MaxSAT 精确求解、AD 图上的 FPT 与 MIP）。2024–2025 年 AD 方向开始处理不确定性，但不确定的是"修复动作能不能执行"，不是"事实是否存在"。空白是：事实层不确定、AND/OR 图、对真值有频率保证的修复；还有 MulVAL 规则集本身的复杂度刻画。
- **需求 7**：贝叶斯攻击图、部分观测下的入侵状态估计、不确定图都有先例，但都假设图或概率参数已知，没有分布无关保证。空白是：从部分观测的输入事实，到递归推导层的召回侧保证；按事实类型建模非随机缺失；对包络两侧都做校准。
- **需求 4**：自主防御（ACO）里"跨拓扑泛化"已是成熟子方向（KEEP 等），但证据全部停在同一模板内的随机化，而且泛化的是策略回报，不是状态估计。空白是：有事实级真值的跨数据源基准，以及派生安全状态在漂移下的保证。
- **需求 2**：技术级检测覆盖已被同行评审否定（Virkud USENIX Sec 2024）；网络配置验证只证明到分组可达；告警关联工作普遍假设攻击图完整。空白是：事实不全时证明"修复后目标已不可达"，以及把网络验证器当作包络的事实来源。
- **需求 3**："DRL 防守者面对自适应红方很脆弱"已有多方证据；"超博弈 + 学习"已有两篇 TDSC 2026。空白是：按红方是否知道有诱饵分档测欺骗价值（论文 B）；在攻击图上精确求最佳反应，得到修复决策的精确可利用度（论文 A 的扩展）。

**问题 2：怎样组织论文**
- **建议纵向：只立一个核心问题，即需求 7"不完整事实下推导结论的带保证估计"，从它展开三个互相咬合的创新点。**
  - 需求 1、4 不各自另起一套方法，而是作为其中两个创新点的落点：保证穿透到修复决策（需求 1）、保证在漂移下有序退化（需求 4）。同时它们也是评估维度。
  - 需求 2、3 各自留给后续的期刊扩展或单独论文。
- **不建议横向**（每个方向各提一个点拼成一篇），原因有三：
  - 需求 1、4 在"事实已知 / 策略层"上已经饱和，单独各提一个点，会分别被 AD 防御组和 ACO 组的审稿人用已有工作驳回；
  - 三个点互不依赖，审稿人会读成拼盘；
  - 每个方向都要单独做 SOTA 对比，实验量翻三倍。
- **不建议现在多方向多篇并行**：除 AIT 一个场景的事实层之外，其他基础设施（合成族、CAGE 4、CAM-LDS、学习模型、标签）都还是零进度。并行会让每篇都卡在同一处缺口上。
- **为什么和当前进度匹配**：已完成的 AIT 事实层管线、MulVAL 包络图和 ThreatWeaver 复现，正好是需求 7 的观测模型、M(U) 和基线，现在就能开工。需求 4 需要的多源真值是目前最大的缺口，不能让它独立承担一个创新点。

## 1. 同组近邻：Gao et al. 的两篇

两篇正文都已读过，细节和页码见 `调研笔记/F_四篇全文核对.md` §1、§4。

| 论文 | 会刊 | 做了什么（正文） | 正文确认没有的 |
|---|---|---|---|
| *Large-Scale Intranet Security Assessment Based on Bayesian Attack Graphs Using System Audit Logs*，Chengliang Gao, Jing Qiu 等 7 人（广州大学、鹏城实验室、清华、绿盟） | IEEE TDSC 23(2):4009–4026，2026（2025-12 在线）【已接收】，[DOI](https://doi.org/10.1109/TDSC.2025.3642153)；论文没有给代码，数据是企业私有 | 用主机 agent 采集审计日志，只生成四类事实：hacl 取自**观测到的主机连接**，vulExists 由软件信息与 CVE 库匹配得到，再加服务和文件权限；跑 MulVAL 后转成只有 OR 边的动作级图，只保留最短横向路径和最少步序列；动作概率 = EPSS × 专家系数，用加权求和近似贝叶斯推断；在 1,164 台主机、13 天的数据上画每日风险曲线并测耗时；"修复优先级"是对 MySQL、Redis、Xshell 三个提权漏洞分别做修复后的风险曲线比较 | 事实缺失的建模（论文 §VII 自己把"日志缺失或延迟"列为第一条局限，但没有处理）；任何真值或准确率评估；任何保证（风险值是路径求和，论文自己说会超过 1）；剪枝和近似推断的误差界；集合级的修复优化 |
| *Scalable logical attack graph generation for enterprise networks through endpoint data*，Gao, Qiu, Sun, Cheng, Yin | Computers & Security 169:104982，2026【已接收】，[DOI](https://doi.org/10.1016/j.cose.2026.104982)；论文 p.2 给出代码 [GchlDev/ThreatWeaver](https://github.com/GchlDev/ThreatWeaver)；没有引用同组的 TDSC 那篇 | 从 EDR 日志生成事实，hacl 同样是观测连接、闭世界；在 MulVAL 规则的受限片段上做只插入的增量前向链。1011 台主机、7 天：单条事实更新不到 0.1 s，比 MulVAL 完整重算（74.33 s）快约 740 倍；但完整生成更慢（2450 s，主机中心模式 137 s）。对 MulVAL 节点的单向覆盖率 85%，去掉含特殊字符的条目后称 100%。漏洞层在评估时按 10% 概率半合成分配 | 等价性的证明；任何真值；事实缺失的建模（37.9% 的主机没有连续记录，威胁模型假设日志完整）；保证；修复或风险打分 |

对论文 A 的影响：
- **不能再声称**：首个"日志或端点数据驱动的动态 MulVAL 图"；"基于动态攻击图的修复优先级"；"千台主机规模"。
- **改写成**：首个对输入事实的缺失和误报建模、以独立真值做事实级评估、对推导层和修复决策给分布无关保证的工作。
- **可以直接引用的切入点**：
  - Gao TDSC §VII 的第一条局限就是日志不完整。
  - 正文 p.4018 写明，同子网和跨网段的通信被主动排除，以免引入未验证的连接，结果主机拓扑密度不到 1%。
  - 这就是 C1 要建模的 hacl 正例-未标注缺失。相关工作里可以写成"回应 Gao et al. 自述的局限"，比泛泛地说"他们假设事实完整"更有力。
- **需求 1 的距离比摘要显示的大**：
  - Gao 的"修复优先级"只是三个单漏洞的 what-if 比较，没有预算、没有集合优化、没有保证；
  - 它在已经 OR 化的动作级图上做，看不到 AND 前提。
  - C2 和它没有重叠，但"基于动态攻击图的修复优先级"这个说法仍不能用。
- **审稿人**：这一组很可能会审到论文 A。相关工作要单列一节，把两篇并列引用、正面区分。
- **ThreatWeaver 的说法要改**：06 初稿转述的"精确增量、快 740 倍、覆盖全部推理结果"要按正文的口径理解。
  - "精确"是我们自己的措辞，论文没有证明和 MulVAL 等价；
  - 740 倍在摘要里写的是更新速度，即单条更新对完整重算，引言里"生成效率提高 740 倍"的说法偏宽；
  - "100% 覆盖"是引言的说法，正文真实数据上是对 MulVAL 节点的单向覆盖 85%，去掉含特殊字符的条目后才称 100%。
  - 相关工作里照这个口径写，不要写成"精确且快 740 倍"。
- **基线**：
  - ThreatWeaver 用全局引擎运行，不用主机中心模式，后者会切断跨主机推导。
  - 它的规则片段不允许规则头里有未绑定的变量，算法 1 还可能丢掉备选推导边。本项目 S1 复现只比较了它自己的增量和冷启动重算（22–25 个节点），作基线前要在同一批事实上和 MulVAL 的图逐边比一次。
  - TDSC 那篇按正文复现：闭世界事实 + MulVAL + 最短路径剪枝 + EPSS × 表 I 的专家系数 + 加权求和近似。结果标明是复现。
  - 【推断】这个基线在 hacl 上偏向下界，在 vulExists 上偏向上界（版本匹配有误报），所以相对真值会同时漏报和误报。论文 A 的独立真值正好能把两种误差分开量出来。
- **数据与可复现性**：Gao 的数据私有，也没有代码。论文 A 的公开基准和协议是实打实的差异。

01 轮遗留的 Zhang et al., *Automatic generation of industrial internet attack graphs with GNN and Bayesian models*（Computer Networks 272:111736，2025，[DOI](https://doi.org/10.1016/j.comnet.2025.111736)；论文给的代码地址 github.com/hualuio/hualuo 在 2026-11-14 访问时，仓库和用户都返回 404）的全文也已读过，**它不是竞争者**：
- 它从报文流量构建 IP 级通信图，用图注意力网络做正常 / 攻击分类，再把节点得分画成"攻击图"；
- 数据是 Kitsune IoT 流量，指标全是流量分类指标；
- 没有 AND/OR 语义，不估计缺失事实，没有攻击图真值，没有保证，也没有修复方法。
- 只在相关工作里作为"学习式流量图"的对照项一句带过（`调研笔记/F_四篇全文核对.md` §2）。

另外，"部分观测下的攻击图状态估计"这个说法已被 Kazeminajafabadi & Imani（Cybersecurity 2023、IET 2024）和 Miehling et al.（TIFS 2018）用过。他们估计的是入侵进展，图和参数已知。论文 A 估计的是网络事实本身，标题和摘要要避开 "attack graph state estimation"。B 笔记建议改用 "estimating attack-graph input facts" 或 "certified envelopes for logical attack graphs under partial observation"。

## 2. 需求 1：修复优先级、最小修复集、choke point

### 2.1 代表工作

| 工作 | 会刊 | 代码 | 解决了什么 | 没解决什么 |
|---|---|---|---|---|
| Jha, Sheyner, Wing, *Two formal analyses of attack graphs*（经典） | CSFW 2002【已接收】 | — | 最小关键攻击集 NP 难 | 事实全知 |
| Homer & Ou, *SAT-solving approaches to context-aware enterprise network security management*（经典） | IEEE JSAC 2009【已接收】，[DOI](https://doi.org/10.1109/JSAC.2009.090407) | — | 用 MinCostSAT 在 MulVAL 图上求最优加固，带可用性约束 | 事实全知；无不确定性 |
| Guo et al., *Scalable Edge Blocking Algorithms for Defending Active Directory Style Attack Graphs* | AAAI 2023【已接收】，[DOI](https://doi.org/10.1609/aaai.v37i5.25701) | 未找到 | AD 图（纯 OR 图）上预算边阻断的精确求解：树分解 DP + 核化 MIP，约 1.2 万节点 | 图完全已知；依赖 AD 图"近似树"的结构参数，MulVAL 的 AND 节点会破坏这种结构 |
| Guo et al., *Limited Query Graph Connectivity Test* | AAAI 2024【已接收】，[DOI](https://doi.org/10.1609/aaai.v38i18.30059) | 未找到 | 边能否被删除未知，靠向管理员查询揭示，最小化查询次数 | 不确定的是**动作可行性**，不是事实存在性；边独立、先验为常数；纯 OR 图；论文自述边相关性留作未来工作 |
| Ngo, Guo, Nguyen, *Catch Me if You Can: Effective Honeypot Placement in Dynamic AD Attack Graphs* | INFOCOM 2024【已接收】，[DOI](https://doi.org/10.1109/INFOCOM52122.2024.10621210) | 未找到 | 在多张观测快照上求和优化同一个防御方案 | 快照是观测到的，只优化平均情形，对真值没有保证；这就是"后验样本上的 SAA"的先例，所以 SAA 本身不能当新意 |
| Zhang, Ward, Nguyen, *Practical Anytime Algorithms for Judicious Partitioning of AD Attack Graphs* | IJCAI 2024【已接收】，[DOI](https://doi.org/10.24963/ijcai.2024/782) | [YMZhang7/ijcai24_judicious_partition](https://github.com/YMZhang7/ijcai24_judicious_partition) | 预算内最多断开多少个源 | 图已知；计数目标 |
| Ngo et al., *Adaptive Wizard for Removing Cross-Tier Misconfigurations in Active Directory* | IJCAI 2025【已接收】，[DOI](https://doi.org/10.24963/ijcai.2025/852) | 未找到 | 管理员参与的逐条路径删边，问题 #P 难 | 同上，不确定性在人的选择上 |
| Goel et al., *Optimizing Cyber Defense in Dynamic Active Directories through Reinforcement Learning* | ESORICS 2024【已接收】，[arXiv](https://arxiv.org/abs/2406.19596) | 未找到 | 动态 AD 图上修复与 RL 攻击者共同进化 | 双方都完全知道图 |
| Speicher et al., *Stackelberg Planning*；Torralba et al. AAAI 2021；Sauer et al. ICAPS 2023 | AAAI 2018 / AAAI 2021 / ICAPS 2023【已接收】，[DOI](https://doi.org/10.1609/aaai.v32i1.12090) | 未找到 | 规划式缓解分析，表达力最强（可以有删除效果） | 规模；模型已知 |
| Nguyen, Falkner, Nguyen, *ADSynth* | DSN 2024【已接收】，[DOI](https://doi.org/10.1109/DSN58291.2024.00021) | [AUCyberLab/ADSynth](https://github.com/AUCyberLab/ADSynth) | 生成更真实的 AD 攻击图 | 只有 AD 语义；可用作 A 的合成族里"OR 退化"子族 |
| EPSS（Jacobs et al.）、SSVC | DTRAP 2021【已接收】，[DOI](https://doi.org/10.1145/3436242)；SSVC 是官方文档 | [CERTCC/SSVC](https://github.com/CERTCC/SSVC) | 漏洞级利用概率与分类决策 | 官方明说不针对具体环境，不看拓扑 |
| BloodHound / MSEM / XM Cyber | 产品【厂商自述】 | [SpecterOps/BloodHound](https://github.com/SpecterOps/BloodHound) | 以 choke point 为核心输出 | MSEM 文档承认数据缺失时路径可能不具代表性 |
| Wang et al., *k-Zero Day Safety*（§3.1） | TDSC 2014【已接收】 | — | 把加固重新定义为"提高 k"；"条件安全度"（把某个条件置假后 k 的增量）最接近 choke point，增量为 ∞ 就是割 | 最小代价加固只提了，没有建模或求解；不保证任何加固选项能提高 k；没有实验（正文核实） |
| Gao et al.（§1） | TDSC 2026【已接收】 | 论文没有给 | 在日志驱动的每日动态图上比较修复效果 | 只比较了三个单漏洞修复后的风险曲线；没有预算，没有集合优化，没有保证；图已经 OR 化（正文核实） |

### 2.2 SOTA 判断

- 各条线都**没有公共基准**，"最强"只能在同设定内按论文自报结果判断。
- 图已知时：AD 预算边阻断的精确求解是 Guo AAAI 2023；MulVAL 式 AND/OR 图的精确求解只有 MaxSAT / MinCostSAT 编码这一条路线。
- 修复可行性未知时：Guo AAAI 2024。
- **事实层不确定 + AND/OR 图 + 对真值有保证的修复：空缺。**

### 2.3 没解决的大问题

1. 修复决策对"事实是否存在"的稳健性，并且对真值有可检验的保证。难在：不确定性在约束里而不在目标系数里；问题是双层加组合；后验一旦误设，贝叶斯意义的保证对真值就不成立。
2. 逻辑 AND/OR 图上的近似和参数化算法。AD 线全是 OR 图，那里"全部切断"本身就是多项式可解的最小割；MulVAL 的难度来自 AND 结构（规则 0）。固定规则集能编码多少难度，没有人刻画过。
3. 以修复损失为目标、按事实类别成批补采数据的信息价值。Guo AAAI 2024 只查单条边，目标是尽快确定连通性。
4. choke point 没有统一定义（边、汇聚节点、技术、排序各有一套），修复效果也没有真值。

### 2.4 对论文 A：不能声称的和能占的

- **不能声称**：
  - 攻击图加固 NP 难；
  - MaxSAT 求最优修复；
  - 多快照或多场景联合优化；
  - "边状态未知 + 查询 + 修复"；
  - 随机或 CVaR 拦截；
  - 手设概率下的加固；
  - 用"至少要几个未知项为真，目标才可达"衡量稳健性，以及这类计数 NP 难（k-zero-day safety 的 Theorem 2 已覆盖）。
- **能占**：
  - 事实层不确定、在 MulVAL 递归 AND/OR 图上、对真值漏切率有有限样本保证的修复；
  - 包络带来的确定性认证，即"必修项"和"已证安全的目标"；
  - MulVAL 规则集的复杂度地图：线性片段用最大流精确求解，以规则 0 节点数为参数 FPT，含规则 0 时 NP 难；
  - 类别级补采的信息价值；
  - k-zero-day 的事实层推广，作为附加的稳健指标：
    - 定义：对 U\L 中的未确证事实（hacl、服务、漏洞、账户）计数，"目标可达至少需要几条未确证事实为真"，相关事实沿用原文的等价类思路只算一次。
    - 为什么是真推广：原文只数零日漏洞，其他事实都当作已知。正文核实，见 `调研笔记/F_四篇全文核对.md` §3。
    - 05 轮说它是"Γ 预算不确定集"，严格说要加限定：k−1 是最大的稳健 Γ，但预算按相关类计数，不确定项是没有证据支持的假设，不是部分观测到的事实。
    - 它只是附加指标，不是创新点。
- **最大威胁**：Adelaide 团队（Guo、Neumann、Nguyen）很可能把 AAAI 2024 推广到"边相关 + 边阻断"，2027 年的 AAAI/IJCAI 有被抢先的风险【推断】。

## 3. 需求 7：资产、配置、漏洞元数据不全下的估计

### 3.1 代表工作

| 工作 | 会刊 | 代码 | 解决了什么 | 没解决什么 |
|---|---|---|---|---|
| Gao et al.（§1） | TDSC 2026【已接收】 | 论文没有给 | 日志驱动的动态贝叶斯攻击图，千台主机规模 | hacl 按观测连接闭世界处理，自述日志缺失是第一条局限；没有真值和保证（正文核实，见 §1） |
| Poolsappasit et al.；Muñoz-González et al.（经典） | TDSC 2012；TDSC 2019 / TOPS 2017【已接收】 | — | 贝叶斯攻击图上的精确和近似推断 | 图和概率参数已知；只在合成图上评估 |
| Kazeminajafabadi & Imani；Miehling et al. | Cybersecurity 2023 / IET 2024；TIFS 2018【已接收】，[DOI](https://doi.org/10.1186/s42400-023-00155-y)，[DOI](https://doi.org/10.1109/TIFS.2018.2819967) | 未找到 | 部分、不完美监测下估计入侵状态并据此防御（MMSE、POMDP） | 估计的是攻击者进展，前提是图已知；论文 A 估计的正是它们假设已知的东西 |
| Nguyen, Palani, Nicol, *An Approach to Incorporating Uncertainty in Network Security Analysis* | HoTSoS 2017【已接收】 | 未找到 | 边的存在性写成独立指示变量的布尔式 | 概率靠人工给；无覆盖保证 |
| Wang et al., *k-Zero Day Safety*（经典） | TDSC 11(1):30–44，2014【已接收】，[DOI](https://doi.org/10.1109/TDSC.2013.24) | — | 在 AND/OR 漏洞依赖图上数"攻陷资产至少要几个**互不相关**的零日漏洞"（同一软件、或缺少隔离的服务加提权，算一类），对攻击序列取最小；判定最优序列 NP 完全；给出精确的指数算法、k 固定时多项式的判定，以及依赖局部时的多项式特例（正文核实） | 只数假设的零日漏洞：连通、服务、权限都当作准确已知的输入，作者称模型是确定性的；明说不依赖任何统计模型，不从数据估计；没有实现和实验，只有 5–8 台主机的手算例子 |
| Ceylan, Darwiche, Van den Broeck, *Open-world probabilistic databases* | AIJ 2021【已接收】，[DOI](https://doi.org/10.1016/j.artint.2021.103474) | — | 缺失事实取默认区间，查询给出概率区间，是 [M(L), M(U)] 包络在概率数据库里的理论先例 | 只覆盖非递归查询（UCQ）；λ 不从数据校准 |
| Raghothaman et al., *Bingo* | PLDI 2018【已接收】，[DOI](https://doi.org/10.1145/3192366.3192417) | 【未核实】 | Datalog 推导图转贝叶斯网络，用人工反馈迭代排序 | 不确定性在推导上，不在输入事实上；无覆盖保证；PL 背景的审稿人会提它 |
| Dong et al., *VIEM*；*Vulnerability-Affected Versions Identification: How Far Are We?* | USENIX Sec 2019；ASE 2025【已接收】，[arXiv](https://arxiv.org/abs/2509.03876) | [yingdongucas/inconsistency_detection](https://github.com/yingdongucas/inconsistency_detection) | 量化漏洞元数据不准：报告级严格匹配 59.82%；受影响版本的精确区间正确率最好 55% | 只是发现，不做下游推导；可作为观测模型的参数来源 |
| NIST NVD 2026-04-15 新规 | 官方公告 | — | 只优先补全 KEV 等；2026-03-01 前的积压一律 Not Scheduled | 漏洞层的缺失由此变成制度性的非随机缺失 |
| Batfish → Minesweeper → Lightyear；Config2Spec；IAM-PolicyRefiner | NSDI 2015 / SIGCOMM 2017 / SIGCOMM 2023；NSDI 2020；OOPSLA 2024【已接收】 | [batfish/batfish](https://github.com/batfish/batfish)，[nsg-ethz/config2spec](https://github.com/nsg-ethz/config2spec) | 配置完整时的可达性；由观测和策略夹逼权限（IAM-PolicyRefiner 有唯一最小元定理） | 配置不全的情形未找到；没有统计保证 |
| CF-GNN；DAPS | NeurIPS 2023；ICML 2023【已接收】 | [snap-stanford/conformalized-gnn](https://github.com/snap-stanford/conformalized-gnn)，[soroushzargar/DAPS](https://github.com/soroushzargar/DAPS) | 图节点上的 conformal 集合 | 图给定；不涉及推导 |
| Zhao et al. CLP；Marandon | KDD 2024【已接收】，[DOI](https://doi.org/10.1145/3637528.3672061)；预印本 | [arianemarandon/linkpredconf](https://github.com/arianemarandon/linkpredconf) | 链接预测的逐边覆盖，或部分观测图上的 FDR 控制 | 逐边保证推不出推导层保证 |
| Rubin-Toles et al.；Ramalingam et al. | ICLR 2025【已接收】；预印本 | [maxrubintoles/Conformal_LM_Reasoning](https://github.com/maxrubintoles/Conformal_LM_Reasoning) | 在可推导性图或神经符号程序上传播 conformal 保证 | ICLR 那篇的保证在可靠性一侧；召回侧只有预印本，用抽象解释，有松弛；没有递归 Datalog |
| ProbLog / DeepProbLog / Scallop | 经典 / NeurIPS 2018 / PLDI 2023【已接收】 | [ML-KULeuven/problog](https://github.com/ML-KULeuven/problog)，[scallop-lang/scallop](https://github.com/scallop-lang/scallop) | 概率逻辑与神经符号推理 | 05 轮已分析过规模问题；事实独立；无频率保证 |

### 3.2 SOTA 判断

- 给定贝叶斯攻击图和参数的推断：精确推断是 Muñoz-González TDSC 2019，近似推断是 LBP（TOPS 2017）。
- 真实大规模日志驱动：Gao TDSC 2026。但它的"最强"只在规模意义上：正文没有任何准确率评估，数据私有，无法和它比精度。
- 缺失事实下逻辑查询的界：OpenPDB，只到非递归查询。
- **论文 A 的精确设定没有 SOTA**：事实部分观测、MulVAL 推导层召回侧有保证、按真实缺失机制分层。三个检索子代理的检索里都没找到，检索不穷尽。所以基线只能由组件拼成，B 笔记 §2 列了六条。

### 3.3 没解决的大问题

1. 不确定的是攻击图的结构（输入事实），不是攻击进展。所有贝叶斯攻击图和 POMDP 工作都假设图已知。
2. 缺失是非随机的，而且机制随事实类型变：
   - 漏洞层：NVD 新规；
   - 补丁级别：BScout 显示只有约 9.4% 的 Android ROM 补丁级别正确；
   - 被动观测：Bartlett 显示被动监听 12 小时只发现 19% 的服务。

   非随机缺失下没有额外假设就无法识别。NVD 的选择规则部分公开，在这类文献里少见，可以当识别的抓手【推断】。
3. 包络本身可能被破坏：L 里混入误报，U 漏掉真实可达（Hoyan 显示配置保真度问题，VIEM 发现任何来源都没列的受影响版本）。要对两侧校准，报告 L 违例率和 U 漏包率。
4. 真值稀缺，可交换单位太少。AIT 只有 8 个场景，而且漏洞层是合成的。
5. 保证经递归规则传播会失真：一个关键事实漏掉就能切断大量推导。单调最小不动点让包络区间最紧，是 A 的结构优势。

### 3.4 对论文 A：不能声称的和能占的

- **不能声称**：
  - 部分观测下的攻击图状态估计；
  - 输入事实不确定的攻击图；
  - 缺失事实下给逻辑查询结论区间；
  - Datalog 推导图上做概率推断并用反馈迭代；
  - 链接预测或图节点的 conformal；
  - "NVD / CPE 数据不准"本身作为发现。
- **能占**（B 笔记 §4.2）：
  - 从部分观测输入事实，到递归 Datalog 推导层的召回侧有限样本保证（例如 execCode 漏报率 ≤ α）；
  - 嵌套族对阈值单调、推导层无松弛；
  - 按事实类型的缺失机制和分层覆盖；
  - 对包络两侧的校准；
  - 修复集的漏切保证；
  - 有独立真值、按真实机制遮盖、多事实类型的公开基准。

## 4. 需求 4：跨拓扑泛化、仿真到真实、真实观测

### 4.1 代表工作

| 工作 | 会刊 | 代码 | 解决了什么 | 没解决什么 |
|---|---|---|---|---|
| King, Bowman, Huang, *Automated Cyber Defense with Generalizable Graph-based RL Agents*（KEEP） | 预印本，投稿 DSN，录用未核实，[arXiv](https://arxiv.org/abs/2509.16151) | [cybermonic/ACD-With-GraphRL](https://github.com/cybermonic/ACD-With-GraphRL)，[cybermonic/cage-4-submission](https://github.com/cybermonic/cage-4-submission) | 图策略对节点重编号、换拓扑稳健；CAGE 4 最好的非启发式方案 | 只在同一仿真器、同一模板内随机化；泛化的是策略，不是状态估计 |
| Symes Thompson et al., Entity-based RL；Dudman & Bull, TERLA；Nyberg & Johnson, MPNN | AutonomousCyber@CCS 2024；CAMLIS 2025；IEEE CSR 2024【已接收】 | 未找到 | 实体分解或消息传递让策略换网络规模也能用 | 抽象仿真器，观测不经过任何检测管线（magic observation） |
| Kiely et al., CAGE 4 | AAAI-25【已接收】，[DOI](https://doi.org/10.1609/aaai.v39i28.35158) | [cage-challenge/cage-challenge-4](https://github.com/cage-challenge/cage-challenge-4) | 每次 reset 重新随机生成主机数、服务、IP 和起点 | 9 个区和区间 NACL 固定，是模板内随机化（C 笔记读源码核实） |
| Nyberg et al., *A Cyber Range Evaluation of Inductive Autonomous Network Incident Response Agents* | 预印本 2026，[arXiv](https://arxiv.org/abs/2609.16541) | 作者在 KTH 数据仓库发布 | 唯一一个"仿真训练 → 真实靶场 + 真实告警管线"的防守方实验：不加噪声训练的策略比启发式还差，训练时加 1% 误报 / 漏报就成了最好的自动防守者 | 告警到状态的映射是人工写的；单一网络；不可复现 |
| Hicks et al., *Building Better Environments for Autonomous Cyber Defence* | 预印本 2026，[arXiv](https://arxiv.org/abs/2604.08805) | — | 把仿真到真实的差距拆成 virtualisation gap 和 modelling gap，反对 magic observation | 是指南，不是方法 |
| Bilot et al., *Sometimes Simpler is Better*；Guerra et al.；Liu et al. | USENIX Sec 2025；NDSS 2027；S&P 2025【已接收】 | [ubc-provenance/PIDSMaker](https://github.com/ubc-provenance/PIDSMaker) | 证明溯源图 IDS 的 SOTA 在统一协议下大面积失效：简单网络在 5/7 个 DARPA 数据集上追平；可执行文件白名单能匹配或超过学习型基线 | 是评估陷阱的证据，正好给 A 的评估协议当依据 |
| Larroche, *On fair and realistic performance evaluations for graph-based lateral movement detectors* | ANUBIS '26【已接收·workshop】，[arXiv](https://arxiv.org/abs/2607.29390) | 【未核实】 | 在 LANL 上统一预处理和标注后，Euler/Argus 的 AP 从 5.23/32.27 降到 0.02/0.09 | 说明 LANL 不能当攻击真值 |
| Nadeem et al., SAGE；Landauer et al., AIT-ADS | TDSC 2022；CSET 2024【已接收】 | [tudelft-cda-lab/SAGE](https://github.com/tudelft-cda-lab/SAGE)，[ait-aecid/alert-data-set](https://github.com/ait-aecid/alert-data-set) | 从告警序列学出攻击图，已用在 AIT 数据上 | 只表示观测到的路径；没有事实级真值 |
| Saha（经典）；ThreatWeaver | CCS 2008；C&S 2026【已接收】 | [GchlDev/ThreatWeaver](https://github.com/GchlDev/ThreatWeaver) | 增量逻辑攻击图（ThreatWeaver 只插入，单条更新不到 0.1 s） | 都假设事实已知；ThreatWeaver 闭世界、不撤回，等价性没有证明（正文核实，见 §1） |
| Tibshirani et al.；Gibbs & Candès（ACI）；Barber et al.（nexCP）；Zargarbashi & Bojchevski | NeurIPS 2019；NeurIPS 2021；AoS 2023；ICLR 2024【已接收】 | [jase-clarkson/graph_cp](https://github.com/jase-clarkson/graph_cp) 等 | 协变量漂移、在线漂移、非可交换、归纳图上的 conformal | 没有用到攻击图或任何派生安全状态上；安全领域只有 malware 漂移检测（Transcend、TRANSCENDENT） |
| AIT-LDS v2；CAM-LDS | TDSC 2023【已接收】；预印本 2026，[arXiv](https://arxiv.org/abs/2603.04186) | [ait-testbed/attackbed](https://github.com/ait-testbed/attackbed) | 带配置的日志数据集 | AIT 8 个场景同一模板；CAM-LDS 没有良性活动，也没有防火墙前后快照（§4.4） |

### 4.2 SOTA 判断

- 防守策略对未见拓扑的零样本泛化：KEEP 最强，但它是预印本；已接收工作里证据最强的是 TERLA 和 Nyberg & Johnson。
- 带真实告警管线的仿真到真实：只有 Nyberg 2026 一项。
- 溯源图 IDS：没有稳定的 SOTA，应引用评估框架（PIDSMaker），不要引用某个检测器。
- **跨数据源、带事实级真值的攻击图状态估计：在已检索范围内无人占据。**

### 4.3 没解决的大问题

1. **缺少有独立安全状态真值、又跨数据源的基准。** 现有数据各缺一块：
   - LANL、DARPA TC 有日志，但没有配置真值；
   - AIT 有配置，但只有一个模板，漏洞层是合成的；
   - CAM-LDS 没有良性活动；
   - CybORG 有完整真值，但观测是抽象生成的。
2. **观测模型失配是仿真到真实的主误差源。** 告警到状态的映射依站点而定，而且是人工写的。
3. **泛化证据都停在模板内随机化。** 跨环境的迁移几乎空白，因为不同环境之间没有公共的状态表示。【推断】MulVAL 原始事实恰好可以当这个公共中间表示，这是 A 在需求 4 上最有力的论点。
4. **派生安全状态在漂移下没有保证。** 网络级可交换单位极少；消息传递会破坏可交换性。
5. **不确定状态的增量维护，以及陈旧度对决策的影响，没人量过。**

### 4.4 两点核实（C 笔记读源码或采集脚本，没有运行或开包）

- **CAGE 4**：
  - **重新随机化**：每次 reset 都重新生成子网 CIDR、各区主机数（用户主机 3–10，服务器 1–6）、IP、发行版、附加服务和起点。9 个区和区间 NACL 固定。
  - **真值接口**：`get_agent_state('True')`、`get_true_state`、`TrueStateTableWrapper` 能取到接口、进程与端口、会话、用户、NACL 和连通图。
  - **蓝方初始观测**：不含进程和服务。
  - **漏洞维度**：生成器里"脆弱变体"的分支永远不触发，所以 vulExists 要由"服务类型 + 仿真器动作前置条件"确定性派生，或者声明为已知输入，不能当可学习的维度。
- **CAM-LDS**：
  - **没有防火墙前后快照**：数据集没有作为特性提供的防火墙规则前后快照。
  - **运行后的配置**：采集脚本在运行后收集防火墙主机的 `/etc`，所以每个 run 很可能只有一份运行后的配置。
  - **运行前的策略**：可以从测试床的 Ansible/Packer 代码重建。
  - **场景 4 的规模**：只运行了 1 次，撑不起"真值动态"的论点。

### 4.5 对论文 A：不能声称的和能占的

- **不能声称**：
  - 图模型对未见拓扑零样本泛化；
  - POMDP 或信念状态处理部分观测下的防守（BF-PPO CNSM 2025，以及 AIJ 2026 的 posterior-conditioned MARL）；
  - conformal 用于安全中的漂移；
  - 仿真到真实的防守评估；
  - 指出数据集或评估有缺陷。
- **能占**（C 笔记 §4.2）：
  - 以 MulVAL 原始事实为公共中间表示、每个来源都有独立真值的跨数据源基准；
  - 派生安全状态的"保证随漂移有序退化"，分四层：包络在任何漂移下都成立 → 族内 conformal → 跨族用 nexCP 给上界 → 越界时回退到包络；
  - 不确定状态的增量维护；
  - 把"防守方能看到什么"写成一张可复现的观测契约审计表。
- **措辞修正**：CAGE 4 只能称为"模板内随机化 + 真值动态"，不能称为"跨拓扑"。真正的跨拓扑只有留出的合成族（前提是生成器结构不同）和 CAM-LDS。

## 5. 需求 2、3（可选方向）

### 5.1 需求 2：防守方验证与检测覆盖

| 工作 | 会刊 | 代码 | 解决了什么 | 没解决什么 |
|---|---|---|---|---|
| Virkud et al., *How does Endpoint Detection use the MITRE ATT&CK Framework?* | USENIX Sec 2024【已接收】，[链接](https://www.usenix.org/conference/usenixsecurity24/presentation/virkud) | [avirkud/endpoint-detection-mitreattack](https://github.com/avirkud/endpoint-detection-mitreattack) | 否定"ATT&CK 技术覆盖率"作为度量：三家商用规则集覆盖 48–55%，只留高风险规则后降到 25–26% | 只到技术级，没有路径或组合语义；不运行检测 |
| MITRE CTID, Summiting the Pyramid 2026 / Detection Coverage Calculator | 业界文档（非同行评审） | [center-for-threat-informed-defense/summiting-the-pyramid](https://github.com/center-for-threat-informed-defense/summiting-the-pyramid) | 用"实现覆盖 + 鲁棒性 + 精度"代替打标签式覆盖 | 技术级；业界抢先的风险最高 |
| Agiollo, Bonomi, Kuipers 等, *SoK: Harmonizing Attack Graphs and Intrusion Detection Systems* | 预印本 2026，[arXiv](https://arxiv.org/abs/2603.08295) | — | 系统梳理攻击图与 IDS 的结合，提出闭环 lifecycle | 原文写明这类工作"通常假设攻击图完整且可靠"；不讨论传感器放置 |
| Zhang et al., DNA；APKeep；Guo et al., Flash | NSDI 2022；NSDI 2020；SIGCOMM 2022【已接收】 | [XJTU-NetVerify/dna](https://github.com/XJTU-NetVerify/dna)，[XJTU-NetVerify/apkeep](https://github.com/XJTU-NetVerify/apkeep)，[snlab/flash](https://github.com/snlab/flash) | 配置变更后几秒内（或实时）给出可达性差异 | 只证明到分组可达，不涉及漏洞和权限的多步推导 |
| Brown et al., *Lessons from the evolution of the Batfish configuration analysis tool* | SIGCOMM 2023【已接收】，[DOI](https://doi.org/10.1145/3603269.3604866) | [batfish/batfish](https://github.com/batfish/batfish) | 生产级配置验证，支持变更前后的差分可达性 | 主机层输入要另外提供；同上 |
| SPEAR | 预印本 2025，[arXiv](https://arxiv.org/abs/2506.01227) | 未找到 | 统一连通性与攻击路径，支持不完整信息和 what-if | 是求解策略，不是给证书；投稿前必须读全文对比 |

- **能占**：
  - 事实不全时，证明"修复后目标已不可达"：t ∉ M(U\Δ(R))；
  - 把 Batfish 或 DNA 的差分可达性当作 hacl 的事实来源，用来收紧包络；
  - AND/OR 逻辑图上的路径级检测覆盖，区分"有日志"和"有告警"两层；
  - 用告警收紧"已证明 / 待验证"两层，并明确承认"没看到不等于没发生"。
- **评估上的独特卖点**：合成族按构造给出负例真值，这是现有验证评估普遍缺的。
- **检索局限**：E 子代理的网页检索配额中途用完，"空白"判断还差最后一轮会刊目录补查。

### 5.2 需求 3：自适应对手下的稳健防御

| 工作 | 会刊 | 代码 | 解决了什么 | 没解决什么 |
|---|---|---|---|---|
| McFadden et al., *SoK: The Pitfalls of DRL for Cybersecurity* | USENIX Sec 2026【已接收】，[arXiv](https://arxiv.org/abs/2602.08690) | [alan-turing-institute/DRL4Sec-Pitfalls](https://github.com/alan-turing-institute/DRL4Sec-Pitfalls) | 66 篇论文中 34.9% 没处理非平稳性、19.7% 只处理了一部分；用 B-line 训练的蓝方换 Meander 后得分从 −19.0 跌到 −104.1 | 只诊断，不给稳健方法 |
| Trident | 预印本，ICLR 2027 在审，[arXiv](https://arxiv.org/abs/2608.04317) | [BiasLabProjects/Trident](https://github.com/BiasLabProjects/Trident) | 自适应红方让四个 CAGE 4 防守者平均退化 628%（v2 正文；摘要页写 522%） | 只有 3 次运行；只给单边最佳反应 |
| Palmer et al., *An Empirical Game-Theoretic Analysis of Autonomous Cyber-Defence Agents* | 预印本 2025，[arXiv](https://arxiv.org/abs/2501.19206) | 未找到 | 唯一在 CAGE 2/4 上做 double oracle 和可利用度评估的工作 | 可利用度只是下界；每轮成本约一天 |
| Rice et al., *What a CAGE 4 Score Measures* | 预印本 2026-11，[arXiv](https://arxiv.org/abs/2611.14068) | [jrice-ai/cage](https://github.com/jrice-ai/cage) | CAGE 4 会静默丢弃"上一个动作仍在执行"的 agent 的新动作；控制后，诱饵防守者的劣势从 243.6 分缩到 40.7 分 | 只审计了一个规则防守者 |
| Hammar & Stadler, *Learning Near-Optimal Intrusion Responses Against Dynamic Attackers* | TNSM 2024【已接收】，[DOI](https://doi.org/10.1109/TNSM.2023.3293413) | [Kim-Hammar/gym-optimal-intrusion-response](https://github.com/Kim-Hammar/gym-optimal-intrusion-response) | 自博弈 + 近似可利用度，并在仿真加真实环境中验证 | 停止博弈结构，动作空间小 |
| Kulkarni & Fu，及后续 GameSec 2023 | IJCAI 2020【已接收】，[链接](https://www.ijcai.org/proceedings/2020/31) | 同组 [abhibp1993/decoy-allocation-problem](https://github.com/abhibp1993/decoy-allocation-problem) | 带误感知的可达博弈中精确综合欺骗策略 | 规模小；对手不学习 |
| Ayzenshteyn et al., CHeaT | USENIX Sec 2025【已接收】，[链接](https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn) | Zenodo 发布 | 欺骗防御面对 8 种"了解防御"的 AI 对手变体仍然有效 | 与 Rouxii（预印本，蜜罐识别率从 19% 升到 97%）结论相反 |
| Beltrán-López et al., DBSHG；HT-DRL | TDSC 2026（两篇）【已接收】，[DOI](https://doi.org/10.1109/TDSC.2026.3751182)，[DOI](https://doi.org/10.1109/TDSC.2026.3699507) | 未找到 | 超博弈 + 攻击者贝叶斯信念更新 + 测试床，攻击者驻留时间从 3 步延长到 32 步；超博弈 + DRL | 单次交战；攻击者不学习 |

- **对论文 B**：
  - "超博弈 + 学习或信念更新 + 测试床"已被两篇 TDSC 2026 占据，B 不能声称首个。
  - 能占的组合（D 笔记 §4.2）：
    - 按红方感知层级分档（不知道有诱饵 / 知道有诱饵 / 全知 oracle）测欺骗价值；
    - 给出"面向知情最佳反应的可利用度"；
    - 把防守方误感知纳入欺骗价值，这一点需要 A 的误差包络作自变量，正好把 A 和 B 连起来。
  - CAGE 4 上测欺骗价值，必须先控制 Rice et al. 发现的动作丢弃问题。
- **对论文 A 的扩展**：
  - 在逻辑攻击图上，"攻击图语义所刻画的攻击者"的最佳反应可以用可达性或规划精确计算，所以 double oracle 的可利用度是**精确值**，而不是下界。这绕开了 CAGE 上训练 RL oracle 的成本。
  - 空白是：修复决策同时对自适应攻击者和攻击图误差包络稳健。
  - 最大威胁是 Goel ESORICS 2024 的共同进化（完整已知的 AD 图）。

## 6. 论文怎样组织（问题 2）

### 6.1 三种组织方式

| 方式 | 写法 | 优点 | 缺点 | 与当前进度 |
|---|---|---|---|---|
| **横向**：1、4、7 各提一个问题和一个创新点，合成一篇 | 例如：一个缺失感知的事实估计器（7）+ 一个稳健修复算法（1）+ 一个泛化模块（4） | 覆盖面广，看起来"系统" | 三个点互相不依赖，审稿人读成拼盘；1、4 的"事实已知 / 策略层"已饱和，单点会被 AD 组和 ACO 组分别驳回；要做三套 SOTA 对比；AAAI 基本不收 | 差：需求 4 的单点需要多源真值，这块现在是零进度 |
| **纵向**：只立需求 7 一个核心问题，展开多个子问题和创新点；1、4 作为落点和评估维度 | 见 §6.3 | 贡献咬合，删掉任何一个点，其他点都会失去意义；空白清楚（§3.4）；相关工作压力集中在一处，可以正面回应 Gao 组 | 需要写出理论（穿透、退化）；比横向更依赖 X1 止损判据过关 | **好**：已有资产直接对应核心问题 |
| **多篇**：每个方向一篇，并行推进 | 1 一篇（复杂度 + 算法）、7 一篇、4 一篇（基准）、2、3 各一篇 | 论文数量多 | 1 的不确定性来源就是 7 的后验，单独写 1 只能用手设概率，而这已被 Almohri 2016 做过；4 的基准需要 7 的任务定义；各篇共用的基础设施现在都没有 | 差：现在并行，五篇会同时卡在合成族和 CAGE 4 上 |

判断标准【推断】：一个创新点如果去掉核心对象（不完整事实下的包络与后验）仍然成立，它就属于另一篇论文。按这个标准：
- 需求 1 的"保证穿透到修复"、需求 4 的"保证有序退化"都离不开核心对象，应该留在 A。
- "MulVAL 规则集复杂度地图"本身不依赖核心对象，可以放进 A 作为辅助结果，也可以给期刊扩展。
- 需求 2 的"修复后认证"是包络的下游用法，适合期刊扩展。
- 需求 3 的稳健修复要再加一层博弈，适合单独成文或作扩展。

### 6.2 当前实验进度（2026-11-14 本地盘点）

| 资产 | 状态 | 服务于 |
|---|---|---|
| AIT russellmitchell 事实层管线：CNS 数据库（192 个 30 分钟窗口）、拓扑分区、证据补全（账户 30、服务 120、文件权限 4）、冻结的 10% 漏洞配置 | 完成，覆盖诊断已通过 | 需求 7 的观测模型和 hacl / 服务 / 账户三类事实的真值 |
| MulVAL 在 AIT 拓扑分区上的图（约 40 万节点，漏洞维度约等于 M(U_vul)） | 完成 | 包络上端 M(U)；X1 的输入 |
| ThreatWeaver 的 AIT 复现与 S1 三阶段增量（增量与它自己的冷启动重算逐项一致；还没和 MulVAL 逐边比） | 完成 | 基线；增量维护部分的对照 |
| CybORG CAGE 2 观测实验脚本（B_line + 不行动的蓝方，30 轮） | 完成 | 论文 B 和 CAGE 真值转换器的起点 |
| LANL 原始数据（11 GB：auth、dns、flows、proc、redteam） | 已下载，未处理 | 只能当观测侧的真实性测试（例如被动流量的 hacl 不完整），不能当事实真值或攻击真值（Larroche 2026） |
| AIT 其余 7 个场景 | 未下载 | 留一场景、同族未见实例 |
| 合成族生成器、遮盖协议、标签与划分 | 未开始 | 可交换校准单位（conformal 的前提） |
| 学习模型（`LGNN-I/` 为空）、conformal、MaxSAT 求解 | 未开始 | 需求 7、1 |
| CAGE 4、CAM-LDS | 未获取 | 需求 4 的第 3、4 级 |

结论：已经做完的几乎都是需求 7 的输入侧，加上 M(U) 和基线。需求 4 需要的东西全部没开始，需求 1 只差求解器。这个分布支持纵向组织。

### 6.3 建议的论文 A：一个核心问题，三个创新点

**核心问题**：输入事实部分观测、缺失非随机时，怎样给 MulVAL 推导层的结论和由此得出的修复决策提供对真值有效的保证。

| 创新点 | 内容 | 需求 | 和最近邻的区别 | 需要的实验与已有资产 |
|---|---|---|---|---|
| C1 缺失感知的事实层与双侧校准包络 | 按事实类型建模缺失机制：hacl 是正例-未标注，服务是主动 / 被动两个通道，漏洞是 NVD 的非随机缺失，账户按日志覆盖缺口；构造 L、U，并校准 L 违例率和 U 漏包率 | 7 | Gao TDSC 把观测到的连接当作 hacl、没观测到的当作不存在，并自述日志缺失是第一条局限；Nguyen 2017 的概率靠人工；OpenPDB 的 λ 不从数据来 | AIT 管线直接可用（hacl / 服务 / 账户）；漏洞层按已知输入处理并写进数据卡；合成族提供可交换单位 |
| C2 保证穿过递归推导、穿透到修复 | 单调最小不动点下嵌套族对阈值单调，推导层召回侧保证没有松弛；修复集在真值上以 ≥ 1−α 的概率切断目标（对漏切率做 CRC）；附 MulVAL 规则集复杂度地图 | 7 → 1 | Ramalingam（预印本）用抽象解释，有松弛；Guo AAAI 2024 的不确定性在动作可行性上；INFOCOM 2024 只优化快照平均；Gao TDSC 的修复排序是三个单漏洞的风险曲线比较，在 OR 化的图上做 | 在 M(L)、M(U)、M(F\*) 上跑 MaxSAT；基线加"后验样本 SAA"（即 INFOCOM 2024 式）、spiral、EPSS 排序 |
| C3 漂移下有序退化与跨来源协议 | 包络在任何漂移下都成立 → 族内 conformal → 跨族用 nexCP 给覆盖缺口上界 → 越界时回退到包络；"留一来源"协议加观测契约审计表 | 7 → 4 | ACO 泛化的是策略回报，而且在模板内；安全领域的 conformal 只用于 malware 漂移检测 | 第 1、2 级（AIT 留一、留出合成族）先做；第 3、4 级（CAM-LDS、CAGE 4）在 2027-02 前补上，没补上时只报前两级 |

写法上的两个版本（工作内容相同，主问题的位置不同）：
- **投 TDSC/TIFS（默认）**：主问题写成需求 7，修复作为决策穿透的落点。
- **投 AAAI-28（条件，2027-06 底决定）**：主问题写成"不确定事实下 AND/OR 图上的稳健修复"，以复杂度地图加带保证的算法为主贡献，需求 7 退为输入模型。这和 04、05 轮的 AAAI 条件一致。

### 6.4 需求 2、3 放哪

- **需求 2 → A 的期刊扩展**（A 走会议时），或 A 之后的独立论文（A 直接走期刊时）：
  - 内容：修复后认证，加上 Batfish / DNA 作为 hacl 的事实来源；
  - 指标：确认延迟、误确认率、复测成本；
  - 路径级检测覆盖和联合预算，放到再下一版。
  - 这是 05 轮已定的安排，本轮的检索结果没有改变它。
- **需求 3**：
  - 欺骗方向留在论文 B，按感知层级重写 B 的主结果。
  - "对包络和自适应攻击者都稳健的修复，用精确最佳反应求可利用度"可以做 A 的第二个扩展，但优先级低于需求 2，因为它要多一层博弈，而且 Goel 组在 AD 图上已有共同进化的工作。

### 6.5 不建议的做法

- 每个方向各提一个点，拼成一篇。
- 现在就开多篇并行。
- 把"日志驱动的动态 MulVAL + 修复排序"当卖点（Gao 组已发）。
- 把"跨拓扑泛化"写成 CAGE 4 上的结论（CAGE 4 是模板内随机化）。
- 把 LANL 当攻击真值。
- 标题里用 "attack graph state estimation"。

### 6.6 按当前进度，接下来 8 周的顺序

这和 README 路线图里的 Stage 0、X1 节点一致，只是把需求 4 的部分往后排。

1. **第 1–2 周**：在 AIT russellmitchell 上固定 hacl / 服务 / 账户三类事实的 L、U 构造和遮盖协议，跑 M(L)、M(U)。同时下载其余 7 个场景。
2. **第 2–4 周**：写合成族生成器（直接生成 MulVAL 输入层并自带 F\*，至少两个结构不同的族），用来提供可交换的网络级校准单位。
3. **第 3–5 周**：做 X1 包络松紧，用 MaxSAT（RC2）在 M(L)、M(U)、M(F\*) 上分别求最优修复。这是止损判据：不过的话，C2 的决策部分收缩，A 改为"带保证的状态估计 + 包络认证 + 基准"。
4. **第 5–8 周**：先上逻辑回归或 GBDT 打分的事实层基线，再上 GNN；以网络快照为单位做 split conformal，报告 execCode 的漏报率和待验证层的大小。
5. **之后**：CAGE 4 真值转换器（vulExists 按 §4.4 处理）和 CAM-LDS 测试，赶在 2027-02 前进入第 3、4 级。

## 7. 核实记录

主会话本轮亲自核对的：
- **8 个 DOI**：用 Crossref 公共接口核对了题目、会刊、年份、作者和卷期：
  - Gao TDSC：23(2)，2026-03 出版；
  - Gao C&S：169，2026；
  - DBSHG：TDSC 2026；
  - Guo AAAI 2024、Guo AAAI 2023；
  - Ngo INFOCOM 2024；
  - Zhang IJCAI 2024；
  - Ngo IJCAI 2025。
- **Gao TDSC 摘要**：初稿用 Semantic Scholar 取到摘要。
- **四篇全文（2026-11-14 晚，用户下载）**：
  - Gao TDSC：主会话通读，图片格式的表 I、V、VII 也逐张看过。§1 的描述以正文为准。
  - ThreatWeaver、k-Zero Day Safety、Zhang CN 2025：由三个子代理通读。主会话在全文里抽查了关键数字和原句，抽查项写在 F 笔记各节末尾。
  - 两个代码链接：GchlDev/ThreatWeaver 返回 200；Zhang 论文给的 github.com/hualuio/hualuo 仓库和用户都返回 404。
- **9 个 arXiv 编号**：用 arXiv 接口核对了题目和日期：
  - Palmer 2501.19206；
  - KTH 2609.16541；
  - CAM-LDS 2603.04186；
  - KEEP 2509.16151；
  - SoK 2602.08690，备注写明 "Accepted at USENIX Security 2026"；
  - Trident 2608.04317；
  - Rice 2611.14068，2026-11-10 提交；
  - SPEAR 2506.01227；
  - AG–IDS SoK 2603.08295。
- **38 个 GitHub 仓库**：页面全部返回 200，即本报告表格里列出的全部仓库，以及笔记里引用的其他工具仓库。

只来自子代理、主会话没有复核的：各论文的具体数字（如 628%、59.82%、55%、243.6 → 40.7）、CAGE 4 源码细节、CAM-LDS 采集脚本细节。出处见各笔记的"核实记录"一节。740 倍已在 ThreatWeaver 全文里核对，含义见 §1。

## 8. 对前几轮的修正

- **TDSC 那篇必读论文**：05 轮只记了 DOI。现已确认是 Gao, Qiu 等，与 ThreatWeaver 同组，TDSC 23(2):4009–4026，2026（2025-12 在线）。正文已读，要点见 §1。
- **ThreatWeaver 的论文**（正文已读）：
  - 确认为 C&S 169:104982，2026。论文 p.2 给出了 GchlDev/ThreatWeaver，"仓库就是这篇论文的代码"不再是推断。
  - 01 轮转述的"精确增量、快 740 倍、覆盖 MulVAL 全部推理结果"要按正文改口径：
    - "精确"是我们的措辞，论文没有证明等价；
    - 740 倍是单条事实更新对 MulVAL 完整重算（摘要写的就是更新），完整生成时 ThreatWeaver 更慢（2450 s 对 74.33 s）；
    - "100% 覆盖"出自引言，正文真实数据上是对 MulVAL 节点的单向覆盖 85%，去掉含特殊字符的条目后才称 100%。
- **k-Zero Day Safety**（正文已读）：05 轮笔记写的"分析计算难度、给出启发式（据摘要）"不准确。
  - 实际结果：求最优攻击序列 NP 完全；三个算法都是精确的，分别是指数时间的反向展开、k 固定时多项式时间的判定、依赖局部时的多项式特例；都没有近似保证。
  - 度量数的是"互不相关"的零日。
  - "Γ 预算不确定集"的类比要加限定，见 §2.4。
- **Zhang et al., Computer Networks 2025**：01 轮记为"摘要无法获取"。全文已读，是流量异常检测，不是竞争者（§1）。
- **KEEP**：投稿 DSN，录用未核实。04 轮写的"DSN 2026"不对。
- **CAGE 4**：
  - 是模板内随机化，05 轮"每个 episode 是否重新随机化拓扑"这一未核实项已关闭；
  - 真值接口能导出主机、服务、NACL 和连通图；
  - vulExists 不能当可学习维度。
- **CAM-LDS**：没有防火墙前后快照，05 轮的未核实项关闭（结论依据采集脚本推断）。
- **"攻击图状态估计"这个说法**：已被 Imani 组和 Miehling 等用于入侵进展估计，论文 A 的标题要改。
- **超博弈欺骗**：两篇 TDSC 2026（DBSHG、HT-DRL）已占"超博弈 + 学习或信念更新"，论文 B 的定位要改成按感知层级分档。
- **CAGE 4 审计**：04 轮引用的"忙碌标志、88.9% 方差"出自 Rice et al.（arXiv 2611.14068，2026-11-10）。

## 9. 仍未核实

- ThreatWeaver 和 MulVAL 在同一批 AIT 事实上的逐边对比还没做。论文只报告了单向节点覆盖，本项目 S1 只比较了 ThreatWeaver 自己的增量和冷启动重算。
- SPEAR 的全文，以及它和需求 2 空白的重叠程度。
- 五份笔记都有部分检索因网页检索配额用完而没做完：
  - 2025–2026 年图上 conformal 的新工作；
  - 运筹学期刊上的攻击图随机拦截和 ASP 加固；
  - PSRO 新工作，以及 GameSec / AAMAS 2026 的全量列表；
  - 传感器放置的会刊目录补查。

  "无人占据"的判断都应读作"在已检索范围内未见"。
- CAM-LDS 的判断只依据采集脚本，没有开包。确认要下载约 200 MB 的场景 4 数据，需要用户同意。
- CAGE 4 的 vulExists 结论只读了源码，没有运行验证。
- §6.3 的创新点 C2、C3 里的命题都是推断，需要证明。X1 的阈值需要预注册。
