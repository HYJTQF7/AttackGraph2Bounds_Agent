# 让增量攻击图充当超博弈的感知层

上一份调研的结论是，“学习生成MulVAL攻击图”单独拿出来偏薄。在这个前提下，最值得做、又相对不拥挤的方向，是把增量逻辑攻击图从“产出物”改造成“各方感知博弈的生成器”。具体做法是用同一个增量引擎分别处理三路数据：仿真器内部真值、蓝方遥测、红方自身观测，由此构建真实博弈G\*、防守方感知G_D(t)和攻击方感知G_A(t)，然后在CybORG CAGE 2里研究针对学习型（RL或LLM）**模拟攻击者**的超博弈欺骗防御。这个组合在已检索范围内没有已接收先例，但每个部件都有：图上超博弈见IJCAI 2020、IEEE L-CSS和GameSec 2020/2023，攻击图博弈见IJCAI 2015，CybORG自带诱饵动作。

“让攻击图给攻击者提供global context”本身并不违背超博弈，只要满足两个条件之一：这张图是攻击者从自己观测拼出的全局图；或者全局拓扑是对的，但诱饵标签被攻击者误判。它会失效的情形是，交给攻击者的是防守方算出的图或真值图，里面恰好包含被欺骗的那一维（例如哪些是诱饵），而且这一点是共同知识。这时超博弈退化为level-0，也就是一个普通博弈。所以全知攻击者应当当作oracle基线来用：它和误感知攻击者之间的防守效用差，就是可测量的“欺骗价值”。

反过来，全知攻击者配上滞后的蓝方遥测图仍然构成超博弈，只是误感知的一方换成了防守者。这样，增量更新的质量本身就成了博弈里的一个变量。

论文组织上建议拆成两篇，按顺序发：
- **第一篇**以精确增量引擎为基础设施，做超博弈agent。首选AAAI-28（CCF-A，按惯例约2027年7月下旬截稿）；IJCAI 2027（CCF-B，2027-01-11截稿）可以提前试一次。
- **第二篇**把学习目标从“复现MulVAL”改为“推断对手感知的攻击图”，用第一篇的下游博弈效用回答“为什么要学”。首选ICLR 2028或NeurIPS 2027。
- 最后用TIFS或TDSC（CCF-A）期刊收束。

全文把攻击者agent严格限定为在仿真器和靶场中评估、训练防御用的模拟对手，不涉及任何真实系统的攻击操作。

## 进攻基准已经饱和，空位在攻击图之上的决策与推断

### 应当避开的四类拥挤方向

**第一类是进攻能力基准，这是最拥挤的方向。** 2025–2026年已有大量已接收论文，此外还有CyberArena、AgentCyberRange、CyberFactory、CAIBench等一长串2026年预印本（[CyberArena](https://arxiv.org/html/2610.19005)；[AgentCyberRange](https://arxiv.org/pdf/2606.14295)）。已接收的包括：
- Cybench：ICLR 2025 Oral（[OpenReview](https://openreview.net/forum?id=tc90LV0yRL)）。
- CVE-Bench：ICML 2025 spotlight（[OpenReview](https://openreview.net/forum?id=3pk0p4NGmQ)）。
- BountyBench：NeurIPS 2025 Datasets and Benchmarks Track（[OpenReview](https://openreview.net/forum?id=pIsP4lMlFd)）。
- CyberGym：ICLR 2026，覆盖188个项目的1,507个真实漏洞，最好的组合成功率约20%（[ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2026/hash/c876a2935a90aff21874e14c07dc3e33-Abstract-Conference.html)）。

**第二类是通用SOC agent基准，同样拥挤。** 仅2026年就至少出了3个。其中ALERT-BENCH在1,247条告警上发现，每个基线都至少漏掉40.4%的攻击相关告警（[arXiv 2610.10608](https://arxiv.org/abs/2610.10608v1)）。

**第三类是新的GNN溯源入侵检测架构，已经被顶会反思过。** USENIX Security 2025同时接收了ORTHRUS（[USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/jiang-baoxiang)）和“Sometimes Simpler is Better”。后者发现一个简单网络在7个DARPA数据集中的5个上就达到最优（[UBC SPG](https://spg.cs.ubc.ca/publication/2025-usenixsec-2/)）。

**第四类是LLM从CTI抽取知识图谱，主要落在中低档期刊。** 例如AttacKG+（Computers & Security 2025，[SMU InK](https://ink.library.smu.edu.sg/sis_research/10929/)）。

对这位研究者来说，这四类都只适合当评估基底，不宜作为头条贡献。

### 留下的空位都把攻击图当作决策和推断的世界模型

**空位一：超博弈与学习的结合。** 2025–2026年的超博弈综述梳理了49项研究，结论是应用普遍简化了理论，agent之间的感知错位尚未被研究，也还没有形式化的超博弈语言和agent仿真平台（[arXiv 2507.19593](https://arxiv.org/abs/2507.19593)）。超博弈加学习的网络安全工作几乎都发在期刊上：IEEE TNSM 2023（[DOI](https://doi.org/10.1109/tnsm.2023.3240366)）、IEEE TSC 2025（[DOI](https://doi.org/10.1109/tsc.2025.3562355)）、IEEE TDSC 2026的HT-DRL（[DOI](https://doi.org/10.1109/tdsc.2026.3699507)）。NeurIPS、ICML、ICLR上一篇也没找到。

**空位二：攻击图与入侵检测的闭环。** 2026年的一篇SoK回顾了73项工作，发现攻击图大多只用于过滤误报这类单一任务，没有一个框架把IDS和攻击图当作一个系统来设计。它提出的闭环是：检测结果修正攻击图，修正后的图反过来改进检测（[arXiv 2603.08295](https://arxiv.org/abs/2603.08295)）。这个闭环与研究者现有的增量MulVAL流程几乎完全对齐。DARPA CASTLE专门设了“枚举潜在攻击路径”技术方向，说明有项目层面的需求（[DARPA](https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments)）。

**空位三：能跨拓扑泛化的蓝方agent。** 这个问题已被公认，但还没有人在顶会上拿下。CAGE 4同时发表于AAAI 2025和AI Magazine 2025（[AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/35158)；[Wiley](https://onlinelibrary.wiley.com/doi/full/10.1002/aaai.70021)）。已发表的泛化工作只到CAMLIS和DSN：
- TERLA（CAMLIS 2025，[PMLR](https://proceedings.mlr.press/v299/dudman25a.html)）。
- King等人的图RL防御者：ICLR 2026被desk reject后发表于DSN 2026（[OpenReview存档记录](https://openreview.net/forum?id=EZW5ASdljr)；[arXiv](https://arxiv.org/abs/2509.16151)）。

这些工作的状态表示都是**主机拓扑图**，不是**攻击图**。把MulVAL图转成RL状态的工作只有Le等人一篇，发表在AutonomousCyber@CCS 2024，而且图是静态的、精确给定的（[OpenReview dblp记录](https://openreview.net/forum?id=d7gnO6rvsk)）。

下表综合了拥挤度、动量和资产契合度，拥挤度依据已检索命中情况作出定性判断。

| 排序 | 方向 | 拥挤度 | 与现有资产的契合 | 主投会议 |
|---|---|---|---|---|
| 1 | 增量逻辑攻击图上的超博弈欺骗，对手为学习型或LLM模拟攻击者 | 顶会空白 | 极高：增量MulVAL加CybORG诱饵动作加超博弈兴趣 | AAAI / IJCAI / AAMAS；TIFS / TDSC |
| 2 | 以攻击图为结构先验、能零样本跨拓扑泛化的蓝方agent | 中等 | 极高：CAGE 2、GNN、MulVAL | AAAI / AAMAS；ICLR / NeurIPS（需强泛化故事） |
| 3 | 增量更新的攻击图–IDS闭环 | 顶会空白 | 极高：增量MulVAL、AIT-LDS、ThreatWeaver基线 | TDSC / TIFS；CCS / NDSS / ACSAC |
| 4 | 可验证的神经符号攻击链重建：LLM提假设，MulVAL规则做验证器 | LLM调查中等，逻辑验证空白 | 高：AIT-LDS有阶段级标签 | USENIX / CCS / NDSS；NDSS PRISM workshop |
| 5 | 面向防守方的AI攻击agent评估：攻击图覆盖率、信念与真值一致性、CybORG到MulVAL的逐时间步基准 | 进攻侧拥挤，防守侧空白 | 中高 | NeurIPS E&D；SaTML / AISec |
| 避开 | 新GNN溯源检测架构、CTI转知识图、通用进攻或SOC基准、ML做网络配置验证 | 拥挤或偏离本人资产 | — | — |

方向4有两项证据支撑：HunterAgent指出，不受约束的LLM调查者会编造违反操作系统物理规律的因果链（[arXiv 2605.29269](https://arxiv.org/abs/2605.29269)）；NDSS 2026新设的PRISM workshop明确要求从告警中心检测转向因果可解释调查（[NDSS PRISM](https://www.ndss-symposium.org/ndss2026/co-located-events/prism/)）。

方向5的依据是，现有agent靶场都没有逐时间步提供MulVAL式的真值攻击图（[AgentCyberRange](https://openreview.net/forum?id=MbwCn5aoIR)）。

### “为什么要学”换一个学习目标就能回答

前五个方向都把贡献落在攻击图**之上**的决策、推断或验证上，而不是攻击图本身。这正好绕开了上一份报告的核心审稿风险：精确增量引擎已经存在，为什么还要学？

可以进一步换掉学习的目标。精确MulVAL能算出G_D(t)，因为防守方看得到自己的遥测。但防守方**看不到**攻击者的观测流，因此算不出攻击者感知的Ĝ_A，只能从检测到的扫描和诱饵触发痕迹去推断。这是一个精确引擎无法替代的逆推断问题。仿真器还能免费提供标签：在CybORG里，用红方观测流就能算出真实的G_A(t)。这是我们根据超博弈形式化作出的推断，不是文献原话；而“从观测行为推断对手感知博弈，再把欺骗规划为对感知图的编辑”这一点，正是方向扫描中列出的首要开放问题。

已有agent结构的消融也支持这个思路，而且收益集中在长时程、多主机任务上：
- VulnBot去掉任务图后，子任务成功率从55降到37（[arXiv](https://arxiv.org/html/2501.13411v1)）。
- Incalmo的攻击图服务只保存agent已发现的信息，有它时比没有时在10个环境中多成功1到5个（[arXiv](https://arxiv.org/abs/2501.16466v4)）。

最近的两个竞争者都只在arXiv上：G-CTR从agent上下文中抽取攻击图并求纳什均衡（[arXiv 2601.05887](https://arxiv.org/abs/2601.05887)）；Prinos等人给LLM蓝方提供攻击图工具（[arXiv 2605.03034](https://arxiv.org/abs/2605.03034)）。与它们拉开差距的四个点是：逻辑可靠性、增量维护、每个参与者各有一张信念图、有精确真值可对照。

## 攻击图代表谁的感知，决定超博弈是成立还是退化

### 由遥测生成的MulVAL图是防守方的感知，不是真值

超博弈是“感知博弈的博弈”：每个参与者i在自己的主观博弈G_i里求解，G_i包括他感知到的参与者、行动或规则，以及偏好。level 0表示没有感知错位，等价于标准博弈。level 2表示至少有一方在建模对手的感知博弈（[超博弈综述](https://arxiv.org/html/2507.19593)）。

Kulkarni & Fu的图上超博弈说明，**共享同一个图并不会让超博弈退化**。双方的状态、动作和转移完全相同，只是标注函数不同：防守方把蜜罐标为诱饵，攻击方把它标为普通主机。攻击者因此会以为自己手握必胜策略，而实际上并没有（[arXiv 2008.03210](https://arxiv.org/pdf/2008.03210)）。他们还指出，攻击图和攻击树隐含了“双方都知道博弈”的假设，而网络欺骗恰恰要打破这一假设。

Sasaki & Kijima证明，超博弈可以改写成主观先验下的贝叶斯博弈，超博弈纳什均衡与主观先验下的贝叶斯纳什均衡相对应（[DOI](https://doi.org/10.1007/s11424-012-1074-5)；[zbMATH评述记录](https://portal.mardi4nfdi.de/wiki/Publication:2439876)）。所以要主张“这是超博弈”，必须建立在**无知（unawareness）**上：攻击者的假设空间里根本没有“诱饵”这个选项。如果攻击者对“某节点是诱饵”持有一个共同知识先验，那么攻击方实际上是贝叶斯博弈。Durkota等人的IJCAI 2015攻击图博弈就属于这一类：攻击者知道部署了几个蜜罐，只是不知道部署在哪台主机上，因此那是Stackelberg或不完全信息博弈，不是超博弈（[IJCAI proceedings](https://ijcai.org/proceedings/2015/80)）。

放到研究者自己的流程里，结论很直接：**从遥测增量生成的MulVAL攻击图，按构造就是防守方的感知博弈G_D(t)**。它只包含传感器和规则捕捉到的事实，可能过时，也可能不完整，所以不是真值。在CybORG中，三方各有天然来源：
- 仿真器内部状态给出G\*。
- 蓝方观测给出G_D(t)。
- 红方自身的扫描和行动结果给出G_A(t)。

CAGE 2的蓝方诱饵服务正好是一条现成通道，可以让G_A在“标签”这一维上偏离G\*。有研究报告，在CAGE-2里，诱饵能挡掉最多94%的本可直接获得特权访问的利用动作（[arXiv 2506.08192](https://arxiv.org/abs/2506.08192)）。

用同一个增量引擎分别处理防守方和攻击方的观测流、得到G_D(t)和G_A(t)，在按标题和摘要检索的范围内还没有人做过。

### 五种建模方式里四种自洽，全知攻击者只适合当基线

“global context”说的是攻击者规划时覆盖整个网络的多步结构。它和“真值还是感知”是两个正交的维度。让超博弈失效的不是“全局”，而是把防守方私有的信息或真值信息交给攻击者，而这些信息恰好落在欺骗所作用的那一维上，例如诱饵身份、隐藏的防守动作或防守目标。

下表的模型命名和归类依据超博弈笔记的综合；先例只列已发表的。

| 建模方式 | 攻击图代表谁 | 是否构成超博弈 | 已发表先例 |
|---|---|---|---|
| (a) 攻击者感知的全局图G_A(t)，由其自身观测构建 | 攻击方 | 是：攻击方部分观测或误感知 | Foureye中攻击者只知道相邻节点，防守方SDN掌握全局拓扑，IEEE TNSM 2022（[DOI](https://doi.org/10.1109/tnsm.2021.3117698)）；把渗透规划建模为POMDP，AAAI 2012（[AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/8363)） |
| (a+) 全局拓扑正确，但诱饵标签或防守能力被误感知 | 共享arena，标签各异 | 是：正是Kulkarni–Fu设定 | 标签误感知，IEEE L-CSS（[DOI](https://doi.org/10.1109/lcsys.2020.3008078)）；动作误感知，IJCAI 2020（[DOI](https://doi.org/10.24963/ijcai.2020/31)） |
| (b) 防守方持有攻击者感知图的level-2模型Ĝ_A，并用诱饵操纵它 | 防守方对攻击方的模型 | 是：欺骗主张必须到这一层 | 图上诱饵分配，GameSec 2020（[DOI](https://doi.org/10.1007/978-3-030-64793-3_9)）；概率攻击图上的欺骗资源分配，GameSec 2023（[DOI](https://doi.org/10.1007/978-3-031-50670-3_11)）；隐蔽欺骗的完整刻画，IEEE TSMC 2014（[DOI](https://doi.org/10.1109/tsmc.2013.2277695)） |
| (d) 攻击者掌握更真的图，防守方遥测图滞后 | 防守方误感知 | 是：误感知的一方是防守者 | Crook的博士论文中，攻击方视角的图多出一条防守方图里没有的后门边（[Cronfa](https://cronfa.swan.ac.uk/Record/cronfa67150)，未经同行评审）；House & Cybenko，SPIE 2010（[DOI](https://doi.org/10.1117/12.852338)） |
| (c) 全知攻击者拿到防守方或真值攻击图，并且这是共同知识 | 真值 | **否：退化为level-0** | CAGE 2中的B_line利用网络布局的先验知识直奔Operational Server（[CAGE 2 README](https://github.com/cage-challenge/cage-challenge-2/blob/main/CybORG/README.md)）；最坏情况缓解分析的Stackelberg Planning，AAAI 2018（[AAAI PDF](https://cdn.aaai.org/ojs/12090/12090-13-15618-1-2-20201228.pdf)） |

关于(c)要分两层看。**它退化是相对攻击方而言的，并不代表它没有用处。** 文献里两种立场都有：主张全知或最坏情况攻击者的，如Stackelberg缓解分析和CAGE自带的B_line；主张部分可观测的，如Sarraute等人和Hoffmann ICAPS 2015（[ICAPS OJS](https://ojs.aaai.org/index.php/ICAPS/article/view/13684)）。但没有论文系统比较过：蓝方分别对全知红方和部分可观测红方训练或评估时，鲁棒性有何差别。

把(c)作为对称信息基线，(c)与(a)/(b)之间的防守效用差，就是可测量的“欺骗价值”。这对应Kulkarni & Fu的理论结论：欺骗策略至少和非欺骗的必胜策略一样强（[IJCAI 2020](https://doi.org/10.24963/ijcai.2020/31)）；在对称信息下无法满足的安全规范，在超博弈下可以满足（[arXiv 2008.03210](https://arxiv.org/abs/2008.03210)）。不过，他们的结论是针对精确综合出的策略，**还没有人在攻击图上用学习型agent实测过这个差值**。

另一点不太直观：**全知攻击者配上滞后的防守方图，就是(d)，仍然是超博弈。** 这时增量攻击图的更新延迟和漏边，直接成为防守方的感知误差变量，也是两篇论文之间最自然的接口。

命名上，建议把(a)/(a+)称为“attacker-perceived global attack graph”，把(c)称为“oracle attack graph”。这样审稿人就不会把“global context”误读成“攻击者知道防守方的模型”。

### 学习型攻击者会把误感知“学穿”，训练协议必须保住它的无知

**风险本身**：如果红方用RL在带诱饵的真实环境里训练，它的策略会在训练过程中逐步吸收G\*的信息，原本的误感知也就被侵蚀掉了。到那时，攻击方要么变成了贝叶斯博弈，要么干脆退化。

**三种保住超博弈的做法**：
- 训练时不放诱饵，或者使用不同的诱饵分布，评估时再放入，这样测试时的无知得以保持。
- 把红方策略的输入限定为由它自己的观测构建的G_A(t)。
- 始终把oracle红方作为上界一起报告。

**和现有超博弈加学习工作的区别**：这些工作几乎都是让防守方学习，攻击者是脚本或给定模型，如Foureye、HT-DRL、HGDSQN。让攻击者成为学习agent、并持有攻击图结构的感知博弈，这块位置更空。

**LLM攻击者同样能被欺骗**：ICLR 2027在审的CyberAEBench发现，误导性证据会扭曲LLM渗透agent的信念，这种扭曲会在长时程规划中持续存在，多源一致的假证据还会通过“虚假确认”放大错误信念（[OpenReview](https://openreview.net/forum?id=6d3RP66ANZ)）。USENIX Security 2025已经接收了针对恶意LLM agent的欺骗防御（[USENIX](https://usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn)）。所以，在仿真器里把LLM agent当作被欺骗的模拟对手，这种威胁模型已被安全顶会接受。

**解概念要换掉。** Crook把攻击图转成感知博弈后发现，例子中的两个感知博弈都没有纳什均衡，因此建议用遗憾最小化代替超博弈纳什均衡（[Cronfa](https://cronfa.swan.ac.uk/Record/cronfa67150)）。有已发表先例可用的替代方案有：
- 定性的欺骗必胜区域（Kulkarni & Fu）。
- HEU打分或HEU过滤策略（Foureye、HT-DRL）。
- 主观可合理化：Li等人，IEEE T-ASE（[DOI](https://doi.org/10.1109/tase.2022.3150167)）。
- 带误设猜想的Berk–Nash式均衡：Hammar等人，TIFS 2025（[Crossref](https://api.crossref.org/works/10.1109/TIFS.2025.3558600)）。

对学习型agent，站得住的说法是：“每个agent在自己的感知博弈内做最优反应，防守方针对Ĝ_A做优化。”不要声称“agent收敛到了超博弈纳什均衡”。

**自洽检验的四个条件。** 一个“global context”设计要算作超博弈，必须同时满足：
- 攻击者拿到或感知到的内容，与G\*或G_D至少在一个维度上不同，维度包括参与者、动作、边、标签/收益、目标。
- 攻击者不知道这一差异，而不是对它持有共同知识先验。
- 任何欺骗主张都需要一个建模了G_A的level-2防守方。
- global context只能通过威胁模型允许的渠道到达攻击者。

## 先发超博弈agent论文，再让学习式攻击图用下游效用自证

### 先例从未把新引擎和新博弈层并列为两个同等重要的贡献

已接收的先例有两种模式，**两种都没有在同一篇论文里把“新的攻击图或世界模型引擎”和“新的博弈或agent层”并列为头条贡献**。

**模式一：在现成模型上加博弈层。** Durkota等人在IJCAI-15主track上写明了五项贡献，攻击图本身不在其中，原文说实验用图“generated with MulVAL”。他们的实验规模是在单核上跑的小型合成拓扑。之后这一线工作依次进入GameSec 2015、IEEE Intelligent Systems 2016和Computers & Security 2019（[IJCAI proceedings](https://ijcai.org/proceedings/2015/80)；[Crossref](https://api.crossref.org/works?query.bibliographic=Durkota+Hardening+networks+against+strategic+attackers+using+attack+graph+games&rows=2)）。Sengupta等人在GameSec 2019上的论文同样从云网络攻击图派生博弈状态（[dblp](https://dblp1.uni-trier.de/rec/bibtex/conf/gamesec/SenguptaCHK19)）。

**模式二：基础设施和agent分开发表。**
- MulVAL先以分析器身份发表于USENIX Security 2005（[USENIX](https://www.usenix.org/conference/14th-usenix-security-symposium/mulval-logic-based-network-security-analyzer)）。
- CybORG先作为IJCAI-21 workshop的gym论文发表（[arXiv 2108.09118](https://arxiv.org/abs/2108.09118)）。
- Hammar & Stadler把数字孪生和系统论文发在NOMS，博弈和学习论文发在CNSM、GameSec、TNSM，最终进入TIFS 2025（[Crossref TNSM](https://api.crossref.org/works/10.1109/TNSM.2023.3293413)；[Crossref TIFS](https://api.crossref.org/works/10.1109/TIFS.2025.3558600)）。

在所有找到的先例中，Hammar这条线和本项目在结构上最像：仿真加仿真到真实的底座，再加上带误设信念的博弈。

### 合成一篇会碰到的问题

合成一篇的代价是可以预见的。Arp等人在USENIX Security 2022统计了顶会论文中的三类常见问题（[PDF](https://www.usenix.org/system/files/sec22-arp.pdf)）：
- 仅在实验室评估：47%。
- 基线不当：20%。
- 威胁模型不当：17%。

一篇合并论文要同时堵住两个半边的这三个口子，页数不够用。安全顶会还有硬性流程。USENIX Security '27要求所有投稿附Open Science Appendix，接收以公开artifact为条件（[USENIX Sec '27 CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers)）。而ThreatWeaver的许可证禁止修改和衍生（[PyPI](https://pypi.org/project/threat-weaver/)）。因此，任何基于修改ThreatWeaver的引擎都无法公开；精确增量引擎必须基于MulVAL/XSB自行实现，ThreatWeaver只能原样作为基线运行。

### 推荐路线：拆成两篇，先做精确引擎上的超博弈

推荐拆成两篇，并且先发超博弈agent论文，也就是笔记中的方案C，属于模式一。

**第一篇（P1）**：精确增量引擎只作为基础设施，正确性用它与MulVAL全量重算的一致性来证明，不当作贡献。创新放在三处：G\*/G_D/G_A的形式化、level-2欺骗规划、欺骗价值的实测。这一篇不依赖学习模型的准确率，最快能落地。

**第二篇（P2）**：做学习式感知算子，重点是推断Ĝ_A，并在部分观测或噪声事实下构建G_D和G_A。评估分两部分：
- 一是相对MulVAL的忠实度和增量延迟。
- 二是把学到的图接入P1的管线，测量感知误差如何传导到防守效用。

第二部分正是笔记里说的“唯一能让合并论文站得住的联合主张”：攻击图的陈旧程度或学习误差，会以可量化的方式改变博弈结果。把这个联合主张放进第二篇，就同时得到了“为什么要学”的答案。

**什么情况下合成一篇**：只有当头条实验就是“更新的忠实度或延迟改变了防守结果”时才合并。如果没有这层依赖，审稿人大概率会把它看成两个半篇。IEEE允许会议论文实质扩展后转投期刊，前提是引用会议版并说明差异（[IEEE Author Center](https://journals.ieeeauthorcenter.ieee.org/become-an-ieee-journal-author/publishing-ethics/ethical-requirements/)）。这使最后在TIFS或TDSC上做期刊综合在程序上是安全的。

### 截稿时间与CCF等级

下表截至2026-11-13，CCF等级依据第七版官方PDF（[CCF第七版PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)）。“按惯例”指官方尚未公布，日期为推测。

| 用途 | 会议 / 期刊 | 截稿 | CCF第七版 | 说明 |
|---|---|---|---|---|
| P1拿反馈 | AICS @ AAAI-27 | **2026-11-20 AoE**，通知12-11（[AICS 2027](https://aics.site/AICS2027/)） | workshop不计入 | 投一个形式化加CAGE 2初步结果的短版；投前确认是否归档，以免与AAAI-28构成重复发表 |
| P1提前试 | IJCAI 2027 | 摘要**2027-01-04**，全文**01-11** AoE（[IJCAI 2027](https://2027.ijcai.org/)） | B（#14），CORE A\* | 前作有Kulkarni & Fu IJCAI 2020和Durkota IJCAI 2015；只有在12月中旬前CybORG到MulVAL的桥接和红方信息条件实验已跑通时才值得投 |
| **P1首选** | AAAI-28主技术track | 按惯例约**2027年7月下旬**（[AAAI-27](https://aaai.org/conference/aaai/aaai-27/)） | **A** | 关键词有GTEP: Game Theory, Equilibrium & Imperfect Information、MAS: MAS under Uncertainty & Adversarial Agents、APP: Security & Privacy Applications（[AAAI-27 Areas](https://aaai.org/conference/aaai/aaai-27/areas-and-topics/)） |
| P1备选 | AAMAS 2028 | 按惯例约2027年10月（[AAMAS 2027 call](https://warwick.ac.uk/fac/sci/dcs/aamas2027/calls/call-for-main-track/)） | B（#11），CORE A | 新设的“Findings of AAMAS”不计入CCF |
| P1备选 | GameSec 2027 | 按惯例约2027年6月（[GameSec](https://www.gamesec-conf.org/)） | 未列入 | 2025年51篇投稿接收35篇长文和3篇短文（[Springer](https://link.springer.com/book/10.1007/978-3-032-08064-6)）；属于LNCS归档出版，只能作为通往TIFS/TDSC扩展版的前站，不能再转投AAAI |
| **P2首选** | ICLR 2028 / NeurIPS 2027 | 按惯例分别约2027年9月下旬和5月 | A | 以“对手感知图推断加神经增量推理”的一般性ML主张投稿；如果主贡献是CybORG/AIT/LANL到MulVAL的逐时间步基准，改投NeurIPS 2027 E&D Track（非主track，是否按A认定看单位政策） |
| P2时间不合适 | ICML 2027 | 预计2027年1月下旬，官方CFP未发布（[ICML 2027 CFP](https://icml.cc/Conferences/2027/CallForPapers)） | A | P2需要P1管线做下游评估，时间上来不及 |
| 安全顶会 | USENIX Security '27 cycle 2 | 注册2027-01-19，全文**01-26** | A | artifact负担重；只有在有LLM模拟攻击者加靶场评估时才合适 |
| 安全顶会 | CCS 2027 cycle A | CFP未发布，按2026年模式约1月中旬（[CCS 2027](https://www.sigsac.org/ccs/CCS2027/)） | A | cycle A被拒的稿件不能投cycle B |
| 已关闭 | S&P 2027 cycle 2 / NDSS 2027 / SaTML 2027 / AAMAS 2027 | 摘要注册11-10已过 / 已截 / 已截 / 10-08已截（[S&P 2027 CFP](https://sp2027.ieee-security.org/cfpapers.html)） | A / A / 未列入 / B | — |
| 期刊收束 | IEEE TIFS / IEEE TDSC | 滚动 | **A / A** | Hammar的TIFS 2025是带误设信念博弈的直接先例；TNSM（Foureye所在期刊）只是C类 |

ICLR 2027的决定将在**2026-12-16**公布。Trident、CyberAEBench、TRACE、CyberClear、AgentCyberRange都在那一批里，届时要重新核对相关工作。

## 最小可信评估：三种红方信息条件加一个“欺骗价值”指标

### 审稿人会追问的四个点

评估设计要预先回应审稿人最可能追问的四个点：
- **感知错位从哪里来？** 本项目可以具体落到G_A与G\*、G_D之间的差。
- **用什么解概念、怎么算？**
- **不确定性怎么建模？** Collins等人指出，博弈论安全研究大多没有纳入关键的不确定性（[arXiv 2401.13815](https://arxiv.org/abs/2401.13815)）。
- **能否扩展到玩具规模以外？** 维度灾难和agent可被利用性见Palmer等人（[arXiv 2310.07745](https://arxiv.org/abs/2310.07745)）。

### 必须引入自适应红方

只对静态脚本红方评估，会系统性高估蓝方：
- ICLR 2027在审的Trident用可训练规划器生成红方策略，让四个CAGE 4深度RL防守者的表现平均下降628%（[OpenReview](https://openreview.net/forum?id=0JQgo3xnjc)）。
- “Beyond CAGE”发现，CAGE 2蓝方遇到没见过的攻击策略时表现下降（[arXiv 2211.15557](https://arxiv.org/abs/2211.15557)）。

### 实现层面的两点注意

MiniCAGE（CybORG++）比原版CAGE 2快约950倍，并支持训练红方。原版CAGE 2的诱饵实现有已知缺陷，例如某个诱饵会被误识别成另一个，另一个诱饵无法移除（[arXiv 2410.16324](https://arxiv.org/abs/2410.16324)）。这些缺陷必须修复或在论文中写明。

### P1的最小配置

| 维度 | 最小配置 | 可以省略的部分 |
|---|---|---|
| 环境 | CybORG CAGE 2为主（使用蓝方诱饵动作），MiniCAGE用于训练学习型红方和扫描规模 | 真实网络；CAGE 4可以放到期刊版 |
| 感知层 | 同一个精确增量引擎处理三路观测流，分别得到G\*、G_D(t)、G_A(t)；在每个时间步与MulVAL全量重算核对派生事实 | 学习式攻击图（留给P2） |
| 红方条件（均为仿真内的模拟对手） | (c) oracle攻击图；(a) 自身感知图；(a+) 全局拓扑加误感知的诱饵标签；B_line和Meander脚本红方作参照；学习型红方在无诱饵条件下训练、在有诱饵条件下评估 | LLM红方（可选，只在仿真器的文本接口内运行） |
| 蓝方条件 | CAGE 2参考蓝方或标准RL；在同一张图上求解的Stackelberg/Nash防守者（非超博弈基线）；持有Ĝ_A的level-2超博弈防守者；HEU过滤变体（[HT-DRL](https://arxiv.org/abs/2603.20981)） | — |
| 核心指标 | CAGE 2 reward；关键资产失陷率和失陷时间；**欺骗价值**，即防守效用在误感知红方与oracle红方之间的差；感知差距，即G_A与G\*在execCode/netAccess等派生事实上的对称差；隐蔽性违例率，即红方观测与其G_A相矛盾的比例 | — |
| 消融与鲁棒性 | 诱饵预算；感知失配强度；G_D滞后，即设定(d)；主机规模；至少一种自适应红方；多随机种子加置信区间 | — |

### P2的最小配置

| 维度 | 最小配置 | 依据 |
|---|---|---|
| 忠实度 | 按谓词计算相对MulVAL派生事实的精确率和召回率；在小网络上训练、在更深更大的网络上测试；更换拓扑生成器和漏洞生成器 | KR 2023证明单调max-sum GNN等价于只应用一次规则的Datalog，无法表达可达性这类递归性质（[KR 2023](https://proceedings.kr.org/2023/64/)） |
| 增量 | 延迟随变化量Δ的曲线；多时间窗累积漂移；“沿用上一窗口”的平凡基线；ThreatWeaver原样运行；精确增量重算 | Saha CCS 2008的增量算法（[OpenAlex](https://api.openalex.org/works/doi:10.1145/1455770.1455780)） |
| 部分或噪声观测 | AIT-LDS提供多阶段标签；LANL要标明标签偏差：带标注的恶意认证都来自同一次模拟入侵，几乎全部出自一台源主机（[arXiv 2607.29390](https://arxiv.org/pdf/2607.29390)）；CybORG红方观测流作为推断Ĝ_A的监督信号 | — |
| 下游 | 接入P1管线，在三种感知来源下比较欺骗价值和防守效用：精确、学习、陈旧 | 联合主张的核心实验 |
| 正确性安全网 | learning-augmented变体：GNN预测哪些节点受影响，精确算法负责验证；预测完美时最快，最坏情况也不劣于传统方法 | ICML 2024（[PMLR](https://proceedings.mlr.press/v235/mccauley24a.html)） |

两篇论文都应写明：攻击者agent只在CybORG、MiniCAGE或隔离靶场中运行，用途是评估和训练防御；论文不发布可迁移到真实系统的攻击流程。这样也正好对应Arp等人提出的“威胁模型不当”和“仅实验室评估”两类审稿要求：前者要讲清威胁模型，后者要讨论从仿真到真实环境的局限。

## 十处笔记冲突按更强证据裁定

各份笔记在若干出版状态上互相矛盾。下表按“官方论文集或OpenReview venue字段，优先于DOI记录，优先于二手来源”的顺序裁定，正文一律采用裁定后的结论。

| 条目 | 冲突内容 | 裁定 |
|---|---|---|
| Durkota et al., “Optimal Network Security Hardening Using Attack Graph Games” | 超博弈笔记据OpenAlex无venue标为未核实；范围笔记核实为IJCAI-15主track第526–531页 | **IJCAI 2015**，以官方论文集为准（[IJCAI](https://ijcai.org/proceedings/2015/80)） |
| Cybench | 方向扫描标为二手来源 | **ICLR 2025 Oral**，以OpenReview venue字段为准（[OpenReview](https://openreview.net/forum?id=tc90LV0yRL)） |
| CVE-Bench | 方向扫描称未找到venue | **ICML 2025**，标签为`spotlightposter`（[OpenReview](https://openreview.net/forum?id=3pk0p4NGmQ)） |
| BountyBench | 方向扫描称未找到venue | **NeurIPS 2025 Datasets and Benchmarks Track poster**（[OpenReview](https://openreview.net/forum?id=pIsP4lMlFd)） |
| SEC-bench | 只有社区GitHub列表称其为NeurIPS 2025 | **未核实**，正文不引用 |
| King et al.（KEEP，arXiv 2509.16151） | 方向扫描标为仅arXiv；早期笔记称ICLR 2026被desk reject、后发表于DSN 2026 | 采用**DSN 2026**（[OpenReview存档记录](https://openreview.net/forum?id=EZW5ASdljr)），但没有打开DSN官方论文集 |
| TERLA（Dudman & Bull） | agent笔记称venue未核实 | **CAMLIS 2025, PMLR vol. 299**（[PMLR](https://proceedings.mlr.press/v299/dudman25a.html)） |
| HT-DRL（Wan et al.） | 方向扫描和范围笔记称仅arXiv | 采用**IEEE TDSC 2026**的DOI记录（[DOI](https://doi.org/10.1109/tdsc.2026.3699507)），是早期访问还是已入期未核实 |
| “Deceptive Labeling: Hypergames on Graphs for Stealthy Deception” | 范围笔记称venue未确认 | **IEEE L-CSS 5(3)**（[DOI](https://doi.org/10.1109/lcsys.2020.3008078)） |
| ICML 2027截稿日 | 早期会议笔记写为1月14日（摘要）和1月22日（全文）；核查笔记指出这两个日期只是聚合站的预测 | 只写“预计2027年1月下旬”，官方CFP未发布 |

另有几项一律不当作事实使用：
- Ma等人的诱饵分配工作，方向扫描只列了arXiv。实际上已有AAMAS 2023扩展摘要和GameSec 2023长文（[DOI](https://doi.org/10.1007/978-3-031-50670-3_11)）。
- arXiv 2407.14436（图上安全博弈中的欺骗资源分配）、超博弈综述arXiv 2507.19593，均未找到venue。
- Stevanovic & Wachter的ESORICS 2026 workshop收录，只有作者自述。
- 超博弈综述存在内部不一致：正文称49项研究，表格只计了44项。

## 结论

这次调研最重要的变化，是**“为什么要学”这个问题本身被换掉了**。上一份报告的困境在于：在“复现MulVAL”这件事上，学习永远只能逼近一个已有的精确答案。一旦进入超博弈，最难也最有价值的对象就不再是自己的攻击图G_D，而是对手眼中的攻击图Ĝ_A。精确引擎在这里无法运行，因为输入根本观测不到；仿真器却能提供真值标签。

由此可以得出三点：
- 增量引擎留在P1当基础设施，不需要为新颖性辩护。
- 学习模块转到P2，变成对手感知推断问题，并用欺骗价值这一下游指标来证明自己的必要性。
- “全知攻击者”从一个会破坏框架的设定，变成了衡量欺骗价值的标尺。

第二个不太直观的推论是，**在这条线上，增量更新的质量本身就是博弈变量**。防守方图滞后，就构成了一个防守者误感知的超博弈。所以两篇论文之间的接口是一个可证伪的科学问题，而不是工程上的拼接。

如果这个问题的答案是“更新延迟对防守效用影响不大”，那也是有价值的负面结论：它说明精确增量引擎已经够用，学习的投入应该全部转向推断Ĝ_A。无论哪种结果，P1都应先用AICS拿到早期反馈，桥接实验按时跑通再试IJCAI 2027，主攻AAAI-28；在12月16日ICLR 2027公布决定之前，不要把P2的定位写死。
