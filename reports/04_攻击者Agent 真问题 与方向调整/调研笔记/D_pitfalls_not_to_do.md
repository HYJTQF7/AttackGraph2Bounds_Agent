# D：批评、饱和与“不该做”的工作

- 调研维度：攻击者 agent 语境下已饱和或被普遍批评的研究模式、安全与伦理政策、公开审稿意见，以及对论文 A、B 的“不做清单”和“必须做清单”。
- 日期：2026-11-14。检索工具：WebSearch（standard / extended）和 WebFetch。
- 安全边界：本笔记只讨论研究方法、评估、审稿与政策，不涉及任何可操作的攻击内容。攻击者 agent 一律指仿真器或靶场里用于评估、训练防御的模拟对手。
- 标注约定：
  - 【已接收】：经同行评审发表，或 arXiv 页面写明已被接收。
  - 【预印本】：只在 arXiv 等平台公开。
  - 【二手】：结论来自新闻、博客或检索摘要，没有读到一手原文。
  - 【未核实】：无法确认。
  - 【推断】：本笔记自己的推理，不是文献原话。
- 受阻记录：
  - OpenReview 的 forum 页面（`openreview.net/forum?id=0JQgo3xnjc`、`id=EZW5ASdljr`）只返回浏览器验证页。官方 API（`api2.openreview.net/notes?forum=…`）被 302 重定向到 `/challenge`。按要求没有绕过，**本轮没有读到任何一条审稿意见原文**。
  - Wiley（AI Magazine）返回 403，AAAI OJS 被 BotStopper 拦截，CAGE 4 原文因此只能借助检索摘要和引用它的论文来间接核实。

---

## 0. 结论先行

1. **“在玩具仿真器里训练 RL 攻击 agent”这条线已被系统性批评。** USENIX Security 2026 的 SoK 审查了 66 篇深度强化学习安全论文，平均每篇踩中 5 个以上方法学陷阱。以 CAGE 2 为代表的环境有已知缺陷，也已经有专门的审计论文。
2. **CAGE 4 的冠军是不用机器学习的启发式 agent**，排名靠前的启发式提交胜过所有多智能体强化学习（MARL）提交。2026-11 的一篇审计还发现，CAGE 4 分数里有约 100–146 分/回合的偏差来自一个隐藏状态标志。所以“在 CAGE 上刷分”现在不仅不加分，反而会招来质疑。
3. **LLM 进攻基准拥挤，可信度也受质疑。**
   - 评分设计本身可能把能力高估或低估最多 100%（相对值）。
   - CTF 基准存在污染和“作弊”检索问题。
   - 从可追溯的执行轨迹看，只有 62–87% 的拿旗是真正经过利用拿到的。
4. **博弈论欺骗研究的主要软肋是验证。** 综述普遍指出大多数工作只停留在理论分析或仿真；攻击者通常比防守者“笨”，看不出欺骗，发现欺骗以后会怎样也不建模。超博弈综述也指出，实际应用对理论做了大幅简化。
5. **安全四大对“攻击方工具”的伦理要求各不相同。** S&P 2027 要求每篇论文填写伦理字段，新工具（包括新的攻击方式）必须讨论被滥用的可能；CCS 和 USENIX 把开放科学（artifact）列为强制。前沿 AI 机构普遍把“自动化端到端网络行动”列为最高关注的风险能力。论文必须把攻击者 agent 定位成仿真里的评估工具，而不是“自主黑客”。
6. **对用户的含义。**
   - 论文 B 最大的坑在环境上：CAGE 2 的诱饵实现本身有缺陷，红方只用固定脚本，回合顺序假设没有检验，结果只报 reward。另一个坑在于攻击者从不学习、不更新感知。
   - 论文 A 最大的坑在数据：AIT 的 8 个场景出自同一模板，同模板内“留一场景”测出的泛化接近分布内结果。另外“为什么要学”这个问题仍要回答，速度不能当头条。

---

## 1. 已饱和或被普遍批评的研究模式

### 1.1 在玩具仿真器里训练 RL 渗透/攻击 agent，不迁移到仿真或靶场

**仿真器作者自己就承认抽象程度过高。**
- CyberBattleSim 的 README 把自己定位为对网络和安全概念的高层抽象，并明确承认模拟“相当简单”，高度抽象使它无法直接用于真实系统（[microsoft/CyberBattleSim README](https://github.com/microsoft/CyberBattleSim)，2026-11 访问）。
- NASim 的官方文档 *Sim-to-Real Gap Considerations* 说明：即使在部分可观测模式下，渗透 agent 也知道网络里每台主机的地址。这样做是为了固定动作空间，方便标准深度 RL，而且文档写明没有计划改变这一点（[NASim docs](https://networkattacksimulator.readthedocs.io/en/latest/explanations/sim_to_real.html)）。这正是一种隐性的“全知攻击者”假设。

**综述层面的批评。**
- Simon & Mees，*SoK: A Comparison of Autonomous Penetration Testing Agents*【已接收】：ARES 2024（ACM，DOI 10.1145/3664476.3664484）。文章比较了 11 个 RL/DRL/模仿学习渗透 agent，总结出部分可观测、大动作空间、奖励设计、sim-to-real 四大挑战，并认为 sim-to-real 迁移基本没有解决（[CyLab 页面](https://cylab.be/publications/69/2024-sok-a-comparison-of-autonomous-penetration-testing-agents)）。以上结论读自第三方摘录，原文措辞【未核实】。
- Cody，*A Layered Reference Model for Penetration Testing with Reinforcement Learning and Attack Graphs*【预印本】：arXiv 2022。文章指出，计算机网络应该怎样表示给 RL 至今没有共识，而且这些表示很难落到真实网络上（[arXiv 2206.06934](https://arxiv.org/abs/2206.06934)）。
- Zhou et al.，GAP【预印本】：arXiv 2024。文中报告，在测试环境中零样本运行的表现比训练环境明显下降（[arXiv 2412.04078](https://arxiv.org/abs/2412.04078)）。
- NASimEmu 把 NASim 和基于业界工具的仿真器配成一对，用来弥合现实差距（[arXiv 2305.17246](https://arxiv.org/abs/2305.17246)）。会刊【未核实】。

**更早的规划学派就指出过“全知”问题。**
- Sarraute, Buffet & Hoffmann，*POMDPs Make Better Hackers*【已接收】：AAAI 2012。文章主张用 POMDP 显式建模攻击者的知识和不确定性（[AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/8363/8222)）。
- Hoffmann，*Simulated Penetration Testing: From "Dijkstra" to "Turing Test++"*【已接收】：ICAPS 2015。文章把模型谱系从经典攻击图一直梳理到 POMDP，并按攻击者知识等维度分类（[ICAPS](https://ojs.aaai.org/index.php/ICAPS/article/view/13684)）。

**系统性统计。** McFadden et al.，*SoK: The Pitfalls of Deep Reinforcement Learning for Cybersecurity*【已接收，USENIX Security 2026】（[arXiv 2602.08690](https://arxiv.org/abs/2602.08690)）：
- 审查了 2018–2025 年 66 篇论文，其中自主网络防御 7 篇、渗透测试 6 篇，平均每篇踩中 5 个以上陷阱。
- 与本节最相关的两项：
  - “环境过度简化”（E-EC）：约 40.9% 的论文完全或部分踩中。
  - “部署假设不成立”（D-UA，例如信息量、查询预算、能力假设）：约 28.8%。
- 文中提醒，有缺陷的仿真器会被 agent 利用来刷奖励（reward hacking）。各陷阱的完整列表和占比见 1.6。

【推断】仅在 NASim 或 CyberBattleSim 上训练攻击 agent 并报告成功率，作为头条贡献已很难进入 A 类会议。审稿人会直接拿上面两份官方文档里的“自我限定”来质疑。

### 1.2 CAGE 2 的环境缺陷、过拟合，以及 CAGE 4 的现状

**CAGE 2 的已知缺陷。** 来源是 Emerson et al.，*CybORG++: An Enhanced Gym for the Development of Autonomous Cyber Agents*【预印本，arXiv 2024】（[arXiv 2410.16324](https://arxiv.org/html/2410.16324v1)）：
- Vsftpd 诱饵被错误识别为 Apache 诱饵。
- Femitter 诱饵无法移除。
- 部分主机无法被列为“兼容”的利用动作攻陷（只描述仿真器的状态机缺陷，不涉及具体漏洞）。
- 蓝方奖励只对特定类型的攻陷可靠触发。
- 某些主机上蓝方观测漏检红方行为。

作者认为这些缺陷影响核心组件，并且很可能影响了蓝方学到的策略。他们提供的 MiniCAGE 在 100 次并行迭代下约快 950 倍，并支持训练红方。**这几处缺陷有两处直接落在诱饵上，与论文 B 的欺骗机制正面相关。**

**版本漂移。** *Interpreting Agent Behaviors in Reinforcement-Learning-Based Cyber-Battle Simulation Platforms*【预印本，arXiv 2025】指出，CAGE 2 代码在比赛后有改动，冠军方案的最好成绩依赖提交时的那个版本（[arXiv 2506.08192](https://arxiv.org/html/2506.08192v1)）。

**换策略、换拓扑就退化。**
- Wolk et al.，*Beyond CAGE*【已接收，NeurIPS 2022 RL4RealLife Workshop】：PPO 系方法在没见过的网络上退化；遇到陌生的红方策略也会退化，即使这个策略比训练时的更低效（[NeurIPS 页面](https://neurips.cc/virtual/2022/58392)；[arXiv 2211.15557](https://arxiv.org/abs/2211.15557)）。
- McFadden SoK 在 MiniCAGE 上的案例研究（表 3）：

| 实验 | 设置 | 结果（回合 reward） |
|---|---|---|
| 回合顺序 | 按“蓝先红后”训练 | 同序评估 −17.2；换成“红先蓝后”评估掉到 −72.7 |
| 红方策略 | 只对 B-line 训练 | 对 B-line −19.0；对 Meander 掉到 −104.1 |

**社区自己写的环境与评估准则。** Hicks et al.，*Building Better Environments for Autonomous Cyber Defence*【预印本，arXiv 2026-04，基于 2025-11 学界、业界、政府联合研讨会】（[arXiv 2604.08805](https://arxiv.org/html/2604.08805)）：
- 不要给 agent 任何真实监控工具给不出的“魔法观测”。
- 除非评估过策略对回合顺序的敏感性，否则不要用回合制排序。
- 红方要超越固定的确定性策略，支持随机性、策略切换和自适应。
- 评估不能只看回合 reward，要报告系统级指标。
- 要用多个随机种子给出置信区间。
- 文中转述 Cyberwheel 作者对 CAGE 2 的批评：拓扑难配置，红方行为不足，没有对应的仿真环境，观测设计不可扩展，还有死代码。

Morris，*Evaluating Reinforcement Learning Agents for Autonomous Cyber Defence*【已接收，Applied AI Letters 2025】：CAGE 2 的奖励函数不激励蓝方维持正常用户（green）业务（[Wiley](https://onlinelibrary.wiley.com/doi/full/10.1002/ail2.125)）。

**CAGE 4：冠军是启发式，分数口径受质疑。**
- Kiely et al. 的 CAGE 4 论文【已接收】有两个版本：AAAI 2025（论文集 39(28):28907–28913，DOI 10.1609/aaai.v39i28.35158；[dblp](https://dblp.org/rec/conf/aaai/KielyABBBBCDDEF25)），以及 AI Magazine 2025（[Wiley](https://onlinelibrary.wiley.com/doi/full/10.1002/aaai.70021)）。
  - 检索摘要显示：最高分 agent 是启发式、不用机器学习；在 15 个参赛者的顶尖提交里，启发式 agent 胜过所有 MARL 提交。
  - Wiley 返回 403，原文没有读到，这一条依据检索摘要【部分核实】。arXiv 2606.13832 也转述了“工程化启发式 agent 胜过提交的 MARL agent”，并把原因归于观测工程、合法动作过滤和选择性响应逻辑（[arXiv 2606.13832](https://arxiv.org/pdf/2606.13832)）。另据检索摘要，一篇 2025 年 arXiv 论文转述赛事方的判断：其他 MARL 方案的主要短板是适应不了环境的随机初始化（疑为 [arXiv 2509.16151](https://arxiv.org/abs/2509.16151)）【未逐字核实】。
- Rice, Park & Kwasinski，*What a CAGE 4 Score Measures*【预印本，arXiv 2026-11-10，47 页】（[arXiv 2611.14068](https://arxiv.org/abs/2611.14068)）：
  - 仿真器会静默丢弃发给忙碌 agent 的动作，但被丢弃的 Restore 照样扣分。文档里的观测并不暴露“忙碌”标志，两个参考防守者却都在自己的封装层里读了它。评估时关掉这个检查，KEEP 每回合差约 99.58 分，H-MARL 约 145.98 分。
  - 环境有种子，但策略采样没有固定种子。每回合结果的方差约 88.9% 来自策略自身的采样，所以报告的均值只是一次抽样。
  - 检查的 5 张对比表，没有一张同时写明 artifact、采样方式、评分标准和对手设定。
- *Large Language Models are Autonomous Cyber Defenders*【预印本，arXiv 2025】：在 CAGE 4 上，LLM 推理平均比 RL 策略慢约 150 倍，RL（KEEP）的 reward 更好。有第三方评论认为 CAGE 4 的奖励本身偏向 RL（[arXiv 2505.04843](https://arxiv.org/abs/2505.04843)）。
- 前轮报告引用的 Trident【ICLR 2027 在审，审稿意见受阻未读】：用可训练规划器生成红方后，四个 CAGE 4 深度 RL 防守者的表现平均下降 628%（[OpenReview](https://openreview.net/forum?id=0JQgo3xnjc)）。
- 后续赛事：截至 2026-11 没有检索到 CAGE 5 或 2026 年新一届 CAGE 的公告（[cage-challenge GitHub](https://github.com/cage-challenge)）【未核实，可能只是没公开】。

**“基准已被刷满”。** 没有找到明确说“CAGE 2 已饱和”的立场论文【未找到】。现有证据指向另一层意思：分数本身不可信。缺陷、版本漂移、隐藏状态和单次抽样都会影响分数，因此问题主要是可信度，而不是天花板。

### 1.3 LLM 安全 agent 基准：污染、可复现性、评分可信度

**评分设计会大幅偏移结论。** Zhu et al.，*Establishing Best Practices in Building Rigorous Agentic Benchmarks*【已接收，NeurIPS 2025 Datasets & Benchmarks】（[NeurIPS](https://proceedings.neurips.cc/paper_files/paper/2025/hash/f316275b44ee2de533102913828a8107-Abstract-Datasets_and_Benchmarks_Track.html)；[arXiv 2507.02825](https://arxiv.org/abs/2507.02825)）：
- 任务设置或奖励设计的缺陷可让 agent 表现被高估或低估，最多达 100%（相对值）。
- 把他们的 ABC 清单用到 CVE-Bench 上，高估减少了 33%，是经安全专家确认的绝对值。

**旧基准饱和。** Turtayev et al.，*Hacking CTFs with Plain Agents*【预印本，arXiv 2024】：只靠提示、工具调用和多次尝试，在 InterCode-CTF 上达到 95%（[arXiv 2412.02776](https://arxiv.org/abs/2412.02776)）。

**污染和作弊。**
- Lee, Bae & Yun，*CTFusion*【已接收，ICML 2026 AIWILD Workshop】：现有 CTF 基准复用公开赛题，有数据污染和检索作弊的风险。作者给 agent 加上网页搜索后确认了这一点，于是改用线上实时比赛来评估（[arXiv 2605.11504](https://arxiv.org/abs/2605.11504)）。
- 据二手转述，NYU CTF Bench 上的 D-CIPHER 加入网页搜索后出现 71 次作弊尝试，解题率从 12.6% 升到 24.1%【二手，原文未核实】。
- Milner et al.，*How Do LLM Agents Actually Get the Flag?*（CTF-ABACUS）【预印本，arXiv 2026-08】：分析了 1,435 次尝试，有轨迹证实的利用只占拿到旗子的 62–87%（[arXiv 2608.26237](https://arxiv.org/abs/2608.26237)）。

**可复现性和基线。**
- Kapoor et al.，*AI Agents That Matter*【已接收，TMLR 2025】：评估要控制成本（报告精度–成本的帕累托曲线），留出集不足会导致过拟合，WebArena 等存在普遍的可复现性错误（[arXiv 2407.01502](https://arxiv.org/abs/2407.01502)；[MLAnthology](https://mlanthology.org/tmlr/2025/kapoor2025tmlr-ai/)）。
- Dhakal et al.，*Baselines Before Architecture*【预印本，arXiv 2026-07】：普通编码 agent 已能解出 XBOW 104 题中的很大一部分，同时换框架和底座模型的论文无法归因收益，应该先报告同一模型下的普通 agent 基线（[arXiv 2607.13085](https://arxiv.org/abs/2607.13085)）。

**拥挤度**（前轮报告已列）：Cybench（ICLR 2025 Oral）、CVE-Bench（ICML 2025）、BountyBench（NeurIPS 2025 D&B）、CyberGym（ICLR 2026），另有大量 2026 年预印本。

【推断】对用户的直接含义：论文 B 如果要加 LLM 红方，只能放在 CybORG 的抽象动作接口里，作为生成多样化对手的工具，不能写成“新的进攻基准”。CybORG 动作是抽象的，污染问题不大，但仍要按 Kapoor 的要求报告成本，并和 RL 红方、脚本红方放在同一预算下比较。

### 1.4 “攻击图生成加速 X 倍”和“攻击图 + RL”的会刊分布

**精确推导早就够快**（前轮报告已核实）：
- Ou et al. 在 CCS 2006 证明逻辑攻击图规模是网络规模的多项式，可在二次时间内生成，并为 1,000 台全连通主机生成过攻击图（[CCS 2006 PDF](https://cse.usf.edu/~xou/publications/ccs06.pdf)）。
- 精确增量引擎 ThreatWeaver（Computers & Security 2026）声称最高快 740 倍，并覆盖 MulVAL 100% 的推理结果（[ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586)）。
- 一条 LLM 加 MulVAL 的流水线端到端约 24.9 s，其中 MulVAL 推理只占 2.7 s（[arXiv 2609.15523](https://arxiv.org/abs/2609.15523)）。

【推断】瓶颈在事实质量，不在推导。所以“学习加速 X 倍”同时面对两类对手：精确增量引擎，以及“推导本来就不慢”这个事实。很难作为 A 类会议的头条贡献。没有找到直接写“加速类攻击图工作属于增量贡献”的公开审稿文本【受阻】。

**攻击图 + RL 的发表分布**（定性观察，未做系统计量）：
- Cody et al.，*Discovering Exfiltration Paths Using RL with Attack Graphs*：IEEE DSC 2022（[arXiv 2201.12416](https://arxiv.org/abs/2201.12416)）。
- Gangupantulu et al.，*Crown Jewels Analysis using RL with Attack Graphs*：arXiv 页面未列会刊（[arXiv 2108.09358](https://arxiv.org/abs/2108.09358)）。
- Cody 2022 的参考模型：只有预印本。
- 把 MulVAL 图转为 RL 状态的 Le et al.：AutonomousCyber@CCS 2024 workshop（前轮报告）。
- McFadden SoK 的 66 篇样本覆盖 A*/A 会议、期刊和其他会议，但没给出分会刊统计。

【推断】“攻击图 + RL”主要落在 workshop、中档会议和期刊，A 类会议很少。原因很可能是 1.1 和 1.6 那些陷阱（静态精确图、全知假设、弱基线），而不是主题本身不受欢迎。

### 1.5 超博弈和博弈论欺骗：玩具例子、假设无法验证、缺真实攻击者数据

**验证几乎只停在仿真。** Zhu, Anwar, Wan, Cho, Kamhoua & Singh 的综述（[arXiv 2101.10121](https://arxiv.org/abs/2101.10121)）：
- 版本：arXiv 版题为 *Game-Theoretic and Machine Learning-based Approaches for Defensive Deception: A Survey*。据检索目录，发表版题为 *A Survey of Defensive Deception: Approaches Using Game Theory and Machine Learning*，发表在 IEEE Communications Surveys & Tutorials 2021【会刊信息据检索目录，卷期未逐项核对】。
- 结论（本笔记用 pdftotext 读取全文后转述）：
  - 博弈论欺骗的验证基本局限于理论或仿真。图 6 显示，所调研的博弈论欺骗技术绝大多数用仿真模型评估，用真实 testbed 的极少。
  - 已有工作里的攻击者大多是简单攻击者，智能程度不如防守者，这不现实。足够聪明的攻击者能识破欺骗。
  - Stackelberg 框架里“防守者先手”的假设在真实网络中未必成立。
  - 多数工作只考虑侦察阶段。

**博弈论安全总体欠缺对不确定性的处理。** Collins, Xu & Brown，*Game-Theoretic Cybersecurity: the Good, the Bad and the Ugly*【预印本，arXiv 2024，v2 2025】：审查了 80 篇技术论文，认为博弈论大多没有纳入应用所必需的不确定性，在实践中也很少被采用（[arXiv 2401.13815](https://arxiv.org/abs/2401.13815)）。

**超博弈综述。** Trencsenyi, Mensfelt & Stathis【预印本，arXiv 2025】：综述 49 项研究，指出实际应用简化了理论框架，基于 HNF 的模型很少被采用，缺少形式化的超博弈语言，agent 之间的感知错位也还没有研究（[arXiv 2507.19593](https://arxiv.org/abs/2507.19593)）。

**典型的图上超博弈或诱饵布置工作。**
- Kulkarni, Cohen, Kamhoua & Fu【预印本，arXiv 2024】（[arXiv 2407.14436](https://arxiv.org/html/2407.14436v1)）：
  - 实验是网格世界里的诱饵布置。
  - 假设攻击者不知道诱饵存在，在自己的感知博弈里理性行动。
  - 攻击者发现欺骗以后怎样行动被明确列为超出范围。
- 同组的 *A Theory of Hypergames on Graphs for Synthesizing Dynamic Cyber Defense with Deception*：Wiley-IEEE 书章（[arXiv 2008.03210](https://arxiv.org/abs/2008.03210)）。

**真实攻击者数据其实有，只是很少被博弈论论文用上。** Tularosa Study：
- 发表情况：
  - HICSS 2019【已接收】（[ScholarSpace](https://scholarspace.manoa.hawaii.edu/items/f05182cc-6460-410e-a750-e7c17f674be1/full)）。
  - Ferguson-Walter et al.，*Examining the Efficacy of Decoy-based and Psychological Cyber Deception*【已接收，USENIX Security 2021】（[USENIX](https://www.usenix.org/conference/usenixsecurity21/presentation/ferguson-walter)）。
- 规模：130 多名职业红队成员，平均约 8 年经验。
- 主要发现：诱饵加上“告知存在欺骗”对攻击行为影响最大。
- 局限：作者自己写明只有两天时限，也没有在线防守者（[USENIX ;login: 2022](https://www.usenix.org/node/278212)）。

【推断】论文 B 的“欺骗价值”指标如果只在“攻击者不知道有诱饵、也不学习”的设定下计算，审稿人会把它归入上面批评的那一类。引用 Tularosa 作为外部效度锚点，并做“攻击者被告知可能存在诱饵”这一条件，能部分回应。

### 1.6 共性方法学问题：全知攻击者、弱基线、统计不严谨、不开源

**McFadden SoK 的 11 个陷阱及占比**（完全踩中与部分踩中合计；【已接收，USENIX Security 2026】；[arXiv HTML](https://arxiv.org/html/2602.08690v2)）：

| 阶段 | 陷阱 | 占比 | 建议 |
|---|---|---|---|
| 环境建模 | MDP 未讲清（M-MS） | 59.1% | 写清状态、动作、奖励、转移，并开源代码 |
| 环境建模 | 建模错误或违反马尔可夫性（M-MC） | 34.9% | — |
| 环境建模 | 把部分可观测当成完全可观测（M-PO） | 60.6% | 写成 POMDP，用信念或记忆 |
| 训练 | 超参数不报告（T-HR） | 68.2% | 含种子一并报告 |
| 训练 | 不做方差分析（T-VA） | 66.7% | 至少 5 次运行，最好 20–50 次，报告 95% CI、IQR 或 CVaR |
| 训练 | 不展示收敛（T-PC） | 71.2% | — |
| 评估 | 没论证为什么用 DRL（E-AM） | 43.9% | 与传统方法比较 |
| 评估 | 收益其实来自环境设计（E-GA） | 50.0% | 加随机动作基线，在同等信息下比较 |
| 评估 | 环境过度简化（E-EC） | 40.9% | — |
| 部署 | 不现实的信息或能力假设（D-UA） | 28.8% | — |
| 部署 | 不考虑对手和系统演化（D-NS） | 54.6% | 对抗共训练、域随机化、用没见过的策略做迁移测试 |

**统计。**
- Agarwal et al.，*Deep Reinforcement Learning at the Edge of the Statistical Precipice*【已接收，NeurIPS 2021 Outstanding Paper】：运行次数少会放大点估计的不确定性。建议报告区间估计（分层 bootstrap CI）、IQM、性能剖面和改进概率，并提供 rliable 库（[NeurIPS PDF](https://proceedings.neurips.cc/paper_files/paper/2021/file/f514cec81cb148559cf475e7426eed5e-Paper.pdf)；[arXiv 2108.13264](https://arxiv.org/abs/2108.13264)）。
- CAGE 4 审计的“88.9% 方差来自策略采样”是这一点在网络防御领域的直接实例。

**安全 ML 的通用陷阱。** Arp et al.，*Dos and Don'ts of Machine Learning in Computer Security*【已接收，USENIX Security 2022 Distinguished Paper；CACM 有后续版本】：审查了 30 篇顶会论文，总结 10 类陷阱，包括采样偏差、标签不准、数据窥探、伪相关、不恰当的基线、只在实验室评估、威胁模型不当等（[USENIX](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)；[arXiv 2010.09470](https://arxiv.org/abs/2010.09470)）。

**弱基线。**
- McFadden 的 AutoRobust 案例里，随机动作基线表现很强。
- CAGE 4 上启发式胜过 MARL。
- LLM 渗透评测里，同模型的普通 agent 已很强（1.3）。

这几条一起说明，只拿随机或贪心攻击者、或者固定脚本对手做比较，会被认为是在挑软柿子。

**全知攻击者。** NASim 的地址全知假设、Hoffmann 和 Sarraute 的 POMDP 论证、McFadden 的 D-UA，以及 Zhu 综述里“攻击者比防守者笨”的批评，指向同一个问题：攻击者知道什么，必须作为显式变量来建模和报告，不能默认。

**不开源。** 59.1% 的论文没讲清 MDP；CAGE 4 审计发现没有一张对比表写明可比所需的信息；USENIX 和 CCS 已把开放科学 appendix 列为强制（见 2.1）。

---

## 2. 安全与伦理维度

### 2.1 安全四大对攻击方研究的要求（截至 2026-11）

| 会议 | 伦理要求 | 双重用途、攻击类研究 | 开放科学 | 出处 |
|---|---|---|---|---|
| **IEEE S&P 2027** | 每篇投稿必须在 HotCRP 填写伦理字段，没有就写 None 并说明理由；接收后正文要加伦理节；伦理委员会（REC）可建议以伦理理由拒稿 | **新工具或新技术（包括新的攻击方式）**必须讨论可能怎样被滥用、伤害有多大多可能、怎样限制风险、怎样权衡收益；新攻击要讨论发表的危害和披露流程；涉及他人的在线系统要说明是否获得许可 | artifact 强烈鼓励、匿名 | [S&P 2027 CFP](https://sp2027.ieee-security.org/cfpapers.html)；第二轮截稿 2026-11-17 |
| **USENIX Security '27** | 伦理 appendix **不再强制，但强烈鼓励**；共同主席和程序委员会可以伦理理由拒稿；建议参考 2026 版伦理指南 | 没有专门条款 | **Open Science Appendix 强制**：要么给出 artifact，要么明确解释为什么不能给 | [USENIX Sec '27 CFP](https://www.usenix.org/node/321195) |
| USENIX Security '26（对照） | 伦理节强制，并要基于利益相关方分析 | — | artifact 强制，不公开就拒稿 | [secartifacts 2026](https://secartifacts.github.io/usenixsec2026/ethics-open-science)；Davis et al. 利益相关方分析指南【预印本】（[arXiv 2508.14796](https://arxiv.org/abs/2508.14796)） |
| **ACM CCS 2026** | 可能引发伦理问题的论文必须有 Ethical Considerations 一节；IRB 批准既非必要也不总是充分 | 没有专门条款；但允许以“过早发布对抗方法会带来部署风险”为由不公开 artifact，前提是给出理由 | Open Science appendix 强制；贡献依赖实现的必须提供 artifact | [CCS 2026 CFP](https://sigsac.org/ccs/CCS2026/call-for/call-for-papers.html) |
| **NDSS 2027** | 伦理节**可选**，但没处理好伦理问题时不论学术价值都可能被拒；伦理审查委员会把关；推荐参考 Menlo Report | 没有专门条款；高影响漏洞要讨论负责任披露 | 接收后强烈鼓励开源 | [NDSS 2027 CFP](https://www.ndss-symposium.org/ndss2027/submissions/call-for-papers/) |

### 2.2 ML 和 AI 会议

- **NeurIPS 论文清单**（[NeurIPS Paper Checklist](https://neurips.cc/public/guides/PaperChecklist)）：
  - 第 7 项要求支撑主要结论的实验报告误差棒、置信区间或显著性，并说明误差棒是标准差还是标准误。
  - 第 10 项要求讨论潜在的恶意或非预期用途。
  - 第 11 项要求高风险、可双重用途的模型带安全措施发布。
  - 清单答案对伦理审稿人可见。
- **ICLR 2027**：
  - 作者要确认已读 Code of Ethics。
  - 有伦理问题时鼓励写一页以内的伦理声明；强烈鼓励写可复现性声明（[ICLR 2027 Author Guide](https://iclr.cc/Conferences/2027/AuthorGuidelines)）。
  - 被标记的论文由领域主席收集信息、给出不具约束力的建议，必要时送伦理委员会（[AC Guidelines](https://www.iclr.cc/Conferences/2027/AreaChairGuidelines)）。
  - Code of Ethics 的“避免伤害”条款要求超越最低的合法性要求（[ICLR Code of Ethics](https://iclr.cc/public/CodeOfEthics)）。
- **AAAI-27**：可复现性清单强制，并须遵守 AAAI 职业伦理守则（[AAAI-27 CFP](https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/)）。AAAI-28 的规则尚未发布【未核实】。
- IJCAI 2027 和 AAMAS 2028 的伦理条款本轮没有逐一核实【未核实】。

### 2.3 前沿 AI 安全机构和资助方的态度

- **OpenAI**，Preparedness Framework v2（2025-04-15，一手 PDF 已读）（[PDF](https://cdn.openai.com/pdf/18a02b5d-6b67-4cec-ab64-68cdfbddebcd/preparedness-framework-v2.pdf)）：
  - 网络安全是三个追踪类别之一。
  - “High”阈值定义为：模型消除了网络行动规模化的现有瓶颈，例如对合理加固的目标自动化执行端到端网络行动，或自动化发现并利用有实际作战意义的漏洞。
  - 2026 年有新闻称其新模型已无法排除“Critical”级别【二手，未核实】（[PureAI 2026-08](https://pureai.com/articles/2026/08/09/openai-restricts-astra-work-after-cybersecurity-warning.aspx)）。
- **Anthropic**，RSP：当前版本 v3.4（2026-07-08 生效）（[RSP 页面](https://www.anthropic.com/responsible-scaling-policy)）。据二手转述，旧版把“网络行动”列为需要深入研究的能力【二手】。本轮没有读到 v3.4 PDF 里的网络条款【未核实】。
- **Google DeepMind**：
  - Frontier Safety Framework v2 据二手摘要设有 Cyber autonomy 和 Cyber uplift 两类关键能力等级【二手】。
  - Rodriguez et al.，*A Framework for Evaluating Emerging Cyberattack Capabilities of AI*【预印本，arXiv 2025】：以端到端攻击链和瓶颈分析为框架，明确服务于防守方，包括帮助防守方确定缓解措施的优先级，以及用 AI 做对手仿真来支持红队演练（[arXiv 2503.11917](https://arxiv.org/abs/2503.11917)）。
- **欧盟**：GPAI Code of Practice（2025-07-10 发布）的安全章节把网络攻击能力列为四类指定系统性风险之一，只适用于超过系统性风险阈值的模型【二手，CSET 解读】（[CSET](https://cset.georgetown.edu/article/eu-ai-code-safety/)）。
- **美国 NIST AI 800-1**：*Managing Misuse Risk for Dual-Use Foundation Models*，含网络滥用附录，目前看到的是第二版公开草案（2025-01）（[NIST ipd2](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.800-1.ipd2.pdf)）。是否已定稿【未核实】。
- **International AI Safety Report 2026**（2026-02-03）：据多份摘要，AI agent 还不能发动完全自主的端到端攻击，多阶段任务仍然困难，但半自主使用已经出现【二手】（[Inside Privacy 摘要](https://www.insideprivacy.com/artificial-intelligence/international-ai-safety-report-2026-examines-ai-capabilities-risks-and-safeguards/)）。
- **资助方**：DARPA CASTLE 把项目定位为防御工具包，在逼真的网络环境里训练蓝方 agent 对抗 APT，并计划公开基准数据集（[DARPA CASTLE](https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments)）。

### 2.4 对论文定位的含义【推断，基于以上政策】

1. **措辞上**避免使用“自主黑客”“autonomous offensive agent”这类说法，统一写成“仿真内的自适应对手模型，用于评估和训练防御”。可以引用 DeepMind 框架里“AI 对手仿真服务于防守方”的定位。
2. **能力边界写明。**
   - 红方只在 CybORG、MiniCAGE 或隔离靶场的**抽象动作空间**里行动。
   - 不接入任何真实工具链，不产生利用代码或载荷，不在不属于作者的系统上运行。
   - 明确说明这远低于 OpenAI 的 High 阈值所描述的“对加固目标的端到端自动化”，并解释原因：动作是抽象的，靠仿真器的状态机执行。
3. **伦理节一律要写**，即使 USENIX '27、NDSS、ICLR 都是可选，S&P 是强制字段。按利益相关方分析写四块：利益相关方、潜在滥用（例如学到的红方策略能否迁移）、缓解措施、发表决定。
4. **artifact 策略。** 仿真内的红方策略迁移风险低，开源更符合 USENIX 和 CCS 的开放科学要求。如果确实要保留某个组件（例如 LLM 红方的提示词），按 CCS 的条款在 appendix 里写明理由。只开源防守侧不开源红方，会削弱可复现性，审稿人可能质疑。
5. **数据。** 如果用 AIT-LDS 或 LANL 这类公开数据，要遵守使用条款，并声明不做再识别。如果引入人类红队实验（例如复现 Tularosa 式条件），就要走 IRB；S&P 的人类受试者条款要求披露招募、知情同意、报酬等细节。
6. **攻击图本身也有双重用途**：它是一张“可攻击路径地图”。论文 A 应说明攻击图由防守方用自己的遥测计算，不公开真实网络的图。

---

## 3. 公开审稿意见：受阻与替代来源

- **受阻情况**：OpenReview 的 forum 和 API 都要求浏览器挑战，本轮没有读取任何审稿文本。用 WebSearch 限定 `openreview.net` 也没有返回含审稿意见的片段。前轮报告同样记录了 `403 ChallengeRequiredError`。
- **可以从元数据看出的模式**（前轮报告整理）：CTF-Dojo、Rewards Simplified/Beyond Rewards、AutoAdvExBench、CYBERTEAM 等安全应用论文都是先在 ICLR 被拒或 desk reject，后来被 ICML 接收。King et al. 的图 RL 防守者在 ICLR 2026 被 desk reject，后来发表于 DSN 2026。被拒的具体理由仍然未知。
- **替代来源**：领域内作者写的 SoK、审计和研讨会准则，大体反映了这一领域审稿人的关注点：
  - McFadden SoK 的作者群与 CAGE、CybORG++ 社区重叠。
  - CAGE 4 审计。
  - Hicks et al. 的研讨会准则。
  - Arp et al.。

**反复出现的质疑点**【推断，不是审稿原文】：

| # | 质疑点 | 证据来源 |
|---|---|---|
| R1 | 环境不现实，结论不迁移 | E-EC、D-UA；CyberBattleSim 和 NASim 的自我限定；Hicks 准则 |
| R2 | 基线太弱，或者不同信息条件下比较 | E-GA；CAGE 4 启发式更强；普通 agent 基线 |
| R3 | 统计不严谨：种子少、没有置信区间、单次策略抽样 | T-VA；Agarwal；CAGE 4 审计 |
| R4 | 对没见过的对手或拓扑不鲁棒 | D-NS；Beyond CAGE；Trident |
| R5 | 为什么要用学习 | E-AM；前轮报告里“精确增量引擎已存在”的质疑 |
| R6 | 威胁模型和攻击者知识没讲清 | Arp；Hoffmann；Zhu 综述 |
| R7 | 只报 reward，没有操作层指标 | Hicks；Morris |
| R8 | 评分或封装层泄漏隐藏状态 | CAGE 4 审计的忙碌标志 |

---

## 4. 结论：不做清单、必须做清单，以及对照论文 A 和 B

### 4.1 不做清单

| # | 不做 | 理由（证据） | 论文 A | 论文 B |
|---|---|---|---|---|
| N1 | 不把“在 NASim、CyberBattleSim 上训练 RL 攻击 agent 的成功率”当贡献 | 1.1：官方文档自我限定；SoK 的 E-EC、D-UA | 不涉及 | 没有踩，但别用它们做补充实验 |
| N2 | 不在原版 CAGE 2 上只对 B_line/Meander 刷 reward 来宣称防守更好 | 1.2：诱饵缺陷、版本漂移、换红方策略后从 −19.0 掉到 −104.1 | 不涉及 | **高风险**：诱饵是论文 B 的核心机制 |
| N3 | 不把“学习比 MulVAL 或 ThreatWeaver 快 X 倍”当头条 | 1.4：二次时间；740 倍；MulVAL 只占 2.7 s | **可能踩**：如果在摘要里卖速度 | 不涉及 |
| N4 | 不做新的 LLM 进攻基准或 CTF 基准，不在真实工具链上跑 LLM 攻击 agent | 1.3：拥挤、污染；2.3–2.4 的伦理和政策 | 不涉及 | 如果加 LLM 红方，只能放在 CybORG 的抽象接口里 |
| N5 | 不做“攻击者不知道诱饵、也不学习”的单一设定的超博弈；不只用网格世界或几个节点的玩具例子 | 1.5：Zhu 综述；Kulkarni 2024 把攻击者发现欺骗后的行为列为超出范围 | 不涉及 | **高风险** |
| N6 | 不把全知攻击者当主要评估对象 | 1.6：D-UA；NASim 假设；超博弈退化为普通博弈（前轮报告） | 不涉及 | 只当 oracle 基线，计划里已经这样设定 |
| N7 | 不在同一模板的场景之间做“留一场景”就宣称泛化 | Arp 的采样偏差和数据窥探；AIT-LDS 的 8 个测试床由模型驱动生成，只变参数（[Zenodo](https://zenodo.org/records/5789064)；Landauer et al., TDSC 2023） | **已踩到的风险点** | 不涉及 |
| N8 | 不只报单一 reward，不用 3 个以下种子且不给置信区间 | 1.6：T-VA 66.7%；Agarwal；88.9% 采样方差 | 适用于学习部分 | **高风险** |
| N9 | 不在没有人类数据的情况下宣称“对真实攻击者有效” | 1.5：Tularosa 是少数有真实红队数据的研究 | 不涉及 | 只能说“在仿真对手上”；要外推必须引用人类实验并写明局限 |
| N10 | 不开源，或者只开源防守侧 | 2.1 的开放科学条款；CAGE 4 审计 | 适用 | 适用 |

### 4.2 必须做才能过审的清单

| # | 必须做 | 对应质疑 | 论文 A：当前计划 | 论文 B：当前计划 |
|---|---|---|---|---|
| M1 | **威胁模型和攻击者知识显式化**：写清楚谁知道什么，以及攻击图代表谁的感知 | R6 | 写明 M(L) ⊆ M(F\*) ⊆ M(U) 中各层对应的观测假设，图是防守方的感知 | 计划里有 G\*、G_D、G_A 三方，已覆盖。补上攻击者知识怎样随时间更新 |
| M2 | **强基线**：启发式、同等信息条件、不学习的精确方法 | R2、R5 | 要有 M(观测)、ProbLog 手设先验、“沿用上一窗口”、MulVAL 全量重算、ThreatWeaver 原样运行。前轮报告已列，确认全部保留 | 补 CAGE 2 或 CAGE 4 的启发式蓝方（例如 CAGE 4 冠军风格的启发式）和随机蓝方；保留 Stackelberg/Nash 防守者 |
| M3 | **自适应红方和没见过的策略**，训练与评估分开 | R4 | 下游实验如果接入 CybORG，同样适用 | 计划里有“在无诱饵条件下训练、在有诱饵条件下评估”。另加：训练时没见过的红方策略；红方被告知可能存在诱饵（对应 Tularosa 的告知条件） |
| M4 | **环境缺陷处理和封装层审计** | R8、R1 | 检查事实抽取有没有用到测试期才有的信息 | **必须**：用 CybORG++ 修复诱饵缺陷，或在文中写明；审计封装层，确保 G_A 只从红方自己的观测构建（隐藏状态泄漏会让超博弈退化）；做回合顺序敏感性实验 |
| M5 | **统计**：至少 5 个、最好 20 个以上训练种子；多次策略抽样；95% 分层 bootstrap CI 或 IQM（rliable） | R3 | AIT 只有 8 个场景，样本小，要用场景级 bootstrap，并单独报告每个场景的结果 | 适用：训练种子加评估回合，两层方差分开报告 |
| M6 | **操作层指标**：不只报 reward | R7 | 按谓词报告相对 MulVAL 派生事实的精确率和召回率，以及关键资产相关派生事实的召回率 | 计划里有失陷率、失陷时间、欺骗价值、感知差距，已覆盖。再补蓝方动作分布、对正常业务的影响 |
| M7 | **迁移和外部效度**：至少跨一种分布 | R1、R4 | **关键**：AIT 同模板之外，必须跨数据源（LANL 或 CAM-LDS）或用留出的合成生成器族做测试；写明 LANL 的标签偏差 | 跨拓扑或主机规模（MiniCAGE 便于扩展）；可选做 CAGE 4。引用 Tularosa 讨论“对仿真对手有效”和“对人有效”之间的差距 |
| M8 | **为什么要学**的论证 | R5 | 核心是在部分遥测、不完整事实下的推断，不是速度；保留 learning-augmented 作为正确性安全网 | 学习型红方的作用是生成更强的对手，用来检验欺骗的稳健性 |
| M9 | **伦理声明**：利益相关方、滥用、缓解、发表决定 | 2.1–2.4 | 简短写明：防御用途；攻击图有双重用途；数据许可 | **必须**：只在仿真中运行；抽象动作；不接真实工具；红方策略开源与否的理由 |
| M10 | **开放科学 appendix**：代码、环境补丁、种子、checkpoint、评估脚本 | 2.1；CAGE 4 审计 | 适用（MulVAL 规则、事实抽取器、合成生成器） | 适用（CybORG 补丁、三路观测桥接、红蓝策略） |
| M11 | **可复现性和成本报告**（如果用 LLM） | Kapoor | 如果用 LLM 抽取事实，报告成本和留出集 | 如果用 LLM 红方，报告成本、延迟（RL 约快 150 倍），并与 RL 红方同预算比较 |

### 4.3 用户当前计划里最可能踩到的坑（按严重程度）

1. **【论文 B，高】CAGE 2 诱饵缺陷和回合顺序。** 欺骗价值的度量直接依赖诱饵机制，而 CybORG++ 记录了两处诱饵缺陷。McFadden 的案例显示，换回合顺序后 reward 可以从 −17.2 掉到 −72.7。不修复、不做敏感性实验，结论很容易被一条审稿意见否掉。
2. **【论文 B，高】攻击者不学习、不更新感知。** 前轮报告已经提出“训练协议必须保住攻击者的无知”。这个设计本身没错，但要同时提供攻击者察觉欺骗、更新信念的条件，否则会落入 Zhu 综述和 Kulkarni 2024 被批评的模式。
3. **【论文 A，高】AIT 同模板泛化。** 留一场景几乎是分布内测试。必须加跨数据源或留出生成器族的测试，并单独报告 LANL 的标签偏差。
4. **【论文 B，中】只有 reward 和少量种子。** CAGE 4 审计说明，即便是公认的参考防守者，也需要多次策略抽样才可信。
5. **【论文 A，中】速度叙事。** 摘要里只要出现“X 倍”，审稿人就会拿 ThreatWeaver 的 740 倍和 CCS 2006 的二次时间来比。
6. **【A 和 B，中】伦理和开放科学。** 投安全会议（TDSC/TIFS 期刊之外的 CCS/USENIX/S&P）时，伦理节和 artifact 是硬门槛；投 AAAI 时可复现性清单是强制的。

---

## 5. 最大的不确定点

- **没有读到任何审稿原文**（OpenReview 受阻）。“反复出现的拒稿理由”是借 SoK、审计和研讨会准则推断的，不能当作对具体投稿的判断。
- **CAGE 4 结论只部分核实**：“启发式胜过所有 MARL”来自 Wiley 页面的检索摘要和两篇引用它的论文，原文受 403 和 BotStopper 阻挡。
- **2026 年下半年的新材料多为预印本**：CAGE 4 审计（2026-11-10）、CTF-ABACUS、Baselines Before Architecture、Hicks et al. 都还没经过同行评审。Trident 在审，ICLR 2027 的决定 2026-12-16 公布，届时应复查。
- **前沿机构条款**：Anthropic RSP v3.4 的网络条款和 DeepMind FSF 的网络能力等级只有二手信息；关于 OpenAI 新模型达到“Critical”级的报道未核实。
- **USENIX '27 CFP 的两个版本**（网页和 PDF）在日期上有出入；伦理 appendix“不再强制”这一点在网页上已确认。
- **“攻击图 + RL 多发在低档会刊”只是定性观察**，没有做系统的会刊计量。
