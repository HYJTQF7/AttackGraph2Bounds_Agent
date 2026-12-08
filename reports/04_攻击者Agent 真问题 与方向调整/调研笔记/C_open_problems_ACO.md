# C. ACO/ACD 综述、SoK、立场论文列出的开放问题（2021–2026）

> 维度：自主网络作战（ACO）/ 自主网络防御（ACD）领域的综述、SoK、立场论文、挑战赛总结和路线图里列出的开放问题。
> 检索日期：2026-11-14。GitHub 维护状态是当天通过 GitHub REST API 查到的。
> 安全边界：本文只讨论研究问题、问题建模、评估方法和会刊。文中的攻击者 agent 一律指仿真器或靶场里用来评估、训练防御的模拟对手。
> 状态标注：【已接收】指会议或期刊已录用；【预印本】指只有 arXiv；【报告】指智库或政府报告、技术报告；【未核实】指没能读到原文或核实出处。
> 局限说明：本轮检索的后半段触发了全局 WebSearch 次数上限，所以 PSRO/double-oracle 在 ACD 里的最新进展、几篇 2026 预印本的录用状态没能继续查证。下文已逐条标注。

---

## 0. 要点速览

1. **2021–2026 年的主要综述和立场文献，对开放问题的判断高度一致。** 排在最前面的有五个：仿真到真实的差距、跨拓扑和跨对手泛化、对手过于简单（脚本化红方）、评估在统计上不可信，以及缺少自博弈或共同进化。代表文献依次是：CETaS/CSET 2023 路线图、Hicks & Mavroudis 2024 "Beyond games?"、Palmer et al. 综述、Vyas et al. 2023 预印本和 2025 年 CSUR 版、McFadden et al. 2026 SoK、Hicks et al. 2026 "Building Better Environments"。
2. **这些综述和 SoK 几乎都不讨论"攻击图"。** 2026 年最新的两篇方法论文献（SoK 和环境指南）完全没提攻击图。它们反而把"完全掌握网络状态"和"抽象图结构"列为不现实的假设，还警告不要用"magic observations"。少数把 MulVAL 图接入 RL 的工作（Le et al. 2024）在 2026 年被后续论文批评为"静态、预计算"。
3. **对用户论文 A 最有力的接口不是"学习复现 MulVAL"，而是：只用防守方现实可得的遥测，增量地构建攻击图状态，并且给出误差包络。** 这正好对应 SoK 里的 D-UA（不现实假设）、M-PO（部分可观测）、D-NS（非平稳）三个陷阱，也对应环境指南里的"现实观测管线"原则。
4. **"攻击者信念、误判和欺骗"在 ACO 主流综述里只是次要话题，在博弈论和欺骗文献里才是核心话题。** CAGE 2/4 有诱饵动作，CAGE 4 还加了红方的 `DiscoverDeception` 动作，但没有一篇 ACO 综述把"建模攻击者感知"列为头号开放问题。最大的局限有三点：脚本红方会高估欺骗效果；真实攻击者数据只有 Tularosa 这类人类被试研究；超博弈应用大多是简化的玩具模型。2026 年的自适应红方工作已经观察到"规避诱饵"这类涌现行为。
5. **环境格局：** CAGE 2 仍是事实上的基准，通常用 CybORG++/MiniCAGE 修过 bug 的版本。CAGE 4 是多智能体基准，但代码自 2024-04 起基本冻结。Cyberwheel 和 CAGE 4 是 2026 年自适应红方论文的主要测试床。Yawning Titan 已归档，CyberBattleSim 只剩依赖更新。仍在活跃开发的是 NetSecGame、CSLE、CybORG++。新出现的 MAL Simulator（2026 年预印本）原生基于攻击-防御图。
6. **对用户方向的含义：** 论文 B 的超博弈框架能回应"对手真实性""共同进化""欺骗评估"三个开放问题。前提是评估必须换成一组难度递进的自适应红方（"红方梯度"），并且报告可利用度（exploitability）和多种子统计。不建议碰的是：刷 CAGE 排行榜、LLM 与 RL 蓝方的对比、从零造新 gym、真实部署式的 sim-to-real，以及以"攻破 DRL 防御者"为卖点的红队框架。

---

## 1. 检索到的核心文献清单

| # | 文献 | 类型 | 状态与出处 | 年份 |
|---|---|---|---|---|
| L1 | Molina-Markham, Winder, Ridley, "Network Defense is Not a Game" | 立场 | 【预印本】[arXiv 2104.10262](https://arxiv.org/abs/2104.10262)，作者来自 MITRE/NSA | 2021 |
| L2 | Wolk et al. (Apple), "Beyond CAGE: Investigating Generalization of Learned Autonomous Network Defense Policies" | 挑战赛经验 | 【已接收·workshop】NeurIPS 2022 RL4RealLife（[NeurIPS 页面](https://neurips.cc/virtual/2022/58392)；[arXiv 2211.15557](https://arxiv.org/abs/2211.15557)） | 2022 |
| L3 | Vyas, Hannay, Bolton, Burnap, "Automated Cyber Defence: A Review" | 综述 | 【预印本】[arXiv 2303.04926](https://arxiv.org/abs/2303.04926) | 2023 |
| L4 | Vyas, Mavroudis, Burnap, "Towards the Deployment of Realistic Autonomous Cyber Network Defence: A Systematic Review" | 系统综述 | 【已接收】ACM Computing Surveys 58(1):5（[DOI 10.1145/3729213](https://dl.acm.org/doi/10.1145/3729213)），全文 403 未能读到，下文只用摘要（OpenAlex） | 2025 |
| L5 | Lohn, Knack, Burke, Jackson, "Autonomous Cyber Defence: A roadmap from lab to ops" | 路线图 | 【报告】CETaS（Turing）与 CSET（Georgetown）联合发布（[PDF](https://cetas.turing.ac.uk/sites/default/files/2023-06/autonomous_cyber_defence_final_report.pdf)） | 2023 |
| L6 | Palmer, Parry, Harrold, Willis, "Deep Reinforcement Learning for Autonomous Cyber Defence: A Survey" | 综述 | 【预印本】[arXiv 2310.07745](https://arxiv.org/abs/2310.07745)，v3 为 2024-09，89 页 | 2023–24 |
| L7 | Kiely, Bowman, Standen, Moir, "On Autonomous Agents in a Cyber Defence Environment" | CAGE 2 总结 | 【已接收·workshop】第 2 届 Adaptive Cyber Defence workshop 2023（[arXiv 2309.07388](https://arxiv.org/abs/2309.07388)） | 2023 |
| L8 | Hicks & Mavroudis, "Autonomous cyber defence: Beyond games?" | 立场 | 【报告】Turing 技术报告（[PDF](https://www.turing.ac.uk/sites/default/files/2024-07/hicks-mavroudis-2024.pdf)；[Zenodo](https://zenodo.org/records/10974183)） | 2024 |
| L9 | Oesch et al. (ORNL), "The Path To Autonomous Cyber Defense" | 立场 | 【预印本】[arXiv 2404.10788](https://arxiv.org/abs/2404.10788)。PDF 页眉标注为 IEEE Security & Privacy 专题文章，期号【未核实】 | 2024 |
| L10 | Emerson, Bates, Hicks, Mavroudis, "CybORG++" | 环境与基准勘误 | 【预印本】[arXiv 2410.16324](https://arxiv.org/abs/2410.16324) | 2024 |
| L11 | Kiely et al., "Exploring the Efficacy of MARL for ACD: A CAGE Challenge 4 Perspective"，以及同组的 "CAGE challenge 4: A scalable MARL gym for ACD" | 挑战赛 | 【已接收】AAAI-25 39(28):28907–28913（[AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/35158)）；AI Magazine 46(3) e70021（[Wiley](https://onlinelibrary.wiley.com/doi/full/10.1002/aaai.70021)）。出处来自 [CAGE 4 README](https://github.com/cage-challenge/cage-challenge-4)，两篇全文均 403 | 2025 |
| L12 | Claypoole, Cheung, Gehani, Yegneswaran, Ridley, "Interpreting Agent Behaviors in RL-Based Cyber-Battle Simulation Platforms" | CAGE 2 事后分析 | 【已接收·workshop】AICS@AAAI-25（[arXiv 2506.08192](https://arxiv.org/abs/2506.08192)） | 2025 |
| L13 | Landolt et al., "Multi-Agent Reinforcement Learning in Cybersecurity: From Fundamentals to Applications" | 综述 | 【预印本】[arXiv 2505.19837](https://arxiv.org/abs/2505.19837) | 2025 |
| L14 | NCSC Annual Review 2025（AI 章节） | 政府路线图 | 【报告】[NCSC](https://www.ncsc.gov.uk/collection/ncsc-annual-review-2025/chapter-03-keeping-pace-with-evolving-technology/artificial-intelligence) | 2025 |
| L15 | QinetiQ 博客，介绍 ARCD T&E blueprint | 工业评测经验 | 【报告·非同行评审】[QinetiQ, 2025-04-29](https://www.qinetiq.com/en/blogs/rising-cyber-threats-and-workforce-gaps) | 2025 |
| L16 | McFadden, Foley, Bates, Tsingenopoulos, Vyas, Mavroudis, Hicks, Pierazzi, "SoK: The Pitfalls of Deep Reinforcement Learning for Cybersecurity" | SoK | 【预印本】[arXiv 2602.08690](https://arxiv.org/abs/2602.08690)，v2 为 2026-06，未见录用信息 | 2026 |
| L17 | Hicks, Bates, McFadden, …, Ridley, Jones, "Building Better Environments for Autonomous Cyber Defence" | 立场与指南（2025-11 研讨会纪要） | 【预印本】[arXiv 2604.08805](https://arxiv.org/abs/2604.08805) | 2026 |
| L18 | Bates, Hicks, Mavroudis, "Beyond Rewards in Reinforcement Learning for Cyber Defence" | 方法论 | 【预印本】[arXiv 2602.04809](https://arxiv.org/abs/2602.04809) | 2026 |
| L19 | Hammar, "CSLE: A Reinforcement Learning Platform for Autonomous Security Management" | 平台（数字孪生） | 【已接收】MLSys 2026 oral（[arXiv 2604.15590](https://arxiv.org/abs/2604.15590)） | 2026 |
| L20 | Alqahtani & Ahuja, "Secure autonomous cyber defense with LLM agents: A systematic review…" | 系统综述 | 【已接收】Computers & Electrical Engineering 2026（[DOI 10.1016/j.compeleceng.2026.111184](https://www.sciencedirect.com/science/article/abs/pii/S0045790626002569)）。只读到检索摘要，内容【未核实】 | 2026 |
| L21 | Trencsenyi, Mensfelt, Stathis, "A Survey on Hypergame Theory…" | 综述 | 【预印本】[arXiv 2507.19593](https://arxiv.org/abs/2507.19593)，v3 为 2026-07，评述 49 项研究 | 2025–26 |
| L22 | Zhu, Anwar, Wan, Cho, Kamhoua, Singh, "Game-Theoretic and Machine Learning-based Approaches for Defensive Deception: A Survey" | 综述 | [arXiv 2101.10121](https://arxiv.org/abs/2101.10121)。期刊（IEEE COMST）【未核实】 | 2021 |
| L23 | Beltrán López, Gil Pérez, Nespoli, "Cyber Deception: State of the art, Trends, and Open challenges" | 综述 | 【预印本】[arXiv 2409.07194](https://arxiv.org/abs/2409.07194) | 2024 |

此外还用到了以下 2024–2026 年的实证工作作为"进展"的证据，出处在各节给出：Le & Stadler（CNSM 2025）、Hammar 等人（TIFS 2025、NDSS 2026）、MAL Simulator、DeepStage、Trident、"No One Architecture Fits All"、TERLA、KEEP，以及 Tularosa/USENIX Security 2021。

相关 workshop 的现状：
- AutonomousCyber：2024 年随 ACM CCS 举办；2025 年改随 ESORICS 举办，24 篇投稿录用 7 篇，收入 Springer LNCS；2026 年仍随 ESORICS 在罗马举办（[workshop 页面](https://cybersciencelab.com/events/workshop-autonomous-cyber/autonomouscyber-2025)；[Springer 卷](https://link.springer.com/book/10.1007/978-3-032-16165-9)）。
- Adaptive Cyber Defense workshop：2021、2023 年随 IJCAI 或独立举办；2025 年改到 IEEE CAI，2026 年在 IEEE CAI 的编号为 W6-ACD（[ACD 2025](https://sites.google.com/go.spawar.navy.mil/acd2025)；[IEEE CAI 2026](https://www.ieeesmc.org/cai-2026/w4-aml/)）。
- AICS 仍随 AAAI 举办（见 L12）。

---

## 2. 九个共同开放问题：谁提出、证据、最好进展、未解决部分

### 2.1 仿真到真实（sim-to-real）差距

- **谁提出：** 几乎所有文献，包括 L1、L3、L4、L5、L6、L8、L16、L17、L19。
- **证据：**
  - CETaS/CSET 的报告写道，研究团队"no autonomous cyber defence system has been deployed operationally"。该报告把"Transferability"列为部署的四项基本要求之一（另三项是 directability、observability、security）（L5）。
  - Hicks & Mavroudis 指出，基于深度学习的 agent 在真实系统中主动防御的例子"few to no"（L8）。
  - Vyas 2023 发现，开源 gym 全部是仿真，缺少开源的仿真加真实（emulated/real-world）环境（L3）。
  - McFadden SoK 的实验警告，仿真到真实的迁移可能导致灾难性失败和 reward hacking（L16）。
  - QinetiQ 先在 PrimAITE 中训练 agent，再把表现最好的那个放到更真实的 PalisAIDE 中评估，结果"revealed sim-to-real gaps in how environments were configured"（L15）。
  - 2026 年的 ACO gym 论文发现，网络构成的小变化（例如流量协议分布）就会显著降低迁移性。这是 IDS 场景，见 Hürten et al., IEEE CSR 2026（[arXiv 2610.18594](https://arxiv.org/abs/2610.18594)）。
- **最好进展：**
  - Hammar 的 CSLE 先在仿真中学策略，再在接近目标系统功能和时序的仿真加真实"数字孪生"中评估、迭代（L19，MLSys 2026）。
  - NASimEmu 支持仿真训练、仿真加真实部署（ESORICS Workshops 2023，见前一轮笔记）。
  - Cyberwheel 同时提供仿真和仿真加真实两种模式（ORNL，CSET '24，[ORNL 页面](https://www.ornl.gov/publication/towards-high-fidelity-training-environment-autonomous-cyber-defense-agents)）。
  - TERLA 在接入真实 IDS 的仿真加真实网络里做了顾问式原型（[arXiv 2511.09114](https://arxiv.org/abs/2511.09114)；CAMLIS 2025 见前一轮报告）。
  - Hicks 2026 给出一个分解框架：差距由"virtualisation gap"（网络、主机、用户、威胁仿真）和"modelling gap"（时序、观测、动作、奖励）两部分组成（L17）。
- **未解决：** 没有公认的迁移度量（CETaS 的说法是"specific metrics… must be established"）；没有业务网络上的部署证据；仿真加真实环境本身的保真度也缺乏验证。

### 2.2 跨拓扑与跨对手泛化

- **谁提出：** L2、L5、L6、L8、L16、L17。
- **证据：**
  - Beyond CAGE 发现，CAGE 2 的优胜方案换到没见过的网络配置时性能下降；面对一个更弱但没见过的攻击策略，表现同样变差（L2）。
  - CETaS 指出，增删设备或动作在当时"not even clear… since those are currently fixed by the shape of the neural network"（L5）。
  - Hicks & Mavroudis 认为，预训练策略没有直接的办法适配变化的网络配置，GNN 可能是出路（L8）。
  - McFadden 在 MiniCAGE 上的实验：对 B-line 训练的 agent 换成 Meander 测试，得分 −104.1；对 Meander 训练的换成 B-line 测试，得分 −79.0。只调换红蓝行动顺序，得分就从 −17.2 掉到 −72.7（L16）。
- **最好进展：**
  - Entity-based Transformer 能零样本迁移到不同规模的网络（AutonomousCyber@CCS 2024，[arXiv 2410.17647](https://arxiv.org/abs/2410.17647)）。
  - KEEP（King et al.）在 CAGE 4 上用 GNN（DSN 2026，据前一轮报告；[arXiv 2509.16151](https://arxiv.org/abs/2509.16151)）。
  - TERLA（CAMLIS 2025）和 Nyberg & Johnson 的 MPNN（IEEE CSR 2024）。
  - CAGE 4 本身每局随机生成每个区的主机数：1–6 台服务器、3–10 台用户主机（[CAGE 4 README](https://github.com/cage-challenge/cage-challenge-4)）。
- **未解决：**
  - 跨环境泛化。"No One Architecture Fits All"（2026，预印本）发现，红方架构的优劣在 CAGE-4 和 Cyberwheel 之间会完全反转：RL+RL 在 CAGE-4 的成功率是 78.5%，最好的 LLM 配置只有 18.0%；在 1010 台主机的 Cyberwheel 上，LLM 是 55.0%，RL 是 0.0%（[arXiv 2610.00557](https://arxiv.org/abs/2610.00557)）。
  - 目前的泛化都停留在同一个仿真器的拓扑分布之内。
  - 按"前置条件结构"（攻击图）做泛化，没有人测过。

### 2.3 部分可观测

- **谁提出：** L6、L16、L17，以及 CAGE 4 的设计。
- **证据：**
  - SoK 统计了 66 篇论文：30.3% 存在明显的 M-PO 陷阱（把 POMDP 当作 MDP，且没有补救），另有 30.3% 程度较轻（L16）。
  - Palmer 指出，现实的部分可观测对缩小 sim-to-real 差距是必要的，因为蓝方必须主动扫描或监控才能发现红方（L6）。
  - Hicks 2026 认为环境状态"almost never completely known"，要求一条"realistic observation pipeline"，避免"unrealistic 'magic' observations"（L17）。
- **最好进展：**
  - Le & Stadler 给出 CAGE-2 的形式化 POMDP，用粒子滤波维持信念（BF-PPO），结果优于 CAGE-2 排行榜第一的 CARDIFF（CNSM 2025，[arXiv 2509.06539](https://arxiv.org/abs/2509.06539)）。
  - Hammar 等人一直用 POMDP 加信念来建模入侵响应（TNSM 2024，[DOI 10.1109/TNSM.2023.3293413](https://doi.org/10.1109/tnsm.2023.3293413)）。
  - Cyberwheel 的观测由现有检测工具生成，被 Hicks 2026 引为最佳实践（L17）。
- **未解决：** 能扩展到大规模的信念表示；带噪声的、基于真实传感器的观测模型；"观测内容本身可能被欺骗"的情形。最后一点 CETaS 专门提出过，要求测试能检测出"deception in the observation space"（L5）。

### 2.4 网络状态表示（图观测与 GNN 策略）

- **谁提出：** L5、L6、L8、L17。
- **证据：**
  - Palmer 的开放问题 Q1 主张用"system-of-systems + 图数据结构"来表示世界状态，并提醒大网络中的消息聚合可能丢失关键信息。该综述还指出，多数 gym 缺少图观测选项，NASimEmu 是例外（L6）。
  - Hicks 2026 认为聚合向量有局限，推荐按节点分解的输入，配合 GNN 或 attention 以获得置换等变性（L17）。
  - CETaS 举例说，CAGE 2 只有 62 维观测、158 个防御动作，获胜方案只用了其中 36 个动作（L5）。
- **最好进展：** 主机/拓扑图上的 GNN 和 attention 策略已经成为主流，例如 KEEP、Entity-based RL、Attentive Graph Agent（[arXiv 2501.14700](https://arxiv.org/abs/2501.14700)）。DeepStage 用 provenance 图配合 GNN 和 LSTM 估计攻击阶段，已被 IEEE CSR 2026 接收（[arXiv 2603.16969](https://arxiv.org/abs/2603.16969)）。
- **未解决：** 用什么图仍无定论：拓扑图、溯源图，还是因果图或攻击图。Hicks & Mavroudis 提醒，显式因果模型（causal RL）在敌对的真实环境里"likely to grow to unmanageable scales"（L8）。这个提醒同样适用于 MulVAL 类攻击图。

### 2.5 多智能体、自博弈与共同进化

- **谁提出：** L3、L5、L6、L8、L13、L16、L17。
- **证据：**
  - Hicks & Mavroudis 指出，让 Go 和 Stratego 达到超人水平的竞争性自博弈，在现有 gym 中"notably absent"；鲁棒性研究受限于"lack of realistic and problem-aligned two-player zero-sum environments"（L8）。
  - Vyas 2023 发现，支持对抗训练的 gym 很少，开源 gym 里也没有"algorithmic attacks"（L3）。
  - Palmer 认为，在保持收敛性的前提下扩展 Approximate Double Oracle 仍是开放问题（Q6–Q7）（L6）。
  - SoK 统计，34.9% 的论文完全没有处理非平稳性（D-NS），并建议采用共同进化或基于种群的训练（L16）。
- **最好进展：**
  - CAGE 4 引入 MARL：5 个蓝方 agent 之间用 8-bit 消息通信（L11）。
  - Hammar & Stadler 把攻防建模为最优停止博弈并做自博弈（TNSM 2024）。
  - MAL Simulator 让 RL 攻击者对抗 RL 防御者，结果防御者性能"dropped significantly"（[arXiv 2609.16563](https://arxiv.org/abs/2609.16563)，预印本）。
- **未解决：** 大规模的均衡求解和可利用度评估；共同进化的稳定性；防守方之间在带宽受限时的协作。

### 2.6 对手真实性（攻击者模型过于简单）

- **谁提出：** L2、L3、L5、L6、L12、L16、L17。这是被反复点名最多的问题之一。
- **证据：**
  - Palmer 指出，CAGE 用的是基于规则的红方，"Solutions that overfit on the provided Red agents are likely to perform best"（L6）。
  - Claypoole 等人发现，在 CAGE 2 里，诱饵能挡掉最多 94% 本可直接拿到特权访问的利用动作，另有一些关键动作 40%–99% 无效（L12）。这说明对手越脚本化，欺骗的效果就越被放大。
  - CETaS 建议"Determine whether defender agents require attacker agents"，同时要限制进攻性 agent 的能力和扩散（L5）。
  - Hicks 2026 认为固定策略红方只适合早期调试，主张"Move Beyond Fixed Attacker Strategies"和"Consider Generative Green and Red Agents"（L17）。
- **最好进展：**
  - CAGE 4 的红方会随机选择策略，并新增 `DiscoverDeception` 和 `Aggressive Service Discovery` 动作（L11 README）。
  - MiniCAGE 可以训练红方（L10）。
  - 2026 年出现一批 LLM 或 RL 驱动的自适应红方评估框架，例如 Trident（[arXiv 2608.04317](https://arxiv.org/abs/2608.04317)）、"No One Architecture Fits All"，以及 CAGE 4 上的分层 LLM-RL 红队框架（[arXiv 2605.17075](https://arxiv.org/abs/2605.17075)），全部是预印本。Trident 报告，自适应红方会涌现"decoy avoidance"这类脚本红方没有的行为；它的"平均降低 522%"这个指标的定义需要读原文确认。
- **未解决：** 红方行为缺乏真实攻击者数据的锚定；没有办法验证学出来的红方是否像真实的 TTP；进攻能力的扩散风险（L5）。

### 2.7 评估指标与基准可信度

- **谁提出：** L6、L10、L16、L17、L18。
- **证据：**
  - SoK 评审了 66 篇论文（2018–2025），平均每篇有 5.8 个陷阱，每篇至少 2 个。其中 57.6% 没有做任何多次运行的方差分析，31.8% 完全没报告超参数，42.4% 没展示策略已收敛（L16）。
  - CybORG++ 在 CAGE 2 里发现三类 bug：动作无效（例如诱饵识别错误）、奖励计算不一致、蓝方观测可见性下降。这些 bug 会导致不可复现（L10）。
  - Palmer 主张把可利用度（exploitability）作为标准指标，并提问：现有方法的可利用度有多高（Q8）（L6）？
  - Hicks 2026 主张不能只看平均回报，要做多种子统计和系统层面的行为评估，并引用 Goodhart 定律（L17）。
  - Bates 等人提出基于真值的评估方法，并发现稀疏奖励反而训练更可靠、策略风险更低（L18）。
- **最好进展：** MiniCAGE/CybORG++ 修复了 CAGE 2 的 bug，并把训练加速到约 1000 倍。SoK 对每个陷阱给出了建议，例如至少 5 次运行，最好 20 次以上，报告置信区间，加上随机策略基线。
- **未解决：** 没有公共排行榜，CybORG++ 把它列为未来工作；可利用度评估成本很高；红方也没有公共基准，Vyas 2023 指出没有公开的红方挑战赛（L3）。

### 2.8 可解释性与信任

- **谁提出：** L3、L4、L5、L14、L23。
- **证据：**
  - Vyas 2023 发现，CAGE 1/2 的优胜方案都"no… form of explainability"（L3）。
  - Vyas 2025 CSUR 把"agent explainability"列为首要研究空白之一（L4）。
  - NCSC 联合 MITRE 和 Turing 制定的基础研究计划，路线图涵盖"evaluation, explainability, assurance, and adversary modelling"四项实验（L14）。
  - 欺骗综述发现，没有一篇文章讨论欺骗中所用 AI 的可解释性和鲁棒性（L23 §VII-G）。
- **最好进展：** Foley et al. 在 CybORG 上做了事后解释（CAMLIS 2022，[arXiv 2306.09318](https://arxiv.org/abs/2306.09318)）；Claypoole 等人对 CAGE 2 agent 做了行为解释（L12）；C-MADF 用因果图约束动作，并把不确定的案例升级给人工处理（[arXiv 2604.04442](https://arxiv.org/abs/2604.04442)，预印本）。
- **未解决：** 在已检索范围内，没有找到测量运维人员信任的用户研究；解释是否忠实于模型，也没人验证过。

### 2.9 安全与人在环

- **谁提出：** L5、L6、L8、L14、L15。
- **证据：**
  - CETaS 讨论了 human-machine teaming、directability（可被人改向或终止）、"securing the securers"，以及进攻性 agent 的扩散风险（L5）。
  - Palmer 的 Q5 问：agent 该在何时、以何种方式把人拉进决策，又不让人过载（L6）？
  - Hicks & Mavroudis 认为，DRL 策略的脆弱性是"both an open problem and a prerequisite"（L8）。
  - QinetiQ 的 T&E blueprint 分六个阶段，以风险为导向（L15）。
- **最好进展：**
  - Hammar、Alpcan、Lupu 的 LLM 事件响应规划，给出了有界的幻觉概率（NDSS 2026，[arXiv 2508.05188](https://arxiv.org/abs/2508.05188)）。
  - 稀疏奖励能产生风险更低的策略（L18）。
  - AutonomousCyber 2025 收录了 "Adversarial Evasion against Autonomous Cyber Defence Agents"（Meijer, Vyas, Mavroudis, Juarez）。
  - TERLA 的顾问式部署原型。
- **未解决：** 自主等级的划分和保证（assurance）标准；形式化的安全约束；人机交接的协议。

### 2.10 附：两个被单独点名的问题

- **时间与异步：** Hicks & Mavroudis 指出，现有环境都是离散回合制，而 SMDP 上的 DRL"not currently practical"（L8）。Hicks 2026 明确写"turn-based modelling should be avoided"，除非行动顺序确实明确（L17）。CAGE 4 已引入动作持续时间；R3ACE（Turing）在真实网络上做连续时间训练，但 L17 认为它"only demonstrated on a very small problem space"。
- **奖励设计：** 见 L18 和 L17 的 §4.3.4。核心观点是：密集的工程化奖励会诱导 agent"game"任务。

### 汇总表

| 开放问题 | 主要提出者 | 2026 年最好进展 | 仍未解决 | 与用户 A/B 的相关度 |
|---|---|---|---|---|
| sim-to-real | L5, L8, L16, L17, L19 | CSLE 数字孪生；NASimEmu；Cyberwheel；PrimAITE→PalisAIDE | 迁移度量、部署证据 | A 中等（用真实日志数据集）；B 低 |
| 跨拓扑与跨对手泛化 | L2, L5, L8, L16 | GNN/Entity 策略；CAGE 4 随机拓扑 | 跨环境泛化、结构化先验 | A、B 都高 |
| 部分可观测 | L6, L16, L17 | Le & Stadler 的 POMDP+粒子滤波 | 现实传感器模型、观测被欺骗 | **A 最高**；B 高 |
| 状态表示 | L5, L6, L17 | 拓扑图、溯源图上的 GNN | 用哪种图；因果模型规模 | **A 高** |
| 多智能体、自博弈、共同进化 | L3, L6, L8, L16, L17 | CAGE 4 MARL；Hammar 自博弈；MAL Simulator | 可利用度、均衡扩展 | **B 高** |
| 对手真实性 | L2, L5, L6, L12, L16, L17 | 2026 年的自适应 LLM/RL 红方框架 | 真实数据锚定 | **B 最高** |
| 评估可信度 | L6, L10, L16, L17, L18 | CybORG++ 修复、SoK 清单 | 排行榜、可利用度 | A、B 都必须做到 |
| 可解释性与信任 | L3, L4, L5, L14 | 事后解释、因果约束 | 用户研究 | A、B 中等（推导链天然可解释） |
| 安全与人在环 | L5, L6, L8, L15 | 有界幻觉、风险更低的奖励 | 保证标准 | 低 |

---

## 3. 重点分析

### 3.1 文献怎么看"攻击图作为 agent 的世界模型、状态抽象、对手信念"

**综述层面：攻击图基本缺席。**
- McFadden SoK 和 Hicks 2026 环境指南是 2026 年最新的两篇方法论文献，正文都没有讨论攻击图（L16、L17）。
- SoK 反而把"assuming perfect knowledge of the network state in ACD"和"network defense on abstract graph structures"列为 D-UA，即不现实的假设（L16）。
- SoK 的 E-GA 陷阱要求，性能提升必须证明来自学到的策略，而不是 MDP 设计里额外给的信息。具体做法是与"信息量和动作能力相同"的基线比较（L16）。
- Palmer 只泛泛地提出"图结构化的世界状态"，没有点名攻击图（L6）。
- Vyas 2023 只在参考文献里出现了几篇 attack graph + RL 的渗透测试工作，以及 Bayesian attack graph 上的 POMDP（L3）。
- Hicks 2026 推荐用 PDDL 前置条件来生成动作掩码（L17 §4.3.3）。这是对"前置条件逻辑"最接近的正面表态，而 MulVAL 的交互规则在形式上正是前置条件和后果规则。

**把 MulVAL 或其他攻击图接入 RL/POMDP 的工作，以及它们受到的评价：**

| 工作 | 做法 | 状态 | 评价与局限 |
|---|---|---|---|
| Le et al., "Automated APT Defense Using Reinforcement Learning and Attack Graph Risk-based Situation Awareness" | 把 MulVAL 攻击图的风险编码为 RL 状态，配 11 个缓解动作 | 【已接收·workshop】AutonomousCyber '24（ACM，第 23–33 页；[OpenReview dblp 记录](https://openreview.net/forum?id=d7gnO6rvsk)） | DeepStage（CSR 2026）批评它依赖"static, precomputed graphs generated by tools such as MulVAL"，抽象粗糙、对时间不敏感，因而过于保守、收敛慢；作为基线复现时，F1 为 0.728，DeepStage 为 0.887（[arXiv 2603.16969](https://arxiv.org/abs/2603.16969)） |
| Nyberg & Johnson, "Training Automated Defense Strategies Using Graph-based Cyber Attack Simulations" | 在 MAL 攻击图上训练 RL 防御者 | 【已接收·workshop】WOSOC@NDSS 2023（[PDF](https://www.ndss-symposium.org/wp-content/uploads/2023/09/wosoc2023-23006-paper.pdf)） | 能泛化到不同攻击策略，但攻击图变大后性能下降 |
| Nyberg et al., "The MAL Simulator" | 基于攻击-防御图的仿真器，模型参数来自 CRATE 靶场的仿真加真实数据 | 【预印本】2026-09（[arXiv 2609.16563](https://arxiv.org/abs/2609.16563)） | RL 攻击者对 RL 防御者时防御"dropped significantly"；在已检索范围内，是唯一原生使用攻击图的 ACD 环境 |
| Miehling, Rasouli, Teneketzis，Bayesian attack graph 上的 POMDP 防御 | 在攻击图上维护对攻击者进度的信念 | 【已接收】MTD@CCS 2015 / IEEE TIFS 2018（见前一轮笔记） | 攻击图是给定且精确的，不确定性只在攻击者位置上 |
| Cody et al., "A Layered Reference Model for Penetration Testing with RL and Attack Graphs" | 渗透测试方向的立场论文 | 【预印本】[arXiv 2206.06934](https://arxiv.org/abs/2206.06934) | 认为主要障碍是表示和锚定（grounding），并指出"no consensus view on the representation" |
| Kulkarni & Fu，图上超博弈 | 攻击图上的标签误判 | IJCAI 2020 等（见前一轮报告） | 他们指出攻击图和攻击树隐含"双方都知道博弈"的假设，刻画不了欺骗带来的信息不对称（[arXiv 2008.03210](https://arxiv.org/abs/2008.03210)） |

**归纳。** ACO 社区对攻击图的隐含评价可以概括为三条：
1. 精确、静态、全知的攻击图被视为"给 agent 塞信息"，属于 D-UA 或 E-GA 风险，而不是贡献。
2. 只要攻击图来自现实可观测的数据、能随时间更新，并且与同等信息量的拓扑图 GNN 基线比较后仍有优势，它就能回应 2.3 和 2.4 的开放问题。可惜还没有人这样做过。
3. "因果或攻击模型规模失控"是现成的审稿质疑（L8）。MulVAL 的多项式规模和增量维护，正是回应这一质疑的技术点。

上一轮报告的结论"把 MulVAL 图转成 RL 状态的工作只有 Le 等人一篇，而且图是静态的"，本轮没有找到反例。本轮补充的是：2026 年已经有已接收论文明确把"静态 MulVAL"当作需要超越的基线（DeepStage）。

### 3.2 "攻击方的信念、误判、欺骗"是否被 ACO 文献视为重要开放问题

**在 ACO 主流综述里，它是次要问题。**
- CETaS 只在测试要求里提到"deception in the observation space"（L5）。
- Palmer 把 stealth 列为值得研究的特性（L6）。
- Hicks & Mavroudis 以 Stratego 为例说明"deception is part of any good strategy"，但没有把它列成独立的挑战（L8）。
- Vyas 2023 把"蓝红双方都能发起欺骗"列为 agent 的需求 A.6.4（L3）。
- Hicks 2026 的环境指南完全没讨论防御性诱饵（L17）。
- 环境层面，CAGE 2 和 CAGE 4 都有诱饵动作，CAGE 4 还新增了红方的 `DiscoverDeception`（L11）。也就是说，欺骗是 ACO 环境里的一个"功能"，不是一个"研究议程"。

**在博弈论和欺骗文献里，它是核心问题。**
- Zhu et al. 2021 写道"the effect of intelligent attackers with high deception detectability has not been studied"，并指出很多博弈模型只做理论分析，没有放进现实的网络环境（L22）。
- Beltrán López 等人列出的开放挑战包括：欺骗指标没有标准，各研究自定参数、无法比较（§VII-B）；stealth 几乎不出现在文献里（§VII-D）；AI 欺骗缺乏可解释性和鲁棒性（§VII-G）（L23）。
- 超博弈综述（49 项研究）发现，实际部署"often rely on simplified or flattened models"，缺少形式化的超博弈语言，而"human-agent / agent-agent misalignment"仍未被探索（L21）。

**主要局限：**
1. **只有玩具例子或简化模型。** 见 L21；Kulkarni & Fu 系列也停留在小规模图上的精确综合。
2. **评估用的是脚本红方，欺骗效果被高估。** 诱饵能挡掉最多 94% 的特权利用（L12），而自适应红方会学会规避诱饵（Trident）。
3. **真实攻击者行为数据极少。** 主要来源是 Tularosa：130 多名职业红队员，2×2 设计（是否部署诱饵 × 是否告知存在欺骗），结论是"诱饵 + 告知存在欺骗"对攻击行为的影响最大（Ferguson-Walter et al., USENIX Security 2021，[USENIX](https://www.usenix.org/conference/usenixsecurity21/presentation/ferguson-walter)）。Major et al. 提议用逆强化学习，从专家表现数据中推断攻击者效用和可被欺骗打断的决策点（IJCAI-ACD 2021，[arXiv 2109.00066](https://arxiv.org/abs/2109.00066)）。此外，MITRE 的 Mirage 在仿真和仿真加真实环境中，评估针对 AI 搜索/规划型对手的欺骗（Annals of Telecommunications 2024，[DOI 10.1007/s12243-024-01018-4](https://doi.org/10.1007/s12243-024-01018-4)）。
4. **主流 ACD 文献里，与"信念误设"最接近的是 Hammar 等人的 conjectural online learning**（TIFS 2025，[DOI 10.1109/TIFS.2025.3558600](https://doi.org/10.1109/tifs.2025.3558600)）。但它处理的是防守方对攻击者模型的误设，不是攻击者对网络的误判。

**对用户的启示：**
- Tularosa 的 2×2 设计可以直接映射到超博弈和贝叶斯博弈的区分。"有诱饵、不告知"对应攻击者无知（unaware），属于超博弈；"有诱饵、告知"对应攻击者持有关于诱饵的共同先验，属于贝叶斯博弈。
- 用户可以在 CybORG 里用 agent 红方复现这个 2×2：一个因素是诱饵是否存在，另一个因素是红方的假设空间里有没有"诱饵"、能否使用 `DiscoverDeception`。这样就有了一个与真实人类实验结构同构的仿真设计，可以部分回应"缺乏真实数据"的质疑。这是本笔记的推断，不是文献原话。

### 3.3 环境与基准现状（GitHub API 数据，取于 2026-11-14）

| 环境 | 维护方 | 最近活动 | 状态判断 | 主要特点与代表性 |
|---|---|---|---|---|
| CybORG（主仓库） | TTCP CAGE | 最后 push 为 2024-06-03 | 冻结 | 仿真；有闭源的仿真加真实模式（L3） |
| CAGE 2 | TTCP CAGE | 最后一次实质代码修复在 2022-08；之后只有 README 更新 | 冻结，但仍是事实上的基准 | Le & Stadler 称它为"an accepted benchmark"（CNSM 2025）。必须使用 CybORG++ 修过 bug 的版本 |
| CybORG++ / MiniCAGE | Turing | 2025-08 合并 RL 训练集成；2026-01 只有许可证更新 | 低频维护 | 修复了 CAGE 2 的 bug，约快 1000 倍，可训练红方（L10） |
| CAGE 4 | TTCP CAGE | 代码最后一次修改在 2024-04（加入 torch_geometric）；2025-10 只更新了引用 | 冻结 | MARL、随机拓扑、动作持续时间、诱饵加 `DiscoverDeception`、任务阶段；AAAI-25 加 AI Magazine（L11） |
| Cyberwheel | ORNL | 2025-08 | 低频 | 仿真加真实；观测由检测工具生成，被 L17 引为最佳实践；是 2026 年红方论文的主要测试床 |
| PrimAITE | Dstl ARCD / QinetiQ | GitHub 最后 push 为 2025-03 | 低频（可能还有其他发布渠道，未核实） | 更高保真的仿真；QinetiQ 称已有 20 多个项目在用（[QinetiQ 新闻](https://www.qinetiq.com/en/news/qinetiq-releases-primaite-software-to-support-evolution-of-cyber-defence-agents)） |
| Yawning Titan | Dstl | 已归档（2024-05） | 停止维护 | 抽象图仿真器（L3、L17） |
| CyberBattleSim | Microsoft | 2026-08 只有依赖升级 | 维护模式 | 偏进攻方向；有人加过欺骗扩展（[arXiv 2108.13980](https://arxiv.org/abs/2108.13980)） |
| NASimEmu | 个人维护 | 2024-09 | 低频 | 偏进攻；支持仿真到仿真加真实的迁移 |
| NetSecGame（AI Dojo） | CTU Stratosphere | 2026-08 | **活跃** | 2026-01 发布 v0.1.0；该版本里防守方不是 agent，而是"omnipresent"检测者（[博客](https://www.stratosphereips.org/blog/2026/1/25/netsecgame-a-framework-for-training-and-evaluating-ai-agents-in-network-security-environments)） |
| CSLE | Hammar | 2026-09 | **活跃** | 仿真加数字孪生；MLSys 2026（L19） |
| MAL Simulator | KTH | 2026-09 发布预印本 | 新出现 | 基于攻击-防御图，数据来自 CRATE 靶场 |
| NetForge_RL | — | 2026-04 发布预印本 | 新出现【未核实】 | 连续时间 POSMDP 加图 MARL（[arXiv 2604.09523](https://arxiv.org/abs/2604.09523)，只读到检索摘要） |
| ACO gym（CSR 2026） | Hürten et al. | 2026 | 新出现 | 高保真仿真加真实，面向 IDS 数据生成 |

**代表性判断：**
1. 社区里没有公认的"最具代表性"环境。L17 不排名，只把 Cyberwheel（观测基于检测工具）和 NASimEmu（经过仿真加真实验证）举为最佳实践。
2. CAGE 2 仍然是最常被引用的基准，因为可比性最好，但前提是使用 CybORG++ 修过 bug 的版本。
3. CAGE 4 在 MARL、随机拓扑和欺骗检测动作上最接近用户论文 B 的需求，但代码已冻结，红方是有限状态脚本。
4. 2026 年的自适应红方研究同时使用 CAGE 4 和 Cyberwheel，说明"单一环境"的结论已经不被接受。
5. 上一轮报告的判断"没有任何环境逐时间步提供 MulVAL 式的真值攻击图"仍然成立。MAL Simulator 是最接近的，但它基于 MAL，不是 MulVAL/Datalog。

---

## 4. 结论：对照论文 A、B 给出"保留 / 调整 / 不做"

### 4.1 用户的工作正好能回应的开放问题，以及怎样的实验才算回应

| 开放问题 | 由谁回应 | 回应的论点 | 必须有的实验（缺了就不算回应） |
|---|---|---|---|
| 部分可观测与现实观测管线（2.3；L16 的 M-PO、D-UA；L17 的 "no magic observations"） | **A** | 攻击图状态只用防守方可得的遥测构建；M(L) ⊆ M(F\*) ⊆ M(U) 给出可审计的误差包络 | 1）在 CybORG 中只用蓝方观测构建 F̂，与仿真器内部状态得到的 F\* 做事实级 P/R 对比，并报告推导出的目标覆盖率；2）按传感器覆盖率和噪声分档扫描；3）在 AIT-LDS/LANL 上做同样的事实级评估 |
| 非平稳与静态攻击图的局限（2.5；L16 的 D-NS；DeepStage 对 Le et al. 的批评） | **A**（增量部分） | 增量维护可以消除"static, precomputed"的批评 | 比较静态 MulVAL、精确增量（ThreatWeaver）和学习式增量三种设置，看它们对下游蓝方决策的影响，包括延迟、陈旧度和回报；在 CAGE 4 的动作持续时间设定下测量更新延迟 |
| 状态表示（2.4；L17 的分解观测） | **A**（衔接 B） | 攻击图是按前置条件组织的结构化状态，与拓扑图互补 | 必须按 E-GA 设计等信息量消融：同样的原始观测分别喂给拓扑图 GNN 和攻击图 GNN；另设随机策略基线和 oracle 攻击图上界 |
| 对手真实性与共同进化（2.5、2.6） | **B** | 超博弈把"红方感知 G_A"显式化，可以区分欺骗价值来自红方无知还是来自红方能力弱 | 用一组难度递进的红方梯度：脚本红（B_line/Meander/有限状态机）→ 不放诱饵训练出的 RL 红 → 能用 `DiscoverDeception` 的感知欺骗红 → （可选）LLM 红。每一级报告欺骗价值 Δ（相对于 oracle 红），以及近似最佳反应得到的可利用度（Palmer Q8） |
| 欺骗评估缺乏标准（3.2；L23 §VII-B；L21） | **B** | "欺骗价值 = oracle 与误感知红方之间的防守效用差"本身就是一个可复用的指标 | 在至少两个环境中定义并报告这一指标，加上 CAGE 4，比如 CAGE 2 修复版加 CAGE 4，或 CAGE 4 加 MAL Simulator；在仿真中复现 Tularosa 的 2×2 设计 |
| 评估可信度（2.7） | A、B 都要 | 不是贡献，而是准入门槛 | 至少 20 个种子，报告 95% 置信区间和学习曲线，加随机基线，两种行动顺序都测，使用 CybORG++ 修复版，同时报告系统层面的行为指标（L16、L17） |
| 可解释性（2.8） | A、B 次要 | MulVAL 的推导链本身就是动作理由 | 只做案例研究和"解释与真值推导是否一致"的定量检验；不声称提升了用户信任 |

### 4.2 用户方向里应补上的内容

1. **自适应红方梯度和"保持无知"的训练协议**（对应 2.6、3.2）。没有这一项，论文 B 会被 Palmer 的"overfit to provided Red agents"和 Trident 的"规避诱饵"两条证据直接击穿。
2. **跨拓扑和跨环境评估**（对应 2.2）。AIT-LDS v2 的 8 个场景出自同一模板，要做留一场景交叉验证，再加跨数据集测试。仿真侧至少用 CAGE 4 的随机拓扑，再加第二个环境。
3. **等信息量消融**（对应 E-GA）。要证明收益来自"学习加结构"，而不是"给了 agent 更多信息"。
4. **POMDP 和信念基线**。把 Le & Stadler 的 BF-PPO（CNSM 2025）作为蓝方的强基线；把 Hammar 等人的 conjectural learning（TIFS 2025）作为"模型误设"相关工作的对照。
5. **时间维度**。在 CAGE 4 的动作持续时间设定下报告增量更新的延迟，回应 L8 和 L17 对回合制的批评。
6. **研究伦理声明**。红方 agent 只在仿真中训练和使用，不发布可迁移的进攻策略，回应 CETaS 对进攻 agent 扩散的担忧（L5）。

### 4.3 热闹但不建议碰的方向

| 方向 | 理由 |
|---|---|
| 设计新的 PPO/MARL/GNN 架构去刷 CAGE 2/4 排行榜 | 非常拥挤；SoK 证明结果对脚本红方和行动顺序高度敏感（L16）；CAGE 代码已冻结 |
| LLM 蓝方与 RL 蓝方的对比，或"用 LLM 设计奖励、蒸馏 RL" | 2025–2026 年已有多篇：Castro et al.（IEEE CAI 2025 workshop，[arXiv 2505.04843](https://arxiv.org/abs/2505.04843)）、IDEAL 2025 的对比章节（Chowdhry et al.）、[arXiv 2511.16483](https://arxiv.org/abs/2511.16483)、[arXiv 2607.28826](https://arxiv.org/abs/2607.28826) |
| 从零造新的通用 gym 或数字孪生 | L17 明确写"Implementing a bespoke mid-fidelity simulation should be approached with caution"；维护负担大（Yawning Titan 已归档，CybORG 已冻结）。可以做的是小型桥接层，例如 CybORG 状态到 MulVAL 事实的映射，作为公开资产 |
| 以真实网络部署为主张的 sim-to-real | 需要 CSLE 级别的基础设施（L19），与用户的资产不匹配；只做"真实日志数据集上的事实级评估"即可 |
| 以"攻破 DRL 防御者"为卖点的 LLM 红队框架 | 2026 年已有 Trident 等多篇；带两用风险；只把它当评估对手 |
| 人类被试的欺骗实验或运维人员信任研究 | 需要伦理审批和红队员样本；用仿真复现 Tularosa 的设计结构代替 |
| 声称"收敛到超博弈纳什均衡"或"形式化超博弈语言" | 前一轮报告已论证学习型 agent 只能声称"在各自感知博弈内做最优反应"；形式化语言是 L21 列出的空白，但偏离用户资产 |
| 连续时间 SMDP 的 DRL 理论 | 开放但很难（L8），与用户方向关系不大 |

### 4.4 保留、调整、不做的汇总

| 决策 | 内容 | 理由 |
|---|---|---|
| **保留** | A：在原始事实层做概率学习，用 MulVAL 保证健全性，并给出单调包络 | 直接回应 2026 年 SoK 和环境指南最强调的"现实观测、拒绝全知假设"；这一点在综述里没有竞争者 |
| **保留** | B：G\*/G_D/G_A 三方感知，以 oracle 红作为欺骗价值的参照 | 回应"对手真实性""欺骗评估无标准""超博弈只有玩具模型"三个空白 |
| **调整** | A 的卖点从"学会复现 MulVAL"改为"把部分可观测遥测变成带误差界的增量攻击图状态"；必须加一个下游蓝方决策实验和等信息量消融 | 否则会落入 E-GA 和 D-UA 陷阱，审稿人会问"为什么不直接用 GNN 处理拓扑" |
| **调整** | B 的主评估环境改为或加入 CAGE 4（`DiscoverDeception`、随机拓扑、MARL），用 CAGE 2 修复版或 MiniCAGE 做开发，再加第二个环境验证；红方使用梯度设计；报告可利用度 | CAGE 4 的欺骗检测动作正好用来检验"红方从无知变为知情"；单一环境的结论已经不被接受 |
| **调整** | 统计协议按 SoK 执行：至少 20 个种子、置信区间、两种行动顺序、随机基线 | 这是准入门槛 |
| **不做** | 刷排行榜、LLM 与 RL 对比、造新 gym、真实部署、红队攻破框架、人类被试实验、均衡收敛声称 | 见 4.3 |

### 4.5 最大的不确定点

1. **ACO 审稿人是否会接受"攻击图作为状态"。** 综述和 SoK 都没有背书，而且有已接收论文明确把静态 MulVAL 当作被超越的基线。论文 A 要成立，取决于等信息量消融的结果，这是一个需要实验回答、目前没有任何文献能预判的问题。
2. **CAGE 4 的代码已冻结，红方又是有限状态脚本。** 改造红方的工作量和可比性风险都未知。Cyberwheel 和 MAL Simulator 可以作为备选，但前者维护频率低，后者只是预印本。
3. **多篇关键证据只是预印本。** McFadden SoK、Hicks 2026、Trident、MAL Simulator、"No One Architecture" 都是预印本，2027–2028 年间结论可能变化。Vyas 2025 CSUR 和 CAGE 4 AI Magazine 的全文没有读到，PSRO/double-oracle 在 ACD 里的最新进展也因检索上限没能核实。
