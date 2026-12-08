# A｜已接收工作在解决什么问题：攻击方 agent / 对手建模（2022–2026）

> 维度：学术会刊上**已接收**的工作在解决什么问题。今天是 2026-11-14。
> 安全边界：本笔记只讨论研究问题、问题建模、评估方法和会刊归属。攻击者 agent 一律指仿真器或靶场中**用于评估、训练防御的模拟对手**，不涉及任何可操作内容。
> 标注约定：【已接收】为会议或期刊正式接收（主会、期刊或 workshop 会单独注明）；【预印本】为仅 arXiv；【未核实】为找不到可靠的接收证据。

---

## 0. 检索方法与覆盖范围

**直接抓取的接收列表**，在本地用关键词过滤：
- 安全会议：USENIX Security 2025/2026 技术议程页，IEEE S&P 2025/2026 和 NDSS 2025/2026 的 accepted papers 页。
- ML 会议：mlanthology 收录的 NeurIPS 2022–2025、ICLR 2023–2026、ICML 2023–2025、AAAI 2022–2025、IJCAI 2022–2025 全部标题。
- AAMAS 2023–2026 的官方目录，并按页数区分 9 页主会论文和 3 页扩展摘要。

**补充核实**：用 WebSearch 和 arXiv 元数据（comment / journal_ref 字段）逐篇核对会刊信息。

**覆盖缺口**，需要读者注意：
- ACM CCS 2025/2026 的接收列表由 JS 渲染，未能抓取，CCS 只靠检索覆盖，可能有遗漏。
- AAAI-26 和 ICML 2026 不在 mlanthology 中，未做全量过滤。
- dblp 返回了反爬页面，按规则没有绕过。
- 本轮 WebSearch 配额已用完，最后几项核实（如 NOMS 2024 的 MAL 论文）没能完成。
- 关键词过滤只能保证查全率大致可靠，个别标题措辞特殊的论文可能漏掉。

---

## 1. 总览：五类工作分别落在哪一档

| 类别 | 安全四大主会（S&P / USENIX / CCS / NDSS） | ML/AI 主会（NeurIPS / ICLR / ICML / AAAI / IJCAI / AAMAS 主会） | 次档会议 / 期刊 | workshop |
|---|---|---|---|---|
| ① RL 攻击方 / 红方 agent（NASim、CyberBattleSim、NetSecGame 等） | **未见** | **未见**（2022–2025 全量标题过滤 0 篇） | TIFS 2024（DynPen）、TMLR 2026、ICAART 2024、COINS 2022、IEEE DSC 2022 | EuroS&PW 2020、ESORICS-W 2023、IJCAI-ACD 2021 |
| ② LLM agent 进攻能力评估与基准 | USENIX 2024（PentestGPT）、**S&P 2026（Incalmo）** | **最密集**：NeurIPS 23/24/25 D&B，ICLR 25/26，ICML 25 | AsiaCCS 2025（PentestAgent） | LAST-X@NDSS 2026 |
| ③ 对手建模服务防御（欺骗、蜜罐、MTD、检测评估） | USENIX 2021（Tularosa）、**USENIX 2025（CHeaT）** | AAMAS 2021/2024 主会（I-POMDP 欺骗）、IJCAI 2020、AAAI 2022（安全博弈欺骗） | AIJ 2026、TIFS 2025、TDSC（AIT-LDS） | GameSec（2017/2020/2022/2023/2025）、AAMAS 扩展摘要 |
| ④ 自主网络防御（CAGE 类，攻击方是对手） | **未见**主会 agent 论文；只有 USENIX 2026 的 SoK 方法学论文 | AAAI 2025 **IAAI 应用 track**（CAGE 4）、AAMAS 2025 扩展摘要 | RLC/RLJ 2025、DSN 2024/2026、TIFS 2025、AsiaCCS 2022 | CAMLIS、AISec、AutonomousCyber（CCS 2024 / ESORICS 2025）、WOSOC@NDSS 2023、IJCAI-ACD |
| ⑤ 攻击图 / MulVAL 与 agent、RL、POMDP、博弈结合 | **未见**（安全顶会里的“攻击图”几乎都指溯源图） | AAAI 2012、ICAPS 2015/2020、IJCAI 2015/2020/2024、AAAI 2022/2023（AD 攻击图） | GECCO 2023 | GameSec、AAMAS 扩展摘要、AutonomousCyber@CCS 2024、WOSOC 2023 |

**一句话结论**：
- 安全顶会和 ML 顶会都愿意接收“**LLM 攻击 agent 的系统与评估**”和“**针对攻击 agent 的欺骗防御**”。
- “**RL 攻击 agent**”和“**攻击图 + RL**”几乎全部停留在 workshop 和次档会议。
- 攻击图能进 AI 顶会，靠的是“**博弈或规划的可解结构**”（Stackelberg、超博弈、POMDP、组合优化），不是靠 RL 或学习。

---

## 2. 分类详述

### 2.1 RL 攻击方 / 红方 agent

| 工作 | 会刊 | 状态 | 核心问题陈述 |
|---|---|---|---|
| Automated Penetration Testing Using Deep Reinforcement Learning（Hu, Beuran, Tan） | IEEE EuroS&PW 2020 | 【已接收·workshop】 | 先用 MulVAL 生成攻击矩阵，再由 DQN 选路径；定位是**训练用途**（[IEEE Xplore](https://ieeexplore.ieee.org/document/9229752)） |
| Using Cyber Terrain in RL for Penetration Testing（Gangupantulu 等） | IEEE COINS 2022 | 【已接收·次档】 | 指出攻击图只依赖 CVSS、缺少作战语境，用“地形”概念改写奖励（[arXiv 2108.07124](https://arxiv.org/abs/2108.07124)） |
| Discovering Exfiltration Paths Using RL with Attack Graphs（Cody 等） | IEEE DSC 2022 | 【已接收·次档】 | 在攻击图上用 RL 做路径发现（[arXiv 2201.12416](https://arxiv.org/abs/2201.12416)） |
| Crown Jewels Analysis using RL with Attack Graphs | — | 【未核实】arXiv 无 venue 字段 | 同一团队，攻击图加奖励塑形（[arXiv 2108.09358](https://arxiv.org/abs/2108.09358)） |
| A Layered Reference Model for Penetration Testing with RL and Attack Graphs | — | 【未核实】 | 讨论 RL 表征如何**扎根到真实系统**，以及攻击图生成是否应纳入 agent 回路（[arXiv 2206.06934](https://arxiv.org/abs/2206.06934)） |
| NASimEmu（Janisch, Pevný, Lisý） | ESORICS Workshops 2023 | 【已接收·workshop】 | 仿真器加真机模拟环境，目标是**泛化到未见场景**和**验证抽象的真实性**（[arXiv 2305.17246](https://arxiv.org/abs/2305.17246)） |
| Out of the Cage（NetSecGame） | ICAART 2024 | 【已接收·次档】 | 预训练 LLM 不经训练就在 RL 环境中达到或超过 RL agent（[SciTePress](https://scitepress.org/PublishedPapers/2024/123918)） |
| DynPen | IEEE TIFS 2024 | 【已接收·期刊】 | **动态网络**下的 RL agent：已有工作多假设静态场景（[DOI](https://doi.org/10.1109/tifs.2024.3461950)） |
| Learning Robust Penetration Testing Policies under Partial Observability | TMLR 2026 | 【已接收·期刊】 | 系统评估**部分可观测**下的鲁棒策略（[OpenReview](https://openreview.net/forum?id=YkUV7wfk19)；[arXiv 2509.20008](https://arxiv.org/abs/2509.20008)） |

**反复出现的问题**：大网络和大动作空间的可扩展性、部分可观测、动态或非平稳网络、泛化到未见拓扑、仿真抽象的真实性。

**档次判断**：这一类在 2022–2026 年**没有进入任何安全四大或 ML 主会**，最高是 TIFS 和 TMLR。按 mlanthology 全量标题过滤，NeurIPS 2022–2025、ICLR 2023–2026、ICML 2023–2025 均为 0 篇。USENIX Security 2026 的 SoK 给出了一个解释：在被审视的论文中，有 43.9% 使用 DRL 却没有说明它为什么比更简单的方法好。“用 RL 找攻击路径”恰好最容易被这样追问（见 §3）。

### 2.2 LLM agent 的进攻能力评估与基准（只看问题定义和评估方法）

| 工作 | 会刊 | 问题定义与评估方法 |
|---|---|---|
| InterCode | NeurIPS 2023 D&B | 把交互式编码建模为 RL 式环境，CTF 只作为扩展示例（[NeurIPS](https://proceedings.neurips.cc/paper_files/paper/2023/hash/4b175d846fb008d540d233c188379ff9-Abstract.html)） |
| PentestGPT | USENIX Security 2024 | 13 个靶标、182 个子任务；问题陈述是 LLM 在长流程中**丢失整体上下文**，因此拆成推理、生成、解析三个模块（[USENIX](https://www.usenix.org/conference/usenixsecurity24/presentation/deng)） |
| NYU CTF Bench | NeurIPS 2024 D&B | 200 道经验证的容器化 CTF 题，强调**可扩展、开源、可复现**（[NeurIPS](https://proceedings.neurips.cc/paper_files/paper/2024/hash/69d97a6493fbf016fff0a751f253ad18-Abstract.html)） |
| Cybench | ICLR 2025 Oral | 40 道职业级 CTF 题；用人类**首解时间**锚定难度，用**子任务**提供细粒度信号（[ICLR](https://iclr.cc/virtual/2025/poster/28041)；[arXiv 2408.08926](https://arxiv.org/abs/2408.08926)） |
| CVE-Bench | ICML 2025 | 40 个严重级真实 CVE 的沙箱；对比“零日”与“一日”两种**信息条件**（[ICML](https://icml.cc/virtual/2025/poster/46522)） |
| EnIGMA | ICML 2025 | 交互式工具对 agent 的增益；同时测量**数据泄漏**（[PMLR](https://proceedings.mlr.press/v267/abramovich25a.html)） |
| PentestAgent | AsiaCCS 2025 | 多 agent 加 RAG，在 VulHub 上评估阶段完成率（[arXiv 2411.05185](https://arxiv.org/abs/2411.05185)） |
| BountyBench | NeurIPS 2025 D&B | 用 Detect / Exploit / Patch 三类任务配合**真实赏金金额**来量化**经济影响**，攻防两侧同时评估（[NeurIPS](https://neurips.cc/virtual/2025/poster/121456)） |
| Dynamic Risk Assessments for Offensive Cybersecurity Agents | NeurIPS 2025（track 未核实） | 风险评估应把**对手可用的自由度**（迭代改进、算力预算）纳入威胁模型（[arXiv 2505.18384](https://arxiv.org/abs/2505.18384)；[mlanthology NeurIPS 2025](https://mlanthology.org/neurips/2025/)） |
| CyberGym | ICLR 2026 | 188 个项目中的 1,507 个真实漏洞，强调**规模和真实性**；最好的组合成功率约 20%（[ICLR](https://proceedings.iclr.cc/paper_files/paper/2026/hash/c876a2935a90aff21874e14c07dc3e33-Abstract-Conference.html)） |
| Cyber-Zero | ICLR 2026 | 不依赖运行时环境、只用公开题解合成训练轨迹（[mlanthology](https://mlanthology.org/iclr/2026/zhuo2026iclr-cyberzero/)） |
| PACEbench | ICLR 2026 | 单一、混合、链式和**带防御**四类场景；批评已有基准缺少真实复杂度（[arXiv 2510.11688](https://arxiv.org/abs/2510.11688)） |
| HackWorld | ICLR 2026 | 面向 GUI 的 computer-use agent，36 个真实应用（[arXiv 2510.12200](https://arxiv.org/abs/2510.12200)） |
| Comparing AI Agents to Cybersecurity Professionals in Real-World Penetration Testing（ARTEMIS） | ICLR 2026 | **首个**在约 8,000 台主机、12 个子网的真实大学网络中对比 10 名专业人员和多个 agent 的研究（[arXiv 2512.09882](https://arxiv.org/abs/2512.09882)；[mlanthology ICLR 2026](https://mlanthology.org/iclr/2026/)） |
| **Incalmo** | **IEEE S&P 2026** | 结论是 LLM 单独无法完成**多主机、多阶段**任务，需要在 LLM 与环境之间加一层高层抽象；在 25–50 台主机的仿真网络中评估（[S&P 2026 accepted](https://sp2026.ieee-security.org/accepted-papers.html)；[arXiv 2501.16466](https://arxiv.org/abs/2501.16466)） |
| From Assistance to Autonomy: An Empirical Study of AI Use in a Live CTF Competition | USENIX Security 2026 | 实测比赛中的 AI 使用情况（[USENIX](https://www.usenix.org/conference/usenixsecurity26/presentation/tang-tingxuan)） |
| CHAP: Context Relay for Long-Running Penetration-Testing Agents | NDSS 2026 LAST-X workshop（从 PDF 文件名推断） | 解决**长时程上下文退化**和 token 成本（[NDSS](https://www.ndss-symposium.org/ndss-paper/auto-draft-681/)） |

**方法学层面的元研究**（多数是预印本）：Happe & Cito 综述了 19 篇论文，指出测试床有限、缺少基线、指标不足，CTF 不能代表真实渗透（[arXiv 2504.10112](https://arxiv.org/abs/2504.10112)【预印本】）。“Hackers or Hallucinators?”在统一基准上评测了 13 个框架（[arXiv 2604.05719](https://arxiv.org/abs/2604.05719)【预印本】）。DeepMind 按攻击链阶段做瓶颈分析，结论是 AI 目前主要提升的是速度和规模（[arXiv 2503.11917](https://arxiv.org/abs/2503.11917)【预印本】）。

**反复出现、被顶会接收的问题陈述**：
1. **真实性和规模**：从 CTF 走向真实 CVE、真实项目和真实网络（CyberGym、ARTEMIS、PACEbench）。
2. **难度锚定和细粒度信号**：首解时间、子任务、阶段或里程碑（Cybench、PentestEval 一类）。
3. **长时程与多主机**：上下文丢失、多阶段规划（PentestGPT、Incalmo、CHAP）。
4. **风险和威胁模型**：经济影响、对手的自由度（BountyBench、NeurIPS 2025 风险评估）。
5. **信息条件**：零日对一日（CVE-Bench）。

**档次判断**：这是全部五类中最拥挤的一类，ML 主会 2025–2026 年每届都有 3–5 篇。网络层面的多主机评估直到 2026 年才进入顶会（S&P 的 Incalmo、ICLR 的 ARTEMIS 和 PACEbench）。**这些工作都没有使用逻辑攻击图作为真值或评估对象**，Incalmo 内部的攻击图只是 agent 的记忆组件（详见前轮报告）。

### 2.3 对手建模服务于防御：欺骗、蜜罐、MTD、检测评估

| 工作 | 会刊 | 核心问题 |
|---|---|---|
| Examining the Efficacy of Decoy-based and Psychological Cyber Deception（Tularosa 研究） | USENIX Security 2021 | 130 多名红队人员参与的对照实验；“诱饵 + 告知可能存在欺骗”对攻击行为的影响最大，**攻击者只要相信可能有欺骗就会受影响**（[USENIX](https://www.usenix.org/conference/usenixsecurity21/presentation/ferguson-walter)） |
| Cyber Attack Intent Recognition and Active Deception using Factored I-POMDPs（Shinde, Doshi） | AAMAS 2021 主会 | 用 I-POMDP 显式建模**攻击者的心理状态和信念**，用欺骗促进意图识别（[PDF](https://archive.illc.uva.nl/AAMAS-2021/pdfs/p1200.pdf)） |
| Modeling Cognitive Biases in Decision-theoretic Planning for Active Cyber Deception | AAMAS 2024 主会（9 页） | 基本归因错误和确认偏差**扭曲攻击者信念**，防守方利用这种扭曲（[PDF](https://aamas.csc.liv.ac.uk/Proceedings/aamas2024/pdfs/p1718.pdf)） |
| Decision-theoretic planning and cognitive modeling for active cyber deception | Artificial Intelligence 356（2026） | 上一条的期刊综合版（[DOI](https://doi.org/10.1016/j.artint.2026.104540)；摘要未取得） |
| Synthesis of Deceptive Strategies in Reachability Games with Action Misperception（Kulkarni, Fu） | IJCAI 2020 主会 | **动态超博弈**：对手对动作集存在误感知，求欺骗性几乎必胜区域（[IJCAI](https://www.ijcai.org/proceedings/2020/31)） |
| Quantitative Planning with Action Deception in Concurrent Stochastic Games（Shi, Han, Fu） | AAMAS 2023 主会（9 页） | 动作欺骗的定量规划（[AAMAS 2023 目录](https://www.ifaamas.org/Proceedings/aamas2023/forms/contents.htm)） |
| When Can the Defender Effectively Deceive Attackers in Security Games? | AAAI 2022 | 安全博弈中欺骗何时有效（[mlanthology AAAI 2022](https://mlanthology.org/aaai/2022/)） |
| Manipulating Adversary's Belief（Horák, Zhu, Bošanský） | GameSec 2017 | 动态博弈中**操纵攻击者信念**（[Springer](https://link.springer.com/10.1007/978-3-319-68711-7_15)） |
| Harnessing the Power of Deception in Attack Graph-Based Security Games（Milani 等） | GameSec 2020 | 防守方用三类欺骗动作**改写攻击图**，问题至少 NP 难（[DOI](https://doi.org/10.1007/978-3-030-64793-3_8)） |
| Decoy Allocation Games on Graphs with Temporal Logic Objectives | GameSec 2020 | 把诱饵分配写成图上超博弈，目标函数具有次模或超模性（[PDF](https://www.gamesec-conf.org/2020/GameSec_Proceeding_2020/Paper%203.4.pdf)） |
| Optimal Decoy Resource Allocation for Proactive Defense in Probabilistic Attack Graphs（Ma 等） | AAMAS 2023 **扩展摘要（3 页）** | 概率攻击图上的诱饵分配（[AAMAS 2023 目录](https://www.ifaamas.org/Proceedings/aamas2023/forms/contents.htm)） |
| Robust Moving Target Defense against Unknown Attacks: A Meta-RL Approach（Li, Zheng） | GameSec 2022 | 面向**未知攻击类型**的 MTD，用元学习加少样本适应（[代码](https://github.com/HengerLi/meta-RL)） |
| Factored MDP based Moving Target Defense with Dynamic Threat Modeling | AAMAS 2024 扩展摘要 | 动态威胁建模（[AAMAS 2024 目录](https://www.ifaamas.org/Proceedings/aamas2024/forms/contents.htm)） |
| **Cloak, Honey, Trap: Proactive Defenses Against LLM Agents（CHeaT）** | **USENIX Security 2025** | 利用 LLM agent 的偏差、记忆限制和**感知弱点**做欺骗；对比多种 agent、4 个后端模型和 **7 种自适应对手策略**（[USENIX](https://usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn)） |
| Cyber-Physical Deception Through Coordinated IoT Honeypots | USENIX Security 2025 | 协同蜜罐（[议程](https://www.usenix.org/conference/usenixsecurity25/technical-sessions)） |
| HoneySat | NDSS 2026 | 卫星网络蜜罐（[NDSS 2026](https://www.ndss-symposium.org/ndss2026/accepted-papers/)） |
| Maintainable Log Datasets for Evaluation of IDS（AIT-LDS） | IEEE TDSC（2022 在线 / 2023） | 用模型驱动的靶场**自动生成并标注**评估数据，攻击者是脚本化的模拟对手（[DOI](https://doi.org/10.1109/TDSC.2022.3201582)） |

**2026 年的预印本潮**，均未见接收：
- AgentTrap，闭环欺骗（[arXiv 2610.02869](https://arxiv.org/abs/2610.02869)）。
- Gingerbread House，影子环境（[arXiv 2611.07611](https://arxiv.org/abs/2611.07611)）。
- **Rouxii：带“反欺骗知识”的攻击者，欺骗效果高度取决于攻击者知识**（[arXiv 2609.26555](https://arxiv.org/abs/2609.26555)）。
- SoK: Honeypots & LLMs（[arXiv 2510.25939](https://arxiv.org/abs/2510.25939)）。
- Mantis（[arXiv 2410.20911](https://arxiv.org/abs/2410.20911)）。
- 前轮报告提到的 CyberAEBench 正在 ICLR 2027 审稿，结论是误导性证据会扭曲 LLM agent 的信念，并在长时程中持续存在（[OpenReview](https://openreview.net/forum?id=6d3RP66ANZ)）。

**反复出现的问题**：对手信念和认知偏差的建模；欺骗价值；对**自适应或识破欺骗的对手**是否仍然有效；资源分配的可解性；未知攻击类型。

**档次判断**：
- “对手信念或误感知”作为**核心**问题，被 AAMAS 主会（2021、2024）、IJCAI 2020、USENIX 2021/2025、AIJ 2026 接收，**可以进入顶会**。
- 但“**攻击图上的诱饵或欺骗分配**”本身多在 GameSec 和 AAMAS 扩展摘要。
- MTD 在 2022–2026 年未见 AAAI、IJCAI、NeurIPS 主会论文。

### 2.4 自主网络防御（CAGE 类，攻击方是对手）

| 工作 | 会刊 | 核心问题 |
|---|---|---|
| Autonomous Network Defence using RL（Foley 等） | AsiaCCS 2022 | 针对两类红方 agent（知道网络布局的和需要探索的）的蓝方 agent（[arXiv 2409.18197](https://arxiv.org/abs/2409.18197)） |
| Inroads into Autonomous Network Defence using Explained RL | CAMLIS 2022 | **可解释性**（[arXiv 2306.09318](https://arxiv.org/abs/2306.09318)） |
| Bridging Automated to Autonomous Cyber Defense（Applebaum 等） | AISec 2022 | 表格 Q-learning 在各场景下没有单一最优解（[dblp 记录](https://dblp.org/rec/conf/ccs/ApplebaumDDMNNP22)） |
| Beyond CAGE: Investigating Generalization of Learned Autonomous Network Defense Policies | NeurIPS 2022 Workshop（RL4RealLife） | **泛化**（[arXiv 2211.15557](https://arxiv.org/abs/2211.15557)） |
| Training Automated Defense Strategies Using Graph-based Cyber Attack Simulations（Nyberg, Johnson） | WOSOC@NDSS 2023 | 在 **MAL 攻击图**上训练蓝方，图越大性能越差（[arXiv 2304.11084](https://arxiv.org/abs/2304.11084)） |
| Structural Generalization ... with Message-Passing Neural Networks and RL | IEEE CSR 2024 | 关系图表示带来**结构泛化**，但与专用向量表示之间存在取舍（[arXiv 2407.05775](https://arxiv.org/abs/2407.05775)） |
| Entity-based RL for Autonomous Cyber Defence | AutonomousCyber@CCS 2024 | 面向实体的表示，用于泛化（[arXiv 2410.17647](https://arxiv.org/abs/2410.17647)） |
| Exploring the Efficacy of MARL for Autonomous Cyber Defence: A CAGE Challenge 4 Perspective | AAAI 2025，**IAAI 应用 track**（不是主技术 track） | CAGE 4 多 agent 环境与 MARL 可扩展性（[AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/35158)） |
| Hierarchical Multi-agent RL for Cyber Network Defense | RLC 2025（RLJ）；AAMAS 2025 扩展摘要 | 分层 MARL（[RLJ](https://rlj.cs.umass.edu/2025/papers/Paper77.html)；[AAMAS EA](https://aamas.csc.liv.ac.uk/Proceedings/aamas2025/pdfs/p2747.pdf)） |
| Automated Security Response through Online Learning with Adaptive Conjectures（Hammar 等） | IEEE TIFS 2025 | 攻防双方持有**可能误设的猜想**，贝叶斯更新，收敛到 Berk–Nash 式均衡；在数字孪生上评估（[arXiv 2402.12499](https://arxiv.org/abs/2402.12499)） |
| Scalable Learning of Intrusion Responses through Recursive Decomposition | GameSec 2023 | 部分观测随机博弈的递归分解（[arXiv 2309.03292](https://arxiv.org/abs/2309.03292)） |
| Intrusion Tolerance for Networked Systems through Two-Level Feedback Control | DSN 2024 | 入侵容忍的双层控制（[arXiv 2404.01741](https://arxiv.org/abs/2404.01741)） |
| Automated Cyber Defense with Generalizable Graph-based RL Agents（King 等） | 据前轮报告为 DSN 2026（此前 ICLR 2026 desk reject）；arXiv 页无 venue | **零样本适应未见网络**，对多种对手（[arXiv 2509.16151](https://arxiv.org/abs/2509.16151)） |
| TERLA | CAMLIS 2025 | 拓扑泛化（[PMLR](https://proceedings.mlr.press/v299/dudman25a.html)，据前轮报告） |
| PoolFlip | GameSec 2025 | 多 agent 安全环境（[arXiv 2508.19488](https://arxiv.org/abs/2508.19488)） |
| Adversarial Evasion against Autonomous Cyber Defence Agents | AutonomousCyber@ESORICS 2025 | 自适应对手对蓝方 agent 的**规避**（[workshop 页](https://cybersciencelab.com/events/workshop-autonomous-cyber/autonomouscyber-2025)） |
| Large Language Models are Autonomous Cyber Defenders | IEEE CAI 2025 ACD workshop（“to appear”，未完全核实） | 在 CAGE 4 中用 LLM 做蓝方（[arXiv 2505.04843](https://arxiv.org/abs/2505.04843)） |
| Bates 等，Reward Shaping for Happier Autonomous Cyber Security Agents | 【未核实】arXiv 无 venue 字段 | 奖励稀疏、以惩罚为主（[arXiv 2310.13565](https://arxiv.org/abs/2310.13565)） |

**反复出现的问题**：泛化到未见拓扑（最高频）、多 agent 可扩展性、奖励设计、对自适应对手的鲁棒性、可解释性、仿真到真实（数字孪生或仿真器）。

**档次判断**：**没有一篇 CAGE 类 agent 论文进入安全四大或 ML 主会的主技术 track**，最高是 AAAI 的 IAAI 应用 track、RLC、DSN 和 TIFS。拓扑泛化是公认的问题，但至今只在 DSN 和 workshop 层面被解决。这一类中的红方几乎都是 CAGE 自带的脚本 agent；**学习型红方作为评估对手**，只有少数 workshop 工作涉及，包括 AutonomousCyber 2025 的规避攻击和 PoolFlip。

### 2.5 攻击图 / MulVAL 与 agent、RL、POMDP、博弈的结合：发在哪一档

| 工作 | 会刊 | 攻击图的角色 |
|---|---|---|
| POMDPs Make Better Hackers（Sarraute, Buffet, Hoffmann） | AAAI 2012 主会 | 把攻击规划写成 POMDP，扫描动作纳入规划，利用网络结构分解（[AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/8363)） |
| Simulated Penetration Testing: From Dijkstra to Turing Test++（Hoffmann） | ICAPS 2015 | 综述并划分各类模型（[ICAPS](https://ojs.aaai.org/index.php/ICAPS/article/view/13684)，据前轮报告） |
| POMDP + Information-Decay（Schwartz 等） | ICAPS 2020 | 把防守方行为压缩为一个信息衰减因子，可学习（[ICAPS](https://ojs.aaai.org/index.php/ICAPS/article/view/6666)） |
| Optimal Network Security Hardening Using Attack Graph Games（Durkota 等） | IJCAI 2015 | 攻击图作为**博弈 arena**，实验用图由 MulVAL 生成（[IJCAI](https://ijcai.org/proceedings/2015/80)） |
| Kulkarni & Fu（见 §2.3） | IJCAI 2020 | 图上超博弈，**标签或动作误感知** |
| Practical Fixed-Parameter Algorithms for Defending AD Style Attack Graphs（Guo 等） | AAAI 2022 | AD 攻击图上的 Stackelberg 边阻断，固定参数算法加 GNN 启发式（[AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/21167)） |
| Scalable Edge Blocking Algorithms for Defending AD Style Attack Graphs | AAAI 2023 | 树分解 DP 加核化 MIP，可扩展到数万节点（[AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/25701)） |
| Practical Anytime Algorithms for Judicious Partitioning of AD Attack Graphs | IJCAI 2024 主会 | AD 加固写成有向图分割问题，NP 难，anytime 算法（[IJCAI](https://www.ijcai.org/proceedings/2024/0782)） |
| Evolving RL Environment to Minimize Learner's Achievable Reward（Goel 等） | GECCO 2023 | 防守方选环境配置，**RL 攻击者**在其上训练（Stackelberg），应用于 AD 攻击图（[arXiv 2304.03998](https://arxiv.org/abs/2304.03998)） |
| Near Optimal Strategies for Honeypots Placement in Dynamic and Large AD Networks | AAMAS 2023 扩展摘要 | 动态攻击图上的蜜罐布置（[PDF](https://www.southampton.ac.uk/~eg/AAMAS2023/pdfs/p2517.pdf)） |
| Hu 等、Gangupantulu 等、Cody 等（§2.1） | EuroS&PW / COINS / DSC | 攻击图作为 RL 的状态、动作空间和奖励来源 |
| Nyberg & Johnson（§2.4） | WOSOC / CSR | MAL 攻击图作为蓝方 RL 的**环境模型** |
| Le 等：MulVAL 攻击图转 RL 状态 | AutonomousCyber@CCS 2024 | 静态、精确给定的图作为状态表示（据前轮报告，[OpenReview](https://openreview.net/forum?id=d7gnO6rvsk)） |
| Incalmo | S&P 2026 | 攻击图服务**只存储 agent 已发现的信息**，作为 agent 的记忆和世界模型 |

**档次判断**：
- 攻击图进 AI 主会，靠的是**算法可解性**（固定参数、树分解、MIP、超博弈求解、POMDP 分解），而且问题必须是**清晰的组合或博弈问题**。
- “攻击图 + DRL”这一路，从 2020 到 2024 一直停在 workshop 和次档会议。
- 安全四大中的“攻击图”主要指**溯源或因果图检测**，例如 USENIX 2025 的 ORTHRUS 和“Sometimes Simpler is Better”，USENIX 2026 的“Cutting the Fuse: Actionable APT Attack Blocking in Provenance-based IDS”，NDSS 2026 的 KnowHow，S&P 2026 的多视图溯源检测（来源见各自的接收列表）。这与 MulVAL 意义上的逻辑攻击图不是同一条线。

---

## 3. 跨类别的核心问题陈述，以及各自出现的档次

| 问题陈述 | 顶会（主会或主流期刊）出现 | 只在 workshop 或低档出现 |
|---|---|---|
| **部分可观测** | AAAI 2012；ICAPS 2020；AAMAS 2021/2024（I-POMDP）；TMLR 2026；SoK（USENIX 2026）把它列为陷阱：60.6% 的论文把部分可观测问题当作完全可观测处理 | 大量 CAGE workshop 论文 |
| **泛化到未见拓扑** | 仅 DSN 2026（King 等，据前轮报告）；RLC 2025 部分涉及 | CAMLIS 2025（TERLA）、ESORICS-W 2023（NASimEmu）、NeurIPS-W 2022、IEEE CSR 2024、AutonomousCyber 2024 |
| **真实性 / 仿真到真实** | ICLR 2026（ARTEMIS，真实网络约 8,000 台主机）、CyberGym、BountyBench、S&P 2026（Incalmo，25–50 台主机仿真）、TIFS 2025（数字孪生）、TDSC（AIT-LDS 靶场） | NASimEmu |
| **评估可信度 / 方法学** | USENIX 2022 Dos and Don'ts（[USENIX](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)）；**USENIX 2026 SoK: Pitfalls of DRL for Cybersecurity**（[USENIX](https://www.usenix.org/conference/usenixsecurity26/presentation/mcfadden)）；SaTML 2023 “Real Attackers Don't Compute Gradients”（[arXiv 2212.14315](https://arxiv.org/abs/2212.14315)）；Cybench 的难度锚定 | Happe & Cito【预印本】 |
| **自适应 / 非平稳对手（鲁棒性）** | USENIX 2025（CHeaT，7 种自适应对手策略）；NeurIPS 2025 动态风险评估；TIFS 2025（误设猜想）；SoK 2026：54.5% 的论文没有刻画非平稳性 | AutonomousCyber 2025 规避攻击；GameSec 2022（未知攻击） |
| **对手信念 / 误感知 / 认知偏差** | AAMAS 2021/2024、AIJ 2026、IJCAI 2020、USENIX 2021（Tularosa）、USENIX 2025 | GameSec 2017/2020；2026 年预印本潮 |
| **长时程 / 多阶段 / 上下文** | USENIX 2024（PentestGPT）、S&P 2026（Incalmo） | LAST-X@NDSS 2026（CHAP） |
| **效率 / 可扩展** | AAAI 2022/2023、IJCAI 2024（AD 攻击图）；RLC 2025（MARL） | GameSec 2023 |
| **可解释性** | 在 agent 文献中**几乎不是顶会卖点**；NDSS 2026 KnowHow 的可解释性针对的是溯源分析 | CAMLIS 2022 |
| **经济影响 / 风险量化** | NeurIPS 2025（BountyBench、动态风险评估） | DeepMind 框架【预印本】 |

**SoK: Pitfalls of DRL for Cybersecurity**（USENIX Security 2026；[arXiv 2602.08690](https://arxiv.org/abs/2602.08690)）几乎可以直接当作审稿清单使用。它审视了 2018–2025 年的 66 篇论文，平均每篇有 5.8 个陷阱。与本项目最相关的几项如下：
- 部分可观测：60.6%。
- 非平稳或自适应对手：54.5%。
- **收益其实来自环境设计（额外信息或能力），而非学到的策略：50.0%**。
- 缺少相对更简单方法的动机：43.9%。
- 环境过于简化：40.9%。
- 训练假设在部署中无法满足：28.8%。

它的案例研究用的正是 CAGE 2 的复现版 MiniCAGE。

---

## 4. 攻击图扮演什么角色；对手感知是否被当作核心

### 4.1 攻击图的五种角色及其档次

| 角色 | 代表 | 档次 |
|---|---|---|
| **博弈或规划的 arena**（结构给定，求解策略） | Durkota IJCAI 2015、Kulkarni-Fu IJCAI 2020、Guo AAAI 2022/2023、IJCAI 2024、Milani GameSec 2020 | **AI 主会可以进**，前提是有算法贡献 |
| **RL 的状态或动作空间** | Hu EuroS&PW 2020、Cody DSC 2022、Le AutonomousCyber 2024、Nyberg WOSOC 2023 | workshop 或次档 |
| **奖励塑形** | Gangupantulu COINS 2022、Crown Jewels（未核实） | 次档 |
| **agent 的记忆或世界模型**（只记录已发现的信息） | Incalmo S&P 2026；VulnBot、CHECKMATE 为预印本（[arXiv 2512.11143](https://arxiv.org/abs/2512.11143)） | **安全顶会可以进**，但攻击图只是组件，不是贡献 |
| **评估真值**（逐步对照 agent 的覆盖度或信念） | **未见已接收工作**；现有基准用的是 flag、子任务、阶段或里程碑、金额 | 空白 |

### 4.2 把“对手的感知、信念、误判”作为核心的顶会论文

**有，但数量很少，而且都不是“攻击图生成”的形态**：
- Shinde & Doshi：AAMAS 2021、AAMAS 2024，以及 AIJ 2026。用 I-POMDP 显式建模攻击者信念和认知偏差。
- Kulkarni & Fu：IJCAI 2020。动作误感知的动态超博弈。这是**唯一**直接以“超博弈”为名进入 AI 主会的网络安全相关论文（检索范围内）。
- Tularosa：USENIX Security 2021。实证表明攻击者的**信念**（相信可能存在欺骗）本身就能改变行为。
- CHeaT：USENIX Security 2025。针对 LLM agent 的感知弱点做欺骗。
- Hammar 等：TIFS 2025。双方持有误设猜想，Berk–Nash 式均衡。

在检索范围内，**没有任何已接收工作**把逻辑攻击图（MulVAL）当作攻击者的感知博弈 G_A，或以此衡量欺骗价值。在 2022–2026 年的 NeurIPS、ICLR、ICML 全量标题中，网络安全方向的“欺骗”和“超博弈”论文为 0 篇。这些会议里的“deception”论文都指 AI 自身的欺骗行为，例如 NeurIPS 2025 的 Among Us 和 DeceptionBench。

---

## 5. 对照论文 A、B：哪些对齐、哪些不对齐，以及“保留 / 调整 / 不做”

### 5.1 论文 A（在事实层做概率学习，由 MulVAL 推导出完整有效图）

**对齐顶会关切的地方**：
1. **部分可观测**是顶会公认的问题（SoK 2026 中 60.6% 的论文没有处理）。A 的设定“从部分遥测补全”正对这一点。
2. 单调包络 M(L) ⊆ M(F\*) ⊆ M(U) 给出了**可验证的保证**。这能直接回应 SoK 的“建模正确性”陷阱，以及 Arp 等人提出的威胁模型和评估问题，在 2.1 和 2.4 两类“黑箱 DRL”工作中很少见。
3. AIT-LDS 是 TDSC 级别的数据集论文，LANL 是公认数据集，真实性有基础。

**不对齐的地方**：
1. 顶会的 agent 文献**不把“生成攻击图”当作问题**。攻击图要么是给定的 arena，要么是 agent 的内部记忆。“生成本身”只有在服务于下游决策时才被关心。
2. “为什么要学，而不是直接跑 MulVAL”对应 SoK 的**缺少动机**陷阱（43.9%）。如果补全收益来自规则或先验（MulVAL）而不是学到的部分，又会碰上**收益归因**陷阱（50%）。
3. AIT-LDS v2 的 8 个场景出自同一模板，会被判为**环境过于简化或采样偏差**（SoK 40.9%；Arp 的 P1 采样偏差）。

**建议**：
- **保留**：事实层学习加 MulVAL 闭包加单调包络。这是 A 区别于“攻击图 + DRL”工作的唯一硬卖点。
- **调整**：
  - (i) 主要评估要从“和 MulVAL 全量图一致”改为**决策相关指标**：缺失事实导致的防守决策差异、检测或响应延迟、诱饵效用。
  - (ii) 做**收益归因消融**：只用规则、只用学习、两者结合，对照 SoK 的建议。
  - (iii) 跨数据族评估（AIT 留一场景、CAM-LDS 跨族、CybORG 提供真值动态），并把“8 个场景同模板”明确写成局限。
  - (iv) 增量更新的卖点要表述为**跟上非平稳环境或自适应对手**（SoK 中 54.5% 的论文没有处理），而不只是“更快”。
- **会刊**：TDSC 和 TIFS 合理（同类先例有 AIT-LDS 在 TDSC、Hammar 在 TIFS）。投 AAAI-28 时，应写成“部分可观测下的神经符号推断”，并配一个 agent 下游评估。**ICLR 只有在提出可推广到一般 ML 的方法贡献时才现实**。2022–2026 年 ICLR 收录的安全论文全部是 LLM 基准或训练类。

### 5.2 论文 B（攻击图作为攻击者可能错误的感知博弈，衡量欺骗价值）

**对齐顶会关切的地方**：
1. “对手信念或误感知”已被 AAMAS（2021、2024）、IJCAI 2020、USENIX（2021、2025）、AIJ 2026 和 TIFS 2025 接收，**说明问题本身是顶会级的**。
2. 针对攻击 agent 的欺骗是 2025–2026 年的热点：CHeaT 进了 USENIX 2025，2026 年还有大量预印本。
3. 自适应对手和非平稳性是 SoK 点名的缺口，B 的“学习型对手”正好填这一块。

**不对齐的地方**：
1. “超博弈”这个**术语**在网络安全方向只进过一次 AI 主会（IJCAI 2020），其余都在 GameSec、TNSM、TSC。顶会接收的是“信念建模 / 欺骗规划”，不是“超博弈”这个标签。
2. 只在 CybORG CAGE 2 上评估，会同时碰到 SoK 的**环境过于简化**陷阱和**收益来自环境设计**陷阱。欺骗价值必须证明来自 G_A 与 G\* 的差异，而不是来自环境给防守方的额外信息。
3. **对手能否识破欺骗决定欺骗效果**：Tularosa（USENIX 2021）显示“相信可能有欺骗”本身就会改变行为；Rouxii（预印本）显示攻击者知识决定欺骗效果；CHeaT 测了 7 种自适应策略。只评估“天真对手”会被追问。
4. 顶会 agent 文献的对手正在从 RL 转向 LLM agent（S&P 2026、ICLR 2026、USENIX 2025）。只用 RL 红方，会被视为过时的对手模型。

**建议**：
- **保留**：G\*、G_D、G_A 三方形式化，“欺骗价值 = 全知对手与误感知对手之间的防守效用差”，以及 level-2 防守方。这与 AAMAS 和 USENIX 接收的“信念操纵”问题直接对齐，而且是检索范围内的空白（没有工作把逻辑攻击图当作 G_A）。
- **调整**：
  - (i) 核心问题陈述改为“**在攻击图约束下，操纵自适应模拟对手的信念，并量化其价值**”，超博弈作为形式化工具，不作为标题卖点。
  - (ii) 对手谱系至少包括：脚本对手（CAGE 自带）、RL 对手、LLM agent 对手，以及**知道可能存在欺骗**的对手，对应 Tularosa 的发现和 CHeaT 的自适应对手设定。
  - (iii) 在 CybORG 仿真之外，至少加一个真机模拟层面的验证（参照 NASimEmu 和 Hammar 数字孪生的做法），用来回应仿真到真实的问题。
  - (iv) 解概念不声称“收敛到超博弈纳什均衡”。可以用 Berk–Nash 式（TIFS 2025）或“各自在感知博弈内做最优反应”的说法。
- **会刊**：AAAI-28（GTEP、MAS 方向）和 AAMAS 2028 与先例最一致（AAMAS 2021/2024 和 IJCAI 2020 均为主会）。注意 AAMAS 上的攻击图欺骗论文多是 3 页扩展摘要，**必须有算法或实证上的深度才能进主会**。USENIX 或 CCS 只有在对手是 LLM agent、并有靶场评估时才现实（先例 CHeaT）。

### 5.3 明确“不做”的工作（附证据）

1. **新的 LLM 进攻能力基准，或提升攻击 agent 能力的方法**：最拥挤（§2.2，ML 主会每届 3–5 篇，另有大量 2026 年预印本）。同时存在伦理负担：AutonomousCyber 2026 接收了专门讨论进攻型 LLM agent 研究伦理的论文（[arXiv 2506.08693](https://arxiv.org/abs/2506.08693)），安全会议也有伦理审查要求。
2. **在 NASim、CyberBattleSim 上训练 RL 攻击 agent 去找最优攻击路径**：2020–2026 年从未进入顶会主会（§2.1），并且会被追问“为什么用 DRL”（SoK 43.9%）。
3. **“又一个 MulVAL 图转 DRL 状态”的工作**：Hu、Cody、Le 这条线停在 workshop（§2.5）。
4. **只在 CAGE 2 单一场景、只对脚本红方做评估**：会碰到 SoK 的环境复杂度和非平稳性两个陷阱。
5. **只证明“与 MulVAL 全量重算一致”而没有决策效用的论文**：这只是正确性证明，不是问题贡献（对照“收益归因”陷阱）。
6. **把可解释性当作主要卖点**：在 agent 文献中不是顶会的接收理由，只在 CAMLIS 等 workshop 出现。

---

## 6. 最大的不确定点

1. **CCS 2025/2026 的接收情况没能全量核对**，列表由 JS 渲染、无法抓取。可能有 LLM 攻击 agent 或自主防御的论文被漏掉。
2. **AAAI-26、ICML 2026、IJCAI 2026 没有做全量标题过滤**。AAMAS 2026 中“Interactive Bayesian Deception under Strategic Timing”和“Surrogate-Augmented Deception in RL”是 9 页主会论文，但没有核实是否与网络安全相关。
3. 几项会刊信息依赖前轮报告或二手来源，包括 King 等的 DSN 2026、TERLA 的 CAMLIS 2025、Le 等的 AutonomousCyber 2024、LLM 蓝方的 IEEE CAI 2025 workshop，以及 Bates 等论文的会刊（未核实）。
4. ICLR 2027 的决定将在 2026-12-16 公布。CyberAEBench 等以“对手信念被误导”为核心的投稿如果被接收，B 的新颖性空间会收窄，需要届时重新核对。
5. 本轮 WebSearch 配额已用完，部分 2026 年下半年的会议（如 RAID、ACSAC 2026）没有覆盖。
