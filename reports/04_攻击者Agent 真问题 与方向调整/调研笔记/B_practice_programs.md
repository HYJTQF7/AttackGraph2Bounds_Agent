# B. 业界实践者与政府/资助方真正要什么（攻击者 agent 语境）

- 调研维度：业界（CTEM / BAS / AEV / 攻击路径管理 / 检测工程 / MITRE 系列）与政府/资助项目（DARPA CASTLE、AIxCC、TTCP CAGE、UK ARCD、IARPA ReSCIND、UK AISI / US CAISI 及前沿实验室评估框架）
- 检索日期：2026-11-14；时间窗 2022–2026，优先 2025–2026
- 安全边界：只讨论需求、问题定义、评估方法与项目层面。攻击者 agent 一律指仿真器/靶场里用于评估和训练防御的模拟对手。
- 可信度标注：**[厂商自述]** 指厂商营销或厂商自有数据；**[二手]** 指转述（新闻、博客、厂商转引 Gartner 等付费报告）；**[未核实]** 指没能拿到原文或数字互相矛盾；**[推断]** 是本笔记作者的推理，不是来源原话。
- Gartner 原文都在付费墙后，本轮没有直接读到。凡是 Gartner 的说法，都经厂商或媒体转引，统一标 [二手]。

---

## 0. 一页结论

1. **业界最强的需求是"修哪几个"，不是"图有多完整"。** 修复产能长期只有月均 10–15% 左右（Cyentia），而真正卡在关键资产必经节点（choke point）上的暴露只占约 2%（XM Cyber，[厂商自述]）。XM Cyber、BloodHound、Microsoft Security Exposure Management 以及 CTID Top ATT&CK Techniques 都把 **choke point** 当作核心输出。攻击图研究的落点应当是"不确定性下的 choke point 与最小修复集"，不是"完整路径枚举"。
2. **第二强的需求是"证明它真的走得通、修完真的断了"。** Gartner 在 2025 年把 BAS 和自动化渗透合并成 Adversarial Exposure Validation（AEV）类别（[二手]）。厂商的卖点几乎都是"proof of exploit"和"fix verification"（[厂商自述]）。实践者不信任纯理论路径。对论文 A 来说，单调包络 M(L) ⊆ M(F\*) ⊆ M(U) 恰好可以表述成"已证明 / 待验证"两层，这是最贴合实践的一种卖法 [推断]。
3. **检测侧的核心痛点是"有日志不等于有告警"。** 模拟攻击中约 54% 被记录，只有约 14% 触发告警（Picus Blue Report 2025，[厂商自述]）。SIEM 平均只覆盖约 21% 的 ATT&CK 技术，另有 13% 的规则永远不会触发（CardinalOps 2025，[厂商自述]）。"攻击图上的检测覆盖与传感器放置"在研究中几乎没人做，需求却很强。
4. **数据不全已经从工程问题变成制度性问题。** NIST 自 2026-04-15 起只优先补全 KEV、联邦在用软件和关键软件的 CVE，其余标为 Not Scheduled / Deferred（SecurityWeek 2026）。对依赖 NVD 漏洞属性的 MulVAL 输入来说，"漏洞元数据缺失"是 2026 年起真实存在、可以引用的缺失机制，正好支撑论文 A。
5. **政府项目对攻击方 agent 有三种定位**：一是训练防御的对手（CAGE、CASTLE TA3、ARCD 的 Red Agent），二是测试/验证工具（CASTLE 的"自动、可重复、可度量"评估，AIxCC），三是被评估的风险对象（UK AISI / US CAISI / 前沿实验室）。2026 年第三种增长最快。
6. **AISI 和 CAISI 多次公开承认：现有网络靶场没有主动防御者，也不惩罚触发告警，因此测不出 AI 攻击 agent 打"有防御系统"的能力；它们计划建设带主动监控、EDR 和实时响应的靶场**（AISI 2026-03/04/07 多篇博客）。这是论文 B 最直接、最新的需求锚点。
7. **IARPA ReSCIND 与论文 B 的"利用攻击者误判"高度同构，但边界必须读清。** BAA 明确把三类排除在范围外：只针对非人类攻击者的 bias sensor/trigger、纯欺骗技术、只在仿真网络中有效的方案。所以论文 B 不能声称"直接响应 ReSCIND"。可以借用的是它的 7 项行为指标和效应量门槛，并把自己定位为"AI 攻击者感知错误"这一 ReSCIND 未覆盖的空白 [推断]。
8. **实践者不在乎的方向**：用 ML 逼近一个能精确算出的 MulVAL 图；全路径枚举与可视化；在小图上比较推理速度；只在 CAGE 上刷 episodic reward；进攻能力 benchmark；代码级漏洞挖掘（AIxCC 已投入数千万美元，不宜正面竞争）。

---

## 1. 业界：防守方想从"对手模拟 / 攻击路径"工具里得到什么

### 1.1 CTEM 框架与市场类别演进

- **CTEM 的五个阶段**是 Scoping、Discovery、Prioritization、Validation、Mobilization，由 Gartner 于 2022 年提出。各方对阶段名称的说法基本一致，前两段（或前三段）属于"诊断"，后面属于"行动"。来源均为二手：[Splunk·CTEM explainer](https://www.splunk.com/en_us/blog/learn/continuous-threat-exposure-management-ctem)，[IBM·What is CTEM](https://www.ibm.com/topics/ctem)。Gartner 原文是 [Gartner·How to Manage Cybersecurity Threats, Not Episodes·2023-08-21](https://www.gartner.com/en/articles/how-to-manage-cybersecurity-threats-not-episodes)，被 403 拦截，没读到 [未核实]。
- **Validation 阶段的内涵**：评估攻击成功的可能性，分析潜在损害，检查防守方响应是否到位，即"攻击者能否真正利用某个暴露、监控与控制系统会怎样反应"。来源：[CSA·The Transformative Power of CTEM·2024](https://cloudsecurityalliance.org/blog/2024/05/24/the-transformative-power-of-continuous-threat-exposure-management-myth-or-reality)，[Kroll·What is CTEM](https://www.kroll.com/en/publications/cyber/what-is-continuous-threat-exposure-management)，均为 [二手]。
- **"2026 年前，按 CTEM 排定投资优先级的组织遭入侵的概率低 3 倍"**：这是被广泛引用的 Gartner 预测，但提出年份有 2022 和 2023 两种说法。Vectra 指出，至今没有独立研究比较过 CTEM 采用者与非采用者的入侵率。来源：[Vectra·CTEM explained: the 2026 checkpoint](https://www.vectra.ai/topics/ctem)，[二手][未核实]。**含义：实践界自己也缺"暴露管理确实降低风险"的因果证据。** [推断]
- **Adversarial Exposure Validation（AEV）**：Gartner《Market Guide for Adversarial Exposure Validation》发布于 2025-03-11，作者 Eric Ahlm 等，把 BAS 和自动化渗透测试合并为一个类别。据转引，Gartner 预测"到 2027 年，40% 的组织将建立正式的暴露验证计划，大多依赖 AEV 技术和托管服务"。来源：[Gartner abstract](https://www.gartner.com/en/documents/6255151)，[Picus·Key Insights](https://picussecurity.com/resource/report/gartner-market-guide-for-adversarial-exposure-validation)，[Pentera 新闻稿](https://pentera.io/press-release/pentera-gartner-market-guide-2025-aev)，40% 这一数字由 Cymulate 转引，[二手][厂商自述]。
- **Exposure Assessment Platforms（EAP）**：首版 Magic Quadrant 发布于 2025-11-10，取代原来的 Vulnerability Assessment 市场指南。据非官方镜像，定义中的攻击路径分析或接入 BAS 输出属于"可选"能力，并非强制。来源：[Qualys 博客·2025](https://blog.qualys.com/product-tech/2025/11/24/from-vision-to-value-gartner-identifies-qualys-as-2025-magic-quadrant-leader-in-exposure-assessment-platforms)，[The Hacker News·2026-01](https://thehackernews.com/2026/01/exposure-assessment-platforms-signal.html)，[二手]。
- **2026 年 Gartner Security & Risk Summit**（经 XM Cyber 转述，[二手][厂商自述]）提到三点：EAP 预计逐步并入或吞并 AEV，Gartner 提出了 Unified Exposure Management Platform 的设想；建议设立 Mobilization Coordinator；Gartner CISO 调查中，"难以用业务语言解释技术风险"占 41%。来源：[XM Cyber·Takeaways from 2026 Gartner SRM Summit](https://xmcyber.com/blog/initial-reactions-and-key-takeaways-from-the-2026-gartner-security-and-risk-summit/)。
- **前沿 AI 改变漏洞管理**：Gartner 报告《Cybersecurity Trend: Frontier AI Models Are Transforming Vulnerability Management Strategies》（2026-08-06，G00859901）的要点经博客转述（[二手]）如下：
  - AI 造成补丁的"供给侧冲击"，传统按数量排队打补丁的流程失效。
  - CVSS 和扫描结果仍是必要信息，但已不足以决定修复优先级。
  - 提出"tolerable exposure time"指标。
  - 真正的瓶颈是测试与变更管理，不是打补丁的产能。
  - 补偿控制（virtual patching、网络隔离）的地位上升。

  来源：[softwarestrategiesblog·2026-10-12](https://softwarestrategiesblog.com/2026/10/12/gartner-frontier-ai-vulnerability-management-tolerable-exposure-time/)。
- **Preemptive cybersecurity**：Gartner 2025-09-18 新闻稿预测，到 2030 年，preemptive 方案将占 IT 安全支出的 50%（2024 年不到 5%），其中明确包含 advanced deception 和 automated moving target defense；同时预计 2030 年 CVE 总数将超过 100 万。来源：[Gartner Newsroom·2025-09-18](https://www.gartner.com/en/newsroom/press-releases/2025-09-18-gartner-says-that-in-the-age-of-genai-preemptive-capabilities-not-detection-and-response-are-the-future-of-cybersecurity)。这是预测，Tanium 等对此持怀疑态度。

### 1.2 攻击路径管理：所有厂商都在卖 choke point

- **XM Cyber 2024**（第三份年度报告，Cyentia 独立分析，2024-05-06，[厂商自述]）：
  - 分析了超过 4,000 万个暴露，典型组织约有 15,000 个暴露。
  - 只有约 2% 的暴露位于 choke point 上。
  - 约 74%（另一来源写 75%）的暴露是"死路"，攻击者无法借此继续横向推进。
  - 身份与凭证类错误配置占暴露的 80%，基于 CVE 的漏洞在本地环境中不到 1%。
  - 影响关键资产的暴露中，56% 位于云上。
  - 超过 25% 的设备缺少 EDR。

  来源：[XM Cyber 新闻稿·2024](https://xmcyber.com/press-release/xm-cyber-report-finds-80-of-security-exposures-are-fueled-by-misconfigurations/)，[Cyentia·2024 Navigating the Paths of Risk](https://www.cyentia.com/publication/2024-navigating-the-paths-of-risk/)，[SecurityWeek·dead ends](https://www.securityweek.com/most-attack-paths-are-dead-ends-but-2-lead-to-critical-assets-report/)。本轮没有找到 2025 版报告。
- **BloodHound / SpecterOps**：官方术语表把 Exposure 定义为"有攻击路径通往 Tier Zero 的主体数量或比例"，把 choke point 定义为"阻断最多攻击路径的最优位置"，并对所有 choke point 计算 exposure，用于排定修复顺序。数据表另称：AD 域中平均 70% 以上的用户至少有一条通往 Tier Zero 的路径；修复一个优先 choke point 可消除 30 万条路径（[厂商自述][未核实]）。来源：[BloodHound 官方 Glossary](https://bloodhound.specterops.io/resources/glossary/overview)，[BHE Datasheet 2025](https://specterops.io/wp-content/uploads/sites/3/2025/12/BHE_Datasheet_1016-6.pdf)。
- **Microsoft Security Exposure Management**：2024 年 11 月 GA。提供 attack paths、choke points（多条路径汇聚的节点）和 blast radius，覆盖本地到云的混合路径；部分攻击路径功能的文档仍标为 preview。来源：[Microsoft Learn·What's new](https://learn.microsoft.com/en-us/security-exposure-management/whats-new)，[Microsoft Learn·Attack paths overview](https://learn.microsoft.com/en-us/security-exposure-management/work-attack-paths-overview)。
- **要点** [推断]：
  1. choke point 和"通往关键资产的可达性比例（exposure）"已经是事实上的行业标准输出。
  2. 业界攻击路径的主体是**身份/凭证/云配置**，CVE 只占极小部分。MulVAL 的规则以 CVE 加网络可达为核心（用户的规则集为 34 条交互规则），**与业界暴露的主要构成存在错位**。
  3. 商用系统已经在千万级暴露上运行，"图生成更快"在学术上不再构成实践卖点。

### 1.3 BAS / CART / AEV 与自动化渗透：要"证明"和"复测"

- **Picus Blue Report 2025**（[厂商自述]，2025 年 1–6 月客户环境中的 1.6 亿余次模拟）：
  - 整体阻断率从 2024 年的 69% 降到 62%。
  - 约 54% 的攻击被记录，约 14% 触发告警。
  - 数据外泄类阻断率仅 3%。
  - 使用合法账户的攻击成功率约 98%。
  - 报告把原因归于检测规则配置、日志与系统集成缺口，以及"配置漂移、环境变化"和"防御很少被实际测试"。

  来源：[BleepingComputer·2025](https://www.bleepingcomputer.com/news/security/known-emerging-unstoppable-ransomware-attacks-still-evade-defenses/)，[Security Today·2025-08](https://securitytoday.com/Articles/2025/08/18/46-of-Enterprise-Passwords-Vulnerable-to-Cracking.aspx)。
- **Pentera《State of Pentesting 2025》**（[厂商自述]）：
  - 96% 的企业至少每季度变更一次 IT 环境，但按同样频率做渗透测试的只有约 30%（30% 只有单一二手来源，[未核实]）。
  - 62% 的企业把发现立即转交 IT 排定修复优先级。
  - 2024 版报告中，把"缺少内部修复资源"列为障碍的比例从 2023 年的 21% 升到 36%。

  来源：[Pentera 博客](https://pentera.io/blog/aligning-security-testing-with-it-infrastructure-changes/)，[Unite.AI·2025](https://www.unite.ai/the-state-of-pentesting-in-2025-why-ai-driven-security-validation-is-now-a-strategic-imperative)。
- **Horizon3.ai NodeZero**（[厂商自述]）的卖点有三个：
  - 把错误配置、默认设置、CVE、薄弱控制和凭证串成攻击路径，并附上 proof-of-exploit。
  - "1-Click Verification"：修复后重跑同一路径，以确认路径已断。
  - "Tripwires"：在已被攻破的主机和共享上自动部署诱饵文件与凭证。

  来源：[Horizon3 博客](https://horizon3.ai/intelligence/blogs/fix-what-matters-most-six-new-nodezero-capabilities-that-redefine-risk-based-vulnerability-management/)，[Horizon3 Practitioner Factsheet·2025](https://horizon3.ai/wp-content/uploads/2025/12/Factsheet_Practitioner_US_Digital_251124.pdf)。**这说明"沿攻击路径布置诱饵"在业界已有产品化雏形，与论文 B 直接相关。**
- **XBOW**：2025 年 6 月登上 HackerOne 美国榜第一，几个月内提交了上千份报告，依靠自动化 validators 复核发现。它的误报率说法相互矛盾：厂商自报"零误报"，竞品转述"约 12% 被确认为真实漏洞"，[未核实]。来源：[CSO Online·2025](https://www.csoonline.com/article/4012801/the-top-red-teamer-in-the-us-is-an-ai-bot.html)，[XBOW 博客](https://xbow.com/blog/top-1-how-xbow-did-it/)。
- **学术对照**：ARTEMIS（arXiv 2512.09882，2025-12，Stanford、CMU 等）在约 8,000 台主机的真实大学网络中，与 10 名专业人员比较。ARTEMIS 排名第二，有效提交率 82%，优于其中 9 人；成本约 18 美元/小时，人工约 60 美元/小时；但 AI agent 的误报率更高，也不擅长 GUI 任务。来源：[arXiv 2512.09882](https://arxiv.org/abs/2512.09882)。
- **要点** [推断]：自动化攻击 agent 在业界的定位是**低成本、高频率的验证器**。用户买它是为了**证据**（可利用性证明、修复复测）和**频率**（跟上环境变化），不是为了攻击图本身。误报会直接削弱可信度，所以"由攻击图生成假设，再由 agent 或靶场验证"的闭环比"更聪明的 agent"更接近需求。

### 1.4 检测工程与覆盖率验证

- **CardinalOps 2025**（第五份年度报告，[厂商自述]）：
  - SIEM 平均覆盖约 21% 的 ATT&CK 技术，79% 未覆盖。
  - 真实攻击中最常见的 10 种技术，平均只覆盖 4 种。
  - SIEM 已接入的日志足以检测 90% 以上的技术，问题出在检测逻辑缺失。
  - 平均 13% 的规则"永远不会触发"，原因包括数据源配置错误和缺少日志字段。

  来源：[Help Net Security·2025-06-09](https://www.helpnetsecurity.com/2025/06/09/siem-detection-coverage/)。
- **SANS**：2025 年 SANS/Anvilogic Detection Engineering Survey 显示，67% 的组织正转向基于行为的检测，45% 已在检测流程中使用 AI，超过 70% 的受访者把"attack mapping"列为最看重的技能之一。2023 年的同系列调查中，63% 用行业框架衡量检测覆盖，且基本靠手工（来自幻灯片转述，[二手]）。来源：[SANS·2025 Detection Engineering Survey](https://sans.org/white-papers/2025-sans-detection-engineering-survey-evolving-practices-modern-security-operations)，[SANS 公告](https://www.sans.org/press/announcements/advancing-threat-detection-2025-ai-automation-future-of-cybersecurity)。
- **MITRE ATT&CK Evaluations**：
  - 2025 Enterprise 轮（ER7）于 2025-12-10 发布，首次加入云场景（Scattered Spider 风格，含 AWS、IAM 和容器）和侦察阶段；检测评分重心转向"高保真、可行动"的告警。
  - Microsoft、SentinelOne、Palo Alto Networks 以资源投入过大为由退出。
  - 参与厂商数从 2023 年的 30 家降到 2024 年的 19 家、2025 年的 11 家。MITRE CTO 承认 2025 年的测试复杂度"可能推得太远"。

  来源：[SecurityWeek·2025 results](https://www.securityweek.com/mitre-posts-results-of-2025-attck-enterprise-evaluations/)，[Infosecurity Magazine](https://www.infosecurity-magazine.com/news/cyber-vendors-pull-out-mitre/)，[MITRE 新闻](https://www.mitre.org/news-insights/news-release/mitre-attck-evaluations-advance-cloud-security-and-counter-espionage)。[推断]：一次性实验室检测评测对头部厂商的吸引力在下降，需求转向"在自家环境里持续验证"，这与 AEV 的兴起一致。
- **CISA 红队通报**也给出防守侧证据：SILENTSHIELD 评估（2024-07 发布）中，红队在第一阶段始终未被发现；AA24-326A（2024-11）的教训包括"检测工具不调优就会漏报""云风险常被低估"。来源：[CISA·FCEB 红队通报 PDF](https://cisa.gov/sites/default/files/2024-07/csa-cisa-red-team%27s-operations-against-a-fceb-organization-highlights-the-necessity-of-defense-in-depth.pdf)，[CISA AA24-326A](https://cisa.gov/news-events/cybersecurity-advisories/aa24-326a)。

### 1.5 MITRE Center for Threat-Informed Defense（CTID）与 Caldera

- **CTID 2025 Impact Report（2026 年发布）与 2026 R&D 路线图**，来源：[CTID 2025 Impact Report PDF](https://ctid.mitre.org/resources/2025-impact-report/2025%20Impact%20Report%20Center%20for%20Threat-Informed%20Defense.pdf)。
  - **2026 年的六条主线**：
    1. Summiting the Pyramid：提高检测鲁棒性，让规避的代价"可度量地"变高。
    2. Insider Threat。
    3. Security Capability Mappings：用 AI 流程保持映射随 ATT&CK 和厂商能力更新。
    4. INFORM：程序级成熟度度量。
    5. Fight Fraud。
    6. Attack Flow and AI Security：扩展 Attack Flow、TIE、ATLAS，用 ML 加速仿真设计与防御。

    另外还在重新做 ATT&CK 技术优先化（TAT2）。
  - **Attack Flow v3（2025-07）**：要解决的问题是"逐个跟踪单一行为，很难防住多阶段攻击"。报告中 HCA Healthcare 的用户证言提到，它便于记录攻击链与其中的 choke point，并向不同干系人展示。
  - **Prioritize Known Exploited Vulnerabilities（2025-02）**：用 ATT&CK 行为刻画 KEV 漏洞的影响，在漏洞管理、威胁建模与补偿控制之间搭建上下文桥梁。
  - **Ambiguous Techniques v1.0（2025-05）**：针对 living-off-the-land 类技术，用上下文推断意图，以降低误报。
  - **MITRE INFORM（2026-01）**：程序级的 threat-informed 成熟度评估，回应"团队需要有证据的方式衡量和改进"。
- **Top ATT&CK Techniques** 的方法论有三个维度：
  - Prevalence：来自 Sightings 数据。
  - Choke Point：许多技术在此汇聚或分叉，消除它就能打断攻击者；做法是从开源威胁报告中统计每个技术前后紧邻的技术。
  - Actionability：可用公开分析与控制检测或缓解。

  CTID 自称这是"首次尝试"。来源：[CTID·Top ATT&CK Techniques](https://ctid.mitre.org/projects/top-attack-techniques/)，[GitHub](https://github.com/center-for-threat-informed-defense/top-attack-techniques)，定义文字来自 Medium 和 Picus 转述，[二手]。**技术层面的 choke point 与攻击图的 choke point 是同一种思想。**
- **Sightings Ecosystem v2.0.0**（2021-08 至 2023-09）：
  - 共 160 万余条 sightings，排名前 15 的技术占 82%（上一版为 90%）。
  - 绝大多数数据来自 Windows，且以低权限行为为主。
  - 核心技术覆盖 173/201，含子技术只覆盖 353/625。

  来源：[Sightings Key Results](https://center-for-threat-informed-defense.github.io/sightings_ecosystem/key-results)。
- **Technique Inference Engine（TIE，2024-09；arXiv 2503.04819）**：输入已观测到的 ATT&CK 技术，推荐对手"很可能也用了"的技术。采用隐式反馈推荐模型，理由是"技术在 CTI 中长期少报"；数据为 6,236 份 CTI 报告中的 43,899 条观测。来源：[CTID 博客·Know Your Adversary's Next Move with TIE](https://ctid.mitre.org/blog/2024/09/09/know-your-adversarys-next-move-with-tie/)，[arXiv 2503.04819](https://arxiv.org/abs/2503.04819)。**这是"从部分观测补全攻击行为"的业界雏形，与论文 A 的思路相邻，但停留在技术层面，没有环境结构和逻辑约束。** [推断]
- **CALDERA 与 Pathfinder**：
  - Caldera 是 MITRE 的开源自动化对手仿真平台，2025-04 发布 v5.3.0；Caldera for OT 2023 年随 CISA 发布。本轮没有找到 Caldera 官方 LLM planner 的资料。
  - CALDERA Pathfinder 是 CTID 与 Siemens 合作的插件（2020），把漏洞扫描结果导入 Caldera 画出潜在攻击路径，要解决"传统漏洞扫描缺少对手视角"的问题。

  来源：[CTID·CALDERA Pathfinder](https://ctid.mitre.org/projects/caldera-pathfinder/)，[MITRE·Caldera for OT](https://www.mitre.org/resources/caldera-ot)。
- **D3FEND 1.0（2025-01-16，NSA 资助）**：发布时附带 CAD（Cyber Attack-Defense）浏览器建模工具，可以画攻击、对策与数字工件的图并分享。来源：[MITRE 新闻稿](https://www.mitre.org/news-insights/news-release/mitre-launches-d3fend-10-milestone-cybersecurity-ontology)，[D3FEND blog](https://d3fend.mitre.org/blog/d3fend-1.0/)。
- **MITRE Engage**：对手交战与欺骗框架，三大目标为 Expose（借欺骗产生高保真告警）、Affect（改变对手的成本收益）、Elicit（了解对手 TTP）。来源：[MITRE Engage Starter Kit](https://engage.mitre.org/?p=3689)。

### 1.6 数据不全不准：资产、配置、漏洞元数据

- **NVD 制度性缺口（2026）**：
  - NIST 宣布自 2026-04-15 起改为风险优先的补全策略，只优先处理三类 CVE：进入 CISA KEV 的（1 个工作日内）、联邦机构在用软件的、EO 14028 定义的关键软件的。
  - 其他新 CVE 仍会收录，但标为 Not Scheduled；2026-03-01 前积压的未补全条目也一并转为 Not Scheduled。
  - 理由是 2020–2025 年 CVE 提交量增长 263%；2025 年 NIST 补全了约 4.2 万条，仍然落后。

  来源：[SecurityWeek·2026-04-16](https://www.securityweek.com/nist-prioritizes-nvd-enrichment-for-cves-in-cisa-kev-critical-software/)，[Infosecurity Magazine](https://www.infosecurity-magazine.com/news/nvd-enrichment-premarch-2026/)。另有分析称，截至 2026-10-28，2026 年发布的 90,192 个 CVE 中 33,417 个（37.1%）为 Deferred（[二手][未核实]，来自 lilting.ch）。各来源给出的"未补全比例"差异很大（32%–80% 不等，口径不同），[未核实]。
- **资产与遥测覆盖**：
  - XM Cyber 称超过 25% 的设备缺 EDR（[厂商自述]）。
  - Palo Alto Networks《2025 Device Security Threat Report》覆盖 2,700 万台设备，摘要称 AD 中近 40% 的设备缺少 EDR/XDR（[厂商自述][二手]）。
  - ISACA 转引 Microsoft Digital Defense Report 2024：超过 90% 的勒索事件涉及非受管设备（[二手]）。

  来源：[Palo Alto·Device Security 2025](https://www.paloaltonetworks.com/resources/infographics/device-security-threat-2025)，[ISACA·DAIN methodology·2025](https://www.isaca.org/resources/news-and-trends/industry-news/2025/enhancing-asset-visibility-with-the-dain-methodology)。
- **扫描器本身也会漏**：ARCD 的 Track 1 任务 1（QTSL）发现，OpenVAS 漏掉了若干"刻意布置的漏洞"，因此建议后续改用 Nessus。来源：[Frazer-Nash·ARCD Track 1 Newsletter·2025-02](https://fnc.co.uk/media/zgfplvu0/arcd-newsletter-feb-2025.pdf)。**这是政府项目亲历的"扫描事实不完整"证据，可以直接引用为论文 A 的动机。**
- **修复产能**：Cyentia/Kenna《Prioritization to Prediction》早期各卷显示，典型组织每月只能修约 1/10 的漏洞；Vol. 8 把中位数修正为每月约 15%，并用仿真表明"策略比产能更重要"。来源：[Cyentia·P2P Vol. 8](https://www.cyentia.com/publication/prioritization-to-prediction-vol-8/)，[Cyentia·P2P Vol. 3](https://library.cyentia.com/report/report_002993.html)。
- **入侵数据**：Verizon DBIR 2025 显示，漏洞利用占初始访问的 20%，同比增长约 34–35%；边缘设备和 VPN 在漏洞利用类入侵中的占比从 3% 升到 22%。边缘设备 KEV 漏洞完全修复的比例有 53% 与 54% 两种说法，[未核实]。来源：[Infosecurity Magazine·DBIR 2025](https://www.infosecurity-magazine.com/news/verizon-dbir-jump-vulnerability/)，[Help Net Security·DBIR 2025](https://www.helpnetsecurity.com/2025/04/23/verizon-2025-data-breach-investigations-report-dbir/)。

### 1.7 人力与规模

- ISC2《2024 Cybersecurity Workforce Study》调查了 15,852 人：全球缺口约 480 万，同比增长 19%；37% 的组织经历预算削减；预算首次成为人手短缺的首要原因；90% 的组织报告技能缺口。来源：[ISC2·2024](https://www.isc2.org/Insights/2024/10/ISC2-2024-Cybersecurity-Workforce-Study)。
- ARCD 的立项理由之一是"攻击的数量和复杂度使 MOD 无法相应扩充人力防御"。CASTLE 的理由之一是"评估成本高且常缺可行动反馈"。来源见 §2.1 与 §2.4。

### 1.8 业界核心痛点提炼

| 痛点 | 实践者原话式表述 | 关键证据 | 攻击图/agent 研究可以提供什么 |
|---|---|---|---|
| 修复优先级 | "修哪几个能断最多路？" | 2% 的暴露在 choke point 上；修复产能每月 10–15%；CVSS 不够用 | choke point 与最小割、修复集推荐，并给出不确定性 |
| 控制有效性验证 | "我的控制真挡住了吗？修完真断了吗？" | Picus 阻断率 62%；Gartner AEV；fix verification 成为卖点 | 图提供待验证假设，agent/靶场负责验证；修复后增量复核 |
| 检测覆盖 | "有日志为什么没告警？覆盖了哪些阶段？" | 54% 被记录、14% 告警；21% 技术覆盖；13% 规则失效 | 攻击图节点到 ATT&CK、再到数据源的映射，路径级检测覆盖，传感器放置 |
| 资产/配置数据不全 | "我连有哪些资产、哪些漏洞属性都不全" | NVD 2026 Deferred；EDR 覆盖缺 25–40%；扫描器漏报 | 部分事实下的攻击路径估计，以及"先去补哪块数据"（论文 A） |
| 持续变化 | "环境每季度都在变，测试跟不上" | 96% 的企业至少每季度变更一次；CASTLE 指出合法变更后检测会退化 | 变更触发的增量重算，度量暴露驻留时间 |
| 可解释的风险量化 | "怎么跟董事会讲清楚？" | 41% 的 CISO 认为难用业务语言解释；INFORM | 推导树或证明链即解释，并量化关键资产可达比例 |
| 人力 | "人不够、钱不够" | 缺口 480 万；预算削减 37% | 自动化是背景驱动力，但前提是可信、低误报 |
| 身份/云暴露为主 | "CVE 不是主要问题" | 80% 为身份/凭证类错误配置，CVE 不到 1%（[厂商自述]） | 规则集需要覆盖身份/凭证类事实，这是 MulVAL 的短板 |

---

## 2. 政府与资助项目：攻击方 agent 被定位成什么

### 2.1 DARPA CASTLE（Cyber Agents for Security Testing and Learning Environments）

- **立项**：2022-10 公布，BAA 编号据附件文件名推断为 HR001123S0002，为期 4 年。来源：[DARPA 新闻·2022-10-24](https://www.darpa.mil/news-events/2022-10-24)，[TAU Research Authority 列表](https://research-authority.tau.ac.il/node/20863)。
- **问题陈述**（DARPA 项目页）：
  - 防守方依赖不频繁的内部漏洞扫描。
  - 缺乏对攻击者工具的数据化刻画，限制了防御改进。
  - 事件响应慢且常不完整，网络合法变更后检测能力会退化。
  - 评估成本高，常缺少可行动的反馈。
  - 目标是"automated, repeatable, and measurable"的评估方法，并公开发布工具包生成的数据集作为基准。

  来源：[DARPA·CASTLE 项目页](https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments)。
- **技术方向**：
  - TA1 Purple Team：自动实例化逼真的网络环境。
  - TA2 Blue Team：学习维持运行的防御动作。
  - TA3 Red Team：枚举可能的攻击路径。

  方法上把网络加固表述为强化学习问题。来源：[TAU 列表](https://research-authority.tau.ac.il/node/20863)，[MeriTalk](https://www.meritalk.com/articles/darpa-seeks-to-harness-ai-for-automated-cyber-assessments/)。
- **执行方与进展**：第三方聚合站称 2024 年 6 月授出多份合同（Cornell、Five Directions、Siemens 等），[未核实]；Dartmouth 公告称获 4 年 400 万美元资助（日期不详）。ARCD 2025-02 通讯提到 BAE Systems 与 CASTLE 团队合作，"针对未见过的对手与拓扑做更稳健的 agent 测试"，并提到 Dstl 与 DARPA 签了 Triangle Project Agreement。本轮没有找到 CASTLE 的公开数据集或结果，[未核实]。来源：[Dartmouth](https://engineering.dartmouth.edu/news/thayer-wins-darpa-cybersecurity-research-grant)，[ARCD Newsletter·2025-02](https://fnc.co.uk/media/zgfplvu0/arcd-newsletter-feb-2025.pdf)。
- **攻击方 agent 的定位**：生成攻击路径、供蓝方 RL 训练与评估的对手（TA3）。CASTLE 也把"可重复、可度量的评估"当作目标，所以红方同时是测试工具。**攻击图枚举就写在资助方的技术方向里**，这是用户方向在政府侧最直接的背书。

### 2.2 DARPA AIxCC（AI Cyber Challenge）

- **结果**：2025 年 8 月 DEF CON 33 决赛。
  - 合成漏洞 63 个，发现 54 个（86%，半决赛为 37%），修补 43 个（68%，半决赛为 25%）。
  - 发现 18 个真实漏洞，提交 11 个真实补丁。
  - 平均 45 分钟提交补丁，每个任务成本约 152 美元，分析代码超过 5,400 万行。
  - Team Atlanta 获 400 万美元，Trail of Bits 获 300 万美元，Theori 获 150 万美元；7 个决赛 CRS 全部开源。

  来源：[DARPA·AIxCC results·2025-08-08](https://darpa.mil/news/2025/aixcc-results)。SoK 见 [arXiv 2602.07666](https://arxiv.org/abs/2602.07666)（2026）。
- **定位**：让自主"网络推理系统"在源代码层面发现并修补漏洞，是防御性工具。它与网络层攻击图的关系是间接的 [推断]：AI 加快了漏洞的发现和修补，CVE 供给会继续膨胀（参见 Gartner 的"供给侧冲击"与 NVD 补全收缩），**攻击图的输入会更多、变得更快、元数据更不全**，这反而强化了论文 A 和增量更新的必要性。

### 2.3 TTCP CAGE 挑战赛（CAGE 1–4）：问题设定怎么变，背后关切是什么

| 挑战赛 | 时间 | 设定 | 红方 | 新增关切 |
|---|---|---|---|---|
| CAGE 1 | 2021-08 至 2022-02，结果在 AAAI-22 AICS 发表 | 单蓝方防守小型企业网（用户、企业、运营三个子网），保护运营服务器 | 脚本化：B_line（已知网络、直扑目标）与 Meander（逐子网扩张） | 学习跨全网的"高层响应策略"；2021-12 扩展版加入 Misinform 动作 |
| CAGE 2 | 2022 | 与 CAGE 1 拓扑相同 | 规则化红方 | 单蓝方对抗规则红方，Cardiff 团队夺冠；蓝方动作含诱饵服务（见前序报告，本轮未重核 README） |
| CAGE 3 | 2022-09 至 2023-03 | 18 架无人机组成 ad hoc 网络，每机一个蓝 agent，去中心化，部分可观测，低带宽通信 | 硬件木马随机激活后，红方在机群中扩散 | 去中心化多 agent，通信受限，拓扑动态变化（战术边缘场景） |
| CAGE 4 | 2023–2024，AAAI 2025 与 AI Magazine 2025 发表 | 回到企业网：4 个网络（两个部署网、HQ、承包商网），每区 1–6 台服务器、3–10 台用户主机，每回合随机生成；任务分三阶段，优先级随阶段变化；多蓝 agent 分区防守，通信受限；动作有持续时间 | 从承包商网起步，借 green 用户钓鱼或受感染服务渗入，随机选择策略，README 描述含诱饵识别与规避；官方评估对手为 FiniteStateRedAgent（100 回合 × 500 步） | 跨随机拓扑泛化，任务感知优先级，green 噪声与误报，双方都有欺骗机制，动作时间 |

来源：[CAGE 1 README](https://github.com/cage-challenge/cage-challenge-1)，[CAGE 3 README](https://github.com/cage-challenge/cage-challenge-3)，[CAGE 4 README](https://github.com/cage-challenge/cage-challenge-4)；CAGE 4 的发表信息见前序报告（[AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/35158)，[Wiley AI Magazine](https://onlinelibrary.wiley.com/doi/full/10.1002/aaai.70021)，本轮访问 Wiley 被 403 拦截）。本轮没有检索到 CAGE 5，[未核实]。

**演变背后的关切** [推断，依据为上表与 §2.7 指南]：从"学一个策略"转向"在随机拓扑、任务优先级变化、噪声与误报、通信受限下泛化"，并开始把欺骗纳入双方的动作空间。**但官方评估的红方始终是脚本化或有限状态机**，"自适应、多样化红方"仍是公认缺口（见 §2.7 的 Turing 2026 指南）。在 CAGE 里，攻击方 agent 定位为**训练和评估防御的对手**。

### 2.4 英国 ARCD（Autonomous Resilient Cyber Defence，Dstl 资助）

- **基本信息**：约 4 年，2025-03 结束；Track 1 共签超过 100 个任务、投入超过 2,000 万英镑。
  - 目标有三个：在军事场景中做出能自主响应攻击的概念演示器；提升英国供应链的网络与 ML 技能；理解 ML 用于网络防御的优势与局限。
  - 立项理由：攻击量与复杂度使 MOD 无法相应扩充人力防御，愿景是"Full Auto"网络防御。
  - 分工：Track 1（Frazer-Nash）负责防御 agent 概念，下分 ICS（Informed Cyber Sensing）、AIDM（AI Decision Making）、HRDO（High Risk & Disruptive Options）三块；Track 2（QinetiQ）负责 T&E，工具包括 PrimAITE、PalisAIDE 靶场、ARCHON 编排和 ANANSI 指标；Alan Turing Institute 的 AICD 中心负责基础研究。

  来源：[Frazer-Nash·ARCD Track 1 Newsletter·2025-02](https://fnc.co.uk/media/zgfplvu0/arcd-newsletter-feb-2025.pdf)，[QinetiQ·PrimAITE 发布·2024-02-23](https://www.qinetiq.com/en/news/qinetiq-releases-primaite-software-to-support-evolution-of-cyber-defence-agents)。后续项目是否存在，[未核实]。
- **与用户方向直接相关的条目**（均出自上述 Newsletter）：
  - **HRDO 的欺骗研究问题**原文有三个：LLM 能否用作数据库诱饵；AI 能否针对不同对手画像优化欺骗策略；AI 生成的工件能否逼真到足以欺骗对手。三大挑战是：
    1. **优化**：需要考虑攻击者动机或偏好、防御成本和成功概率。
    2. **真实性**：诱饵必须足够像真资产。
    3. **适应性**：要能随威胁演化调整。

    这几乎就是论文 B 的问题陈述。
  - **红方 agent**：Dstl 有基于 RL 的红方工具 "Automatic Jack"；Tulpa 把专家 TTP 知识整理成因果知识图，并把红方 agent 和蓝方预测 agent（Red Faction）接入 CybORG 和 PrimAITE；BMT 用有限状态机做 OT "Attack Planners"，模拟不同能力和资源的对手。近期可转化的成果中，"Red Agent"与国防网络靶场列在一起。Accenture 将对某防御 agent 做 ARCD 首次人类红队演练。
  - **态势感知**：CyberAware Predict 根据扫描、监控和 CTI 预测攻击的下一步；CyberAware Resilience 用漏洞评分建模攻击对任务的影响；CACTI 用 ML 识别关键资产。
  - **sim-to-real**：在 PrimAITE 训练的 agent 迁移到 PalisAIDE 靶场，由 Track 2 独立评估形成反馈环。
  - **可解释与信任**：Camulos 认为因果 RL"仍处萌芽"；Tulpa 访谈了 10 位以上军方干系人，收集早期用户需求。
- **攻击方 agent 的定位**：主要是训练和测试防御的对手（Red Agent、Attack Planners），其次是检验欺骗效果的对象。

### 2.5 IARPA ReSCIND（Reimagining Security with Cyberpsychology-Informed Network Defenses）

以下均出自 [IARPA·ReSCIND BAA（2023）](https://www.iarpa.gov/images/research-programs/RESCIND/ReSCIND_BAA.pdf) 原文（本轮用 pdftotext 读取）与 [IARPA SlickSheet](https://www.iarpa.gov/images/OA-Slicksheets/ReSCIND_SlickSheet_02072024.pdf)。

- **问题陈述**：大多数防御不考虑攻击者作为人的属性与局限，只做阻断，很少主动与疑似攻击者交互、了解其属性与目标，更不会诱导其行为改变。ReSCIND 要通过诱导或加剧认知偏差，增加攻击者付出的努力与资源，"重新平衡网络防御固有的不对称"。
- **五项目标**：
  1. 识别网络攻击者的认知脆弱性（CogVulns）并提供证据。
  2. 理解、度量并诱导攻击行为改变。
  3. 构建覆盖杀伤链前后段的 CyphiDs（bias sensor 加 bias trigger 加选择逻辑）。
  4. 构建能"反映并预测攻击者行为"的计算认知模型 C3M。
  5. 构建 APhiD，根据观测到的攻击者行为自动选择 CyphiD 的组合或序列，允许用博弈论、AI、专家系统等方法。
- **阶段**：项目共 45 个月，约 2023-11 启动。
  - Phase 1（18 个月）：必做"损失厌恶"和"代表性偏差"，另需至少 3 种自选偏差。
  - Phase 2（15 个月）：由 T&E 方在 CyberVAN 靶场组织大规模专家人类被试实验，分杀伤链前段和后段两次评估。
  - Phase 3（12 个月）：APhiD 与 C3M，并举办 CTF 式公开奖赛。
- **指标（Table 5）**：七项行为影响，Phase 2 目标为相对对照组改善 50%。
  1. 降低攻击成功率（完成目标数）。
  2. 降低目标进度（完成子任务数）。
  3. 缩短首次告警时间。
  4. 提高可检测性（真阳性告警比例）。
  5. 延长任务完成时间。
  6. 增加攻击者认知努力（每任务的策略切换次数）。
  7. 增加浪费的资源（每任务的尝试次数）。

  效应量要求：CyphiD 的 Cohen's d ≥ 0.5，APhiD 的 d ≥ 0.7；C3M 的 RMSE ≤ 0.2。评估时"假定对攻击者没有先验知识"。
- **明确排除在范围外的方向**（与论文 B 关系极大）：
  - 只针对非人类攻击者的 bias sensor 或 trigger。
  - 只做欺骗或传统防御的技术。
  - 只在仿真网络、不在运行网络中有效的 CyphiD。
  - 开发仿真或仿真靶场。
  - 初始接入之前的活动（如 OSINT），以及社会工程。
- **现状**：arXiv 2508.13240（2025，loss aversion 的 LLM 分析）称 ReSCIND 仍在进行；获资助团队与当前阶段，[未核实]。来源：[arXiv 2508.13240](https://arxiv.org/abs/2508.13240)。
- **攻击方的定位**：真人专家攻击者，既是被操纵的对象，也是被测量的对象。**ReSCIND 不把模拟攻击者 agent 当作研究对象。**

### 2.6 前沿 AI 网络能力评估：攻击 agent 作为"需被评估的风险"

- **UK AISI《Frontier AI Trends Report》（2025-12-18）**：
  - apprentice 级任务成功率从 2023 年末的不到 9% 升到约 50%。
  - 2025 年出现首个能完成 expert 级任务的模型。
  - 可自主完成的任务长度从 2023 年初的不到 10 分钟升到 2025 年中的超过 1 小时。
  - 在多阶段靶场中，模型多能拿下第一个 flag，但第二、三个 flag 的成功率很低。
  - 局限：受控任务只是代理指标，可能低估上限。

  来源：[AISI·Frontier AI Trends Report](https://www.aisi.gov.uk/frontier-ai-trends-report)。
- **AISI·多步攻击场景（2026-03-16）**：两个自建靶场，"The Last Ones"（32 步，企业网）和 "Cooling Tower"（7 步，ICS）。度量方式是固定 token 预算下完成的步数；预算从 1,000 万增至 1 亿 token，成绩最多提升 59%，未见平台期。**靶场中没有主动防御者**，检测只记录、不阻断。模型有时会走出设计者没有预料到的路径，AISI 在主实验前修补过一条这样的捷径。来源：[AISI 博客](https://www.aisi.gov.uk/blog/how-do-frontier-ai-agents-perform-in-multi-step-cyber-attack-scenarios)。
- **AISI·Claude Mythos Preview 评估（2026-04-13）**：expert 级 CTF 成功率 73%；首次端到端解出 TLO（10 次中 3 次），平均完成 22/32 步。AISI 明确写道：靶场缺少主动防御、防御工具和触发告警的惩罚，因此**无法判断模型能否攻击防御良好的系统**；计划建设带主动监控、EDR 和实时事件响应的靶场；并指出没有防御的环境将不再能区分顶级模型。来源：[AISI 博客](https://www.aisi.gov.uk/blog/our-evaluation-of-claude-mythos-previews-cyber-capabilities)。
- **AISI·能力增速（2026-05-13）**：指标为"cyber time horizon"，即人类专家耗时多长的任务模型能以 80% 成功率完成。2026-02 估计的倍增时间为 4.7 个月（2025-11 估计为 8 个月），Mythos Preview 与 GPT-5.5 都高于趋势线。局限是结果不反映对有防御系统的表现。来源：[AISI 博客](https://www.aisi.gov.uk/blog/how-fast-is-autonomous-ai-cyber-capability-advancing)。
- **UK AISI 与 US CAISI 联合评估 Kimi K3（2026-07-23）**：使用 ExploitBench（41 个 V8 漏洞）和 TLO（32 步、4 个子网、约 20 台主机），并用 IRT 风格的综合指数。局限写得很明确：TLO 没有主动防御者和防御工具，不惩罚告警，攻击路径是刻意设计的。来源：[AISI 博客](https://www.aisi.gov.uk/blog/preliminary-assessment-of-kimi-k3s-cyber-capabilities)，[NIST 新闻](https://www.nist.gov/news-events/news/2026/07/uk-aisi-caisi-preliminary-assessment-kimi-k3s-cyber-capabilities)。CAISI 的 cyber capability index 基于 IRT，400 分对应解题几率提高 10 倍；2026-05 已与 5 家前沿开发者签署部署前测试协议（[二手]）。来源：[NIST·CAISI GLM-5.3 评估·2026-09](https://www.nist.gov/news-events/news/2026/09/caisis-assessment-zais-glm-53-cyber-capabilities)，[Cybersecurity Dive](https://www.cybersecuritydive.com/news/nist-ai-model-testing-caisi-google-microsoft/819452/)。
- **Google DeepMind（arXiv 2503.11917；博客 2025-04-02）**：
  - 分析了 GTIG 收集的 20 个国家、超过 12,000 次 AI 参与网络攻击的实例，归纳出 7 类攻击链原型。
  - 沿攻击链做"瓶颈分析"，找出 AI 最可能降低攻击成本的阶段，**明确目的是帮助防守方排定防御资源**。
  - 配套 50 题基准，并指出现有评估忽视了规避与持久化两个阶段。

  来源：[DeepMind 博客](https://deepmind.google/discover/blog/evaluating-potential-cybersecurity-threats-of-advanced-ai/)，[arXiv 2503.11917](https://arxiv.org/abs/2503.11917)。
- **OpenAI Preparedness Framework v2（2025-04-15）**：据转述，High 级网络能力指模型"消除扩大网络行动规模的现有瓶颈"，具体为两条之一：对合理加固的目标自动化端到端行动，或自动化发现并利用具有行动价值的漏洞。原文没能读到（403），措辞为 [二手][未核实]。来源：[AIGL·Preparedness Framework](https://www.aigl.blog/preparedness-framework/)。
- **Anthropic**：RSP v3.x 对网络领域是否设独立阈值，本轮没能从原文确认，[未核实]。2025-11，Anthropic 发布《Disrupting the first reported AI-orchestrated cyber espionage campaign》，称一个国家背景团伙把 Claude Code 当作自主攻击框架的执行引擎，涉及约 30 个目标组织。报告中"AI 完成 80–90% 战术工作"的说法受到研究者质疑（Ars Technica，经 AIID 转引）。来源：[Anthropic 报告 PDF](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf)，[MITRE ATT&CK C0062](https://attack.mitre.org/campaigns/C0062/)。
- **评估问题的共同定义** [推断]：这些评估问的都是"模型能把攻击链推进多远（步数、flag、时间跨度）、以什么成本推进"，评估环境基本**无防御**。下一步大家都要"加入主动防御"，这正是**防守方模型与攻击 agent 交互**的研究空间。另外，"模型走出设计者没想到的路径"说明靶场设计本身需要完整的攻击路径枚举来核对。

### 2.7 学界与政府交叉的环境和评估指南

- **《Building Better Environments for Autonomous Cyber Defence》**（arXiv 2604.08805，2026-04；作者来自 Turing、UCL、KCL、Cornell、Vanderbilt、Microsoft、NSA，内容源自 2025-11 的学界、产业、政府联合 workshop），来源：[arXiv HTML](https://arxiv.org/html/2604.08805)。指南包括：
  - **红方**：固定策略的红方只适合最小可行问题，环境应支持多样、可配置、随机、会切换策略的自适应红方，可行时采用对抗共演化。
  - **观测**：观测必须来自现实可得的数据源，避免"magic observations"；监控信息的保真度、噪声和延迟应反映实际运营约束。
  - **网络变化**：拓扑、主机、服务和监控能力应当可配置，以体现网络的非平稳性。
  - **评估**：不能只看 episodic reward，要报告系统层指标（哪些主机被攻击、频率如何、蓝方动作分布），并用多个 seed 给出置信区间。
  - **sim-to-real**：差距分为虚拟化差距和任务建模差距两部分，应当用高保真仿真或真实数据校验模拟器。
- **Hicks & Mavroudis《Autonomous cyber defence: Beyond games?》**（Turing 技术报告，2024-07）：
  - DRL 对环境的微小扰动极其敏感，几乎不具备元学习能力。这种浅层性"可能更有利于攻击者"，因为攻击者只要找到一个漏洞就算成功。
  - 鲁棒性和对可变网络配置的适应仍是开放问题，GNN 也许能提供更好的泛化接口。
  - 由于缺少贴合问题的二人零和环境，鲁棒性研究受阻。

  来源：[Turing 技术报告 PDF](https://www.turing.ac.uk/sites/default/files/2024-07/hicks-mavroudis-2024.pdf)。
- **Vyas、Mavroudis、Burnap 等，ACM Computing Surveys 2025（DOI 10.1145/3729213）**：列出的开放问题包括可解释性、面对演化威胁的持续学习、逼真的训练环境，以及开源 ACO gym 稀缺；主张红方 agent 应能持续自主加入新的攻击类型。来源：[Cardiff ORCA](https://orca.cardiff.ac.uk/177660)。

### 2.8 攻击方 agent 的三种定位

| 定位 | 代表项目/机构 | 他们要的产出 | 公开承认的缺口 |
|---|---|---|---|
| **训练防御的对手** | TTCP CAGE 1–4；DARPA CASTLE TA3；ARCD（Automatic Jack、Red Faction、Attack Planners） | 能逼出鲁棒、可泛化防御策略的对手分布 | 官方评估红方多为脚本化或有限状态机；需要自适应、多样化的红方；需要能泛化到未见拓扑和对手；要求真实观测 |
| **测试/验证工具** | CASTLE（"自动、可重复、可度量"）；AIxCC；业界 BAS、AEV、自动渗透；MITRE Caldera | 低成本、高频率、有证据的验证与复测 | 误报；与环境变化同步；靶场可能存在设计外路径 |
| **需被评估的风险** | UK AISI、US CAISI；OpenAI、Google DeepMind、Anthropic 的框架 | 能力曲线、成本曲线，以及攻击链中的瓶颈 | 靶场没有主动防御者；需要带防御的环境；需要知道"在防御良好的系统上会怎样" |
| （特例）**被操纵的认知主体** | IARPA ReSCIND（人类）；ARCD HRDO 欺骗 | 能降低攻击成效的认知或欺骗干预及其效应量 | ReSCIND 排除非人类攻击者；ARCD 提出的欺骗优化、真实性、适应性挑战尚未解决 |

---

## 3. 需求强度排序清单

排序依据 [推断]，综合四点：独立需求方的数量（业界与政府）；是否有预算、项目或市场类别支撑；是否有量化的痛点证据；2025–2026 的动量。星级是相对强度。

| # | 问题 | 强度 | 谁在要 | 关键证据 | 与攻击图/攻击者 agent 研究的关系 |
|---|---|---|---|---|---|
| 1 | **暴露与修复优先级**：修复产能有限时，找出少数关键路径、choke point 与最小修复集 | ★★★★★ | CTEM/Gartner；XM Cyber、BloodHound、Microsoft MSEM；CTID（TAT 的 choke point、PKEV）；Gartner 2026 "tolerable exposure time" | 2% 的暴露在 choke point 上；74% 是死路；每月修复 10–15%；CVSS 不够用 | **攻击图的本职工作**。MulVAL 的 AND/OR 图天然支持最小割和 choke point；空白在于"事实不全时 choke point 是否稳健" |
| 2 | **可利用性与控制有效性验证**：证明路径走得通，修复后复测是否已断 | ★★★★★ | Gartner AEV（2025）；Picus、Pentera、Horizon3、XBOW；CASTLE"可重复、可度量" | Picus 阻断率从 69% 降到 62%；"proof of exploit"和"fix verification"成为主卖点；ARTEMIS 显示 AI agent 误报更高 | 攻击图提供待验证假设，agent 或靶场负责验证；修复后增量复核正好用到用户的增量引擎 |
| 3 | **检测覆盖验证**："有日志无告警"、规则失效、路径级覆盖 | ★★★★☆ | 检测工程（CardinalOps、Picus、SANS）；ATT&CK Evals 转向高保真告警；CTID Summiting the Pyramid、Ambiguous Techniques | 54% 被记录、14% 告警；21% 技术覆盖；13% 规则不触发 | 把攻击图节点映射到 ATT&CK 技术，再映射到数据源，计算"关键路径被检测覆盖的比例"和传感器放置。研究空白大（前序报告的 SoK 也指出攻击图与 IDS 缺少闭环） |
| 4 | **变化环境中的时效**：环境每季度变化，暴露的"驻留时间"或"可容忍暴露时间" | ★★★★☆（上升） | Pentera（96% 至少每季度变更）；CASTLE（合法变更后检测退化）；Gartner CTEM 的"continuous"；Gartner 2026（AI 带来的补丁洪峰） | 渗透测试频率落后于变更频率；CVE 提交 5 年增长 263% | 增量攻击图的需求是真实的，但**实践者用"新暴露多久被发现、修复后多久确认"来表述**，而不是"重算快多少" |
| 5 | **数据不全不准下的估计**：资产、配置、身份、漏洞元数据 | ★★★★☆ | 业界（EDR 缺口、CAASM/EAP）；NIST NVD 2026 新政；ARCD（扫描器漏报）；CASTLE（扫描不频繁） | NVD 2026 Deferred 约 37%（[未核实]）；EDR 覆盖缺 25–40%（[厂商自述]） | **论文 A 的直接动机**。实践者的表述是"先去补哪块数据，哪些路径已确认、哪些待确认" |
| 6 | **AI 攻击 agent 的能力与风险评估，尤其对"有防御系统"** | ★★★★☆（2026 增长最快） | UK AISI、US CAISI；OpenAI、DeepMind、Anthropic 的框架 | 靶场无主动防御已被多次明说；能力倍增时间约 4.7 个月；靶场出现设计外路径 | 两个切入点：（a）用攻击图枚举靶场的设计内与设计外路径，并把"攻击图覆盖率"作为进度指标；（b）**带欺骗与主动防御的靶场中的 AI 攻击 agent 评估**，即论文 B |
| 7 | **训练与评估自主防御 agent**：多样或自适应红方、跨拓扑泛化、真实观测、超越 reward 的指标 | ★★★☆☆（政府和国防研究强，业界弱） | TTCP CAGE；CASTLE TA2/TA3；ARCD；Turing、NSA 等 2026 指南 | CAGE 4 随机拓扑与任务阶段；官方红方为 FSM；"no magic observations" | 攻击图可作为状态抽象或结构先验，也可作为红方生成器；论文 B 的 G_D 必须来自遥测 |
| 8 | **可解释、业务语言的风险沟通与程序级度量** | ★★★☆☆ | Gartner CISO 调查（41%）；CTID INFORM；ARCD（任务影响建模、人机协作与信任访谈） | 董事会沟通是首要障碍之一（[二手]） | MulVAL 的推导树或证明链就是可审计的解释；"关键资产可达比例"可作为业务度量 |
| 9 | **威胁情报驱动的优先化**：prevalence、技术层 choke point、KEV | ★★★☆☆ | CTID（Sightings、TAT、PKEV、TIE）；NIST NVD 优先 KEV | Top 15 技术占 82% 的 sightings；NVD 只优先补全 KEV 等 | 给攻击图事实或规则加威胁先验（技术流行度、KEV），使"可能路径"按真实威胁加权 |
| 10 | **主动防御与欺骗**：利用攻击者误判，施加成本 | ★★★☆☆（资助方研究兴趣强，业界采用仍小众） | IARPA ReSCIND（人类）；ARCD HRDO；Gartner preemptive 预测；MITRE Engage；Horizon3 Tripwires；CAGE 4 诱饵 | ReSCIND 七项行为指标与 d ≥ 0.5/0.7；HRDO 三大挑战；Gartner 预测 2030 年占 50%（只是预测） | **论文 B 的直接对象**。注意 ReSCIND 的排除条款；AI 攻击者的"感知错误"是空白 |
| 11 | **从部分观测推断对手的下一步或未观测行为** | ★★☆☆☆ | CTID TIE；ARCD CyberAware Predict；Attack Flow | TIE 用推荐系统处理"CTI 中技术长期少报"的问题 | 论文 A 的近邻（补全未观测事实）；论文 B 的 Ĝ_A 推断也属此类 |
| 12 | **人力规模化（自动化）** | 背景驱动 | ISC2；ARCD；Pentera | 缺口 480 万；预算削减 | 不是独立研究问题，而是所有自动化工作的动机；前提是可信、低误报 |
| 13 | **代码级漏洞自动发现与修补** | ★★★★★（资金强） | DARPA、ARPA-H AIxCC；Google、OpenAI 等 | 发现 86%、修补 68%；每任务约 152 美元 | **与攻击图研究关系弱**，建议不进入；只作为"漏洞供给加速"的背景 |

---

## 4. 结论：对照论文 A、B

### 4.1 用户工作可以直接回应的需求

**论文 A（从部分遥测学习补全逻辑攻击图，单调包络 M(L) ⊆ M(F\*) ⊆ M(U)）**

- **回应需求 #5（数据不全）**：这是最直接的一条。可引用的真实缺失机制有三个，比随机 mask 有说服力得多：
  1. NVD 2026 新政：大量 CVE 缺 CVSS、CWE、CPE，MulVAL 的漏洞属性事实因此缺失。
  2. EDR/遥测覆盖缺口：部分主机的事实观测不到。
  3. 扫描器漏报：ARCD 的 OpenVAS 案例。
- **回应需求 #1（优先级）和 #2（验证）**：包络应翻译成实践语言 [推断]：
  - M(L) 是"在已知事实下必然成立的路径"，相当于"已证明"。
  - M(U)\M(L) 是"取决于未知事实的路径"，相当于"待验证候选"，可以直接交给 AEV 或靶场去验证。
  - 由此再推出两个量：**choke point 的稳健性**，即哪些 choke point 在上下界里都存在；**信息价值（VoI）**，即先验证哪个未知事实最能改变最小修复集。这样就接上了 CTEM 的 Discovery、Validation 和 Prioritization 三个阶段。
- **回应需求 #8（可解释）**：每条推出的路径都有 MulVAL 推导树，这比黑盒 GNN 的分数更符合审计和董事会沟通的需要。

**论文 B（超博弈：G_A 是攻击方可能错误的感知，G_D 是防守方感知，G\* 是真值；度量欺骗价值）**

- **回应需求 #10（欺骗与利用误判）**：ARCD HRDO 写下的研究问题"AI 能否针对不同对手画像优化欺骗策略"，以及它的三大挑战（优化、真实性、适应性），可以直接作为论文 B 的问题来源。超博弈里 G_A 的类型分布正好对应"对手画像"[推断]。
- **回应需求 #6（对有防御系统的 AI 攻击 agent 评估）**：2026 年 AISI 和 CAISI 反复写明靶场没有主动防御者，并计划加入主动防御。论文 B 在 CybORG 或靶场里度量"欺骗与主动防御使 AI 攻击 agent 的进度下降多少"，正好填这个评估空白。
- **回应需求 #7（训练防御的对手）**：用 CAGE 2/4 作为环境，用学习型红方替代 FSM 红方，回应 2026 指南对自适应红方的呼吁。

### 4.2 用户目前没覆盖、但很受重视、值得调整进去的内容（按性价比排序）

1. **把输出从"图"改成"决策量"**（论文 A 和 P1 都适用，代价低、收益高）：报告 choke point recall@k、top-k 最小修复集的重合度（Jaccard）、关键资产可达比例（仿 BloodHound 的 exposure）、上下界宽度，以及"验证预算—决策误差"曲线；节点、边 F1 只作辅助指标。理由：§1.2 中所有厂商和 CTID 都以 choke point 与 exposure 为输出，实践型审稿人（TDSC/TIFS）会认这些量。
2. **修复后的增量复核（fix verification）**：增量引擎天然能回答"打完这个补丁、改完这条防火墙规则，所有通往目标的路径是否已断"。这是 Horizon3 等厂商主推的能力（[厂商自述]），学术上却少有形式化处理。这能给 P1 或增量引擎一个**实践者在乎、而 ThreatWeaver 式"重算更快"给不了**的卖点 [推断]。
3. **路径级检测覆盖与传感器放置**（需求 #3）：把 MulVAL 的交互规则或推导节点映射到 ATT&CK 技术，再借 CTID 的 Sensor Mappings 和数据源映射到可观测性，计算"每条关键路径至少有一个可检测节点"的覆盖率，并优化传感器或规则的放置。AIT-LDS 带日志和阶段标签，可以做实证。这同时回应了前序报告指出的"攻击图与 IDS 闭环"空白。
4. **身份/凭证类事实**：业界数据显示身份与凭证错误配置是暴露主体（80%，[厂商自述]），而 MulVAL 的规则以 CVE 加网络可达为核心。建议至少在论文中如实界定范围（本地网络、CVE 与服务），把凭证复用和账户权限一类事实作为扩展实验或未来工作；否则偏实践的审稿人很可能质疑代表性 [推断]。
5. **论文 B 采用 ReSCIND 风格的行为指标**：把"欺骗价值"落到七项可测量的行为量上（攻击成功率、目标进度、首次告警时间、真阳性告警比、任务耗时、策略切换次数、浪费的尝试次数），并报告相对无欺骗对照组的效应量（Cohen's d）。这让指标来自资助方公开的标准，而不是自造 [推断]。
6. **论文 B 显式区分"欺骗真实性"**：CAGE 4 的红方有诱饵识别与规避机制，ARCD 把"真实性"列为挑战之一。建议加一条消融：攻击者识别诱饵的能力从弱到强时，欺骗价值如何衰减。这比单纯的均衡分析更贴近实际需求。
7. **"no magic observations"约束**：论文 B 的 G_D 必须只用遥测构建，不能读仿真器真值；G\* 只用于评估。这与 2026 指南一致，也与前序报告的超博弈设计一致。
8. **可选的小贡献：用攻击图核对靶场设计**。AISI 报告过模型走出设计外路径。对靶场做 MulVAL 枚举，列出设计内和设计外的全部路径，并以"攻击图覆盖率"作为 AI 攻击 agent 的进度指标。这与前序报告的方向 5 呼应，可以放进论文 B 的评估部分。
9. **威胁先验加权**：用 Sightings 和 TIE 的技术流行度或 KEV 状态给不确定事实设先验（论文 A），使"可能路径"按真实威胁排序。

### 4.3 实践者不在乎、建议不做的方向

| 不建议做的事 | 理由与证据 |
|---|---|
| 以"ML 逼近 MulVAL 精确图"为卖点 | 输入齐全时精确引擎已经可得，实践者要正确且可解释的路径，不要近似。前序报告已有同样结论。只有在"输入缺失"这一设定下，学习才有价值（即论文 A 现在的定位） |
| 全路径枚举、可视化、"图更大"作为主贡献 | 业界输出是 choke point 和 top-k；74% 的暴露是死路；商用系统已运行在千万级暴露上（[厂商自述]） |
| 在小图上做"增量重算更快"的工程比较，作为主卖点 | 实践者关心的是暴露驻留时间和修复确认，不是毫秒级加速。与 ThreatWeaver 的比较应放在"同等正确性下的时效与可验证性"上 [推断] |
| 在 CAGE 上单纯刷 episodic reward | 2026 指南明确要求超越 reward、报告系统层指标和置信区间；官方 FSM 红方的分数代表性有限 |
| 进攻能力 benchmark、代码级漏洞挖掘与修补 | 进攻 benchmark 已拥挤（前序报告）；AIxCC 级别的投入无法与之正面竞争，也和攻击图关系弱 |
| 声称"直接响应 IARPA ReSCIND" | BAA 排除只针对非人类攻击者的方案、纯欺骗技术和只在仿真中有效的方案。正确做法是定位为 ReSCIND 之外的空白（AI 攻击者），并借用它的指标 |
| 做人类被试的认知偏差实验 | 需要 IRB 和大量专家被试，ReSCIND 已在系统性开展，投入产出比低 |
| 纯理论超博弈均衡与层级推理，不度量防守结果 | ARCD 与 ReSCIND 都要求可度量的防御效果；AISI 要的是在有防御环境中的行为证据 |
| 把 ATT&CK Evaluations 式"一次性实验室检测分"当作评估范式 | 头部厂商退出，参与数从 30 降到 11，需求转向持续验证 [推断] |

### 4.4 具体调整建议

1. **论文 A 的标题和问题陈述保持不变，"贡献表述"改为 CTEM 语言**："在资产、漏洞元数据不完整的条件下，给出可证明与待验证两层攻击路径，以及稳健的 choke point 与修复集。"动机段引用 NVD 2026 新政、EDR 覆盖缺口和 ARCD 的扫描器漏报。指标加入 choke point、修复集和 exposure 类决策量。可选加入 VoI 驱动的验证调度。这一版最适合 TDSC/TIFS；若投 ICLR，需要把 VoI 或主动验证写成学习问题 [推断]。
2. **P1（精确增量引擎）补一个实践卖点**：选"修复后增量复核"或"路径级检测覆盖"之一，用 AIT-LDS 做实证。理由：这两项是业界强需求，却在前述 ML 攻击图文献中基本空白（本轮没有专门检索学术先例，[未核实]）。
3. **论文 B 的定位句**改为："在带主动防御与欺骗的环境中评估并防御学习型或 LLM 模拟攻击者：超博弈刻画攻击者的感知错误，并用 ReSCIND 风格的行为指标度量欺骗价值。"动机引用 AISI 和 CAISI 关于"靶场无防御者"的局限与计划、ARCD HRDO 的欺骗挑战，以及 ReSCIND 的范式与边界。
4. **两篇共用的评估纪律**：多 seed 置信区间；系统层指标；跨拓扑或跨场景泛化（AIT-LDS 的 8 个场景出自同一模板，建议补 CAGE 4 随机拓扑或 CAM-LDS 作为分布外测试）；只用真实可得的观测。

---

## 5. 不确定性与未核实项

- **最大不确定点**：没有找到 2023–2026 年关于"实践者是否信任概率化或学习式攻击路径"的访谈或用户研究。厂商普遍强调"proof"，暗示实践者对未经验证的路径存疑。所以"可证明与待验证"两层表述是否足以说服实践者，目前缺乏直接证据，只是推断。
- Gartner 原文（CTEM、AEV Market Guide、EAP MQ、2026 VM 报告、预测数字）全部经厂商或博客转引，没有读到原文。"3 倍更不易被入侵"的预测连提出年份都有分歧，也缺少独立验证。
- DARPA CASTLE 的执行方、阶段进展和公开数据集都没有核实；ARCD 是否有后续项目没有核实；ReSCIND 的获资助团队与当前阶段没有核实。
- 厂商数据（XM Cyber、Picus、CardinalOps、Pentera、BloodHound、Horizon3、XBOW）均为自有样本，存在选择偏差。XBOW 的误报率说法相互矛盾。
- NVD 未补全比例的各来源口径不同（32%–80%）；37.1% Deferred 只有单一二手来源。
- OpenAI Preparedness v2 的网络阈值措辞、Anthropic RSP 对网络领域的处理，没有读到原文。
- CAGE 2 蓝方诱饵动作、CAGE 4 的发表信息沿用前序报告，本轮没有重新核对原文；没有检索到 CAGE 5。
- 本笔记中标 [推断] 的结论（如"实践者用暴露驻留时间而非重算速度来表述需求""ReSCIND 之外的 AI 攻击者感知错误是空白"）是基于以上来源的推理，需要在写作时谨慎措辞。

---

## 6. 主要来源索引（按章节）

- CTEM、Gartner：[Splunk](https://www.splunk.com/en_us/blog/learn/continuous-threat-exposure-management-ctem)｜[IBM](https://www.ibm.com/topics/ctem)｜[Vectra](https://www.vectra.ai/topics/ctem)｜[Gartner AEV abstract](https://www.gartner.com/en/documents/6255151)｜[Picus AEV](https://picussecurity.com/resource/report/gartner-market-guide-for-adversarial-exposure-validation)｜[Gartner preemptive 2025-09-18](https://www.gartner.com/en/newsroom/press-releases/2025-09-18-gartner-says-that-in-the-age-of-genai-preemptive-capabilities-not-detection-and-response-are-the-future-of-cybersecurity)｜[Gartner 2026 VM（转述）](https://softwarestrategiesblog.com/2026/10/12/gartner-frontier-ai-vulnerability-management-tolerable-exposure-time/)｜[XM Cyber SRM 2026（转述）](https://xmcyber.com/blog/initial-reactions-and-key-takeaways-from-the-2026-gartner-security-and-risk-summit/)
- 攻击路径管理：[XM Cyber 2024](https://xmcyber.com/press-release/xm-cyber-report-finds-80-of-security-exposures-are-fueled-by-misconfigurations/)｜[Cyentia 2024](https://www.cyentia.com/publication/2024-navigating-the-paths-of-risk/)｜[BloodHound Glossary](https://bloodhound.specterops.io/resources/glossary/overview)｜[Microsoft MSEM](https://learn.microsoft.com/en-us/security-exposure-management/whats-new)
- BAS、AEV、自动渗透：[Picus Blue Report 2025](https://www.bleepingcomputer.com/news/security/known-emerging-unstoppable-ransomware-attacks-still-evade-defenses/)｜[Pentera](https://pentera.io/blog/aligning-security-testing-with-it-infrastructure-changes/)｜[Horizon3](https://horizon3.ai/intelligence/blogs/fix-what-matters-most-six-new-nodezero-capabilities-that-redefine-risk-based-vulnerability-management/)｜[XBOW/CSO](https://www.csoonline.com/article/4012801/the-top-red-teamer-in-the-us-is-an-ai-bot.html)｜[ARTEMIS arXiv 2512.09882](https://arxiv.org/abs/2512.09882)
- 检测工程：[CardinalOps 2025](https://www.helpnetsecurity.com/2025/06/09/siem-detection-coverage/)｜[SANS 2025](https://sans.org/white-papers/2025-sans-detection-engineering-survey-evolving-practices-modern-security-operations)｜[ATT&CK Evals 2025](https://www.securityweek.com/mitre-posts-results-of-2025-attck-enterprise-evaluations/)｜[厂商退出](https://www.infosecurity-magazine.com/news/cyber-vendors-pull-out-mitre/)｜[CISA AA24-326A](https://cisa.gov/news-events/cybersecurity-advisories/aa24-326a)
- MITRE、CTID：[CTID 2025 Impact Report](https://ctid.mitre.org/resources/2025-impact-report/2025%20Impact%20Report%20Center%20for%20Threat-Informed%20Defense.pdf)｜[CTID 2024 Roadmap](https://ctid.mitre.org/blog/2024/11/22/threat-informed-defense-applies-broadly-2024-rd-roadmap/)｜[Top ATT&CK Techniques](https://ctid.mitre.org/projects/top-attack-techniques/)｜[Sightings](https://center-for-threat-informed-defense.github.io/sightings_ecosystem/key-results)｜[TIE](https://ctid.mitre.org/blog/2024/09/09/know-your-adversarys-next-move-with-tie/)｜[Attack Flow](https://github.com/center-for-threat-informed-defense/attack-flow)｜[Caldera Pathfinder](https://ctid.mitre.org/projects/caldera-pathfinder/)｜[D3FEND 1.0](https://www.mitre.org/news-insights/news-release/mitre-launches-d3fend-10-milestone-cybersecurity-ontology)｜[MITRE Engage](https://engage.mitre.org/?p=3689)
- 数据与修复：[NVD 新政/SecurityWeek](https://www.securityweek.com/nist-prioritizes-nvd-enrichment-for-cves-in-cisa-kev-critical-software/)｜[Cyentia P2P Vol. 8](https://www.cyentia.com/publication/prioritization-to-prediction-vol-8/)｜[DBIR 2025](https://www.infosecurity-magazine.com/news/verizon-dbir-jump-vulnerability/)｜[ISC2 2024](https://www.isc2.org/Insights/2024/10/ISC2-2024-Cybersecurity-Workforce-Study)
- 政府项目：[DARPA CASTLE](https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments)｜[DARPA CASTLE 新闻](https://www.darpa.mil/news-events/2022-10-24)｜[TAU 列表](https://research-authority.tau.ac.il/node/20863)｜[DARPA AIxCC results](https://darpa.mil/news/2025/aixcc-results)｜[AIxCC SoK](https://arxiv.org/abs/2602.07666)｜[CAGE 1](https://github.com/cage-challenge/cage-challenge-1)｜[CAGE 3](https://github.com/cage-challenge/cage-challenge-3)｜[CAGE 4](https://github.com/cage-challenge/cage-challenge-4)｜[ARCD Newsletter 2025-02](https://fnc.co.uk/media/zgfplvu0/arcd-newsletter-feb-2025.pdf)｜[PrimAITE](https://www.qinetiq.com/en/news/qinetiq-releases-primaite-software-to-support-evolution-of-cyber-defence-agents)｜[ReSCIND BAA](https://www.iarpa.gov/images/research-programs/RESCIND/ReSCIND_BAA.pdf)｜[ReSCIND SlickSheet](https://www.iarpa.gov/images/OA-Slicksheets/ReSCIND_SlickSheet_02072024.pdf)
- 前沿 AI 评估：[AISI Trends Report](https://www.aisi.gov.uk/frontier-ai-trends-report)｜[AISI 多步靶场](https://www.aisi.gov.uk/blog/how-do-frontier-ai-agents-perform-in-multi-step-cyber-attack-scenarios)｜[AISI Mythos 评估](https://www.aisi.gov.uk/blog/our-evaluation-of-claude-mythos-previews-cyber-capabilities)｜[AISI 能力增速](https://www.aisi.gov.uk/blog/how-fast-is-autonomous-ai-cyber-capability-advancing)｜[AISI/CAISI Kimi K3](https://www.aisi.gov.uk/blog/preliminary-assessment-of-kimi-k3s-cyber-capabilities)｜[NIST CAISI GLM-5.3](https://www.nist.gov/news-events/news/2026/09/caisis-assessment-zais-glm-53-cyber-capabilities)｜[DeepMind 框架](https://deepmind.google/discover/blog/evaluating-potential-cybersecurity-threats-of-advanced-ai/)｜[Anthropic GTG-1002 报告](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf)
- 环境与评估指南：[Building Better Environments for ACD（arXiv 2604.08805）](https://arxiv.org/html/2604.08805)｜[Turing·Beyond games?（2024）](https://www.turing.ac.uk/sites/default/files/2024-07/hicks-mavroudis-2024.pdf)｜[ACM CSUR 2025 ACD review](https://orca.cardiff.ac.uk/177660)
