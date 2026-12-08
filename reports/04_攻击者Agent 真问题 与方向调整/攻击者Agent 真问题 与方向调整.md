# 攻击者Agent 真问题 与方向调整

> 日期：2026-11-14。依据：本目录 `调研笔记/` 下四份笔记（A 会刊、B 业界与政府、C ACO 开放问题、D 批评与不做清单），以及主会话与本报告的少量核实。
> 范围：只讨论研究问题、建模、评估方法、会刊与政策。"攻击者 agent"指仿真器或隔离靶场中用于评估、训练防御的模拟对手；LLM 攻击 agent 只作为"已发表系统、只在仿真中运行"的评估对手出现。
> 标注：【已接收】【预印本】【厂商自述】【二手】【推断】【未核实】；方括号数字对应 §9 参考文献。

## 0. BLUF

- **真正关心的**：修复产能有限时修哪几处能断最多路（choke point、最小修复集），以及证明路径走得通、修完确认已断；其次是对自适应和未见过的对手仍然稳健、跨拓扑泛化且只用现实可得的观测、评估本身可信；2026 年增长最快的是"AI 攻击 agent 打有防御的系统"和"针对 AI 攻击 agent 的欺骗"；NVD 2026 新政让"数据不全下的估计"成了制度性问题。
- **攻击图的位置**：顶会不把逻辑攻击图本身当贡献，它只以 agent 记忆（Incalmo）、被超越的静态基线（DeepStage 批评 Le et al.）和业界修复优先级工具的身份出现；"攻击图 + DRL"从未进安全四大或 ML 主会。
- **A 怎样调**：从"学会复现 MulVAL 图"改为"部分观测下带保证的攻击图状态估计"，输出"已证明 / 待验证"两层；主指标换成稳健 choke point、最小修复集和"先补哪块数据"的信息价值；加同信息量对照和跨数据源测试；增量部分用暴露驻留时间和修复确认延迟表述，不卖速度。
- **B 怎样调**：保留 G\*/G_D/G_A 与欺骗价值，超博弈降为建模工具；在 CybORG++ 修复版 CAGE 2 加 CAGE 4 上，用"脚本 → RL → 信念更新"的红方梯度和 Tularosa 式 2×2 评估，≥20 个种子并报告可利用度；G_D 只来自遥测；只声称对仿真对手有效，不声称响应 ReSCIND。
- **投稿**：A 默认走 TDSC/TIFS，AAAI-28 改为条件投稿；B 放弃 IJCAI 2027，主投 AAMAS 2028；AAAI-28 只投两篇中过检查点更硬的一篇。
- **不做**：新进攻基准或 LLM 渗透系统；RL 攻击 agent 成功率；MulVAL 图转 DRL 状态；原版 CAGE 2 刷分；"快 X 倍"；全路径枚举；从零造环境；真实部署；"攻破 DRL 防御者"式红队；没有人类数据却宣称对真实攻击者有效；人类被试实验。

## 1. 领域真正关心的问题

四方视角合并后，需求排成七类：第 1、2 类是业界最强的需求，也是攻击图的本职；第 3–5 类是学术界和政府评估方的共同硬要求，其中第 5 类是准入门槛；第 6 类在 2026 年增长最快；第 7 类是论文 A 的直接动机。

| # | 问题 | 强度 | 谁在要 | 关键证据 | 与攻击图 / 攻击者 agent 的关系 |
|---|---|---|---|---|---|
| 1 | 修复产能有限时的暴露与修复优先级：choke point、最小修复集 | 最强（业界） | CTEM 与攻击路径管理厂商、MITRE CTID | 典型组织每月只能修约 10–15% 的漏洞 [37]；约 2% 的暴露位于 choke point，约 74% 是死路【厂商自述】[27]；BloodHound、MSEM、CTID 都以 choke point 为核心输出 [28][29][30] | 攻击图的本职，AND/OR 图天然支持割集；空白在"事实不全时 choke point 是否稳健"【推断】 |
| 2 | 可利用性与控制有效性验证、修复后复测（含检测覆盖） | 最强（业界） | Gartner AEV 类别【二手】[34]；Picus、Pentera、Horizon3；DARPA CASTLE 要求"自动、可重复、可度量"的评估 [40] | 模拟攻击约 54% 被记录、约 14% 触发告警 [31]；SIEM 平均覆盖约 21% 的 ATT&CK 技术，13% 规则从不触发 [32]；proof of exploit 和修复后复测是主卖点 [33]（均【厂商自述】） | 攻击图给出待验证假设，靶场或 agent 负责验证；增量引擎回答"修完是否全断" |
| 3 | 面对自适应、非平稳、未见过的对手时仍然稳健 | 强（学术、政府） | SoK [1]、环境指南 [3]、CAGE 社区、ARCD [39] | 约 55% 的论文没有或只部分处理对手演化；对 B-line 训练的蓝方换 Meander 后 reward 从 −19.0 跌到 −104.1 [1]；CAGE 2 诱饵能挡掉至多 94% 本可直接取得特权的利用动作 [12]；自适应红方学会规避诱饵，四个 CAGE 4 DRL 防守者平均下降 522%（指标定义需读原文）[5] | B 的核心风险：脚本红方会高估防御和诱饵效果 |
| 4 | 跨拓扑泛化、仿真到真实、真实观测 | 强（学术、政府） | ACO 综述 [14]、环境指南 [3]、CETaS/CSET [54] | 指南要求不给 agent 真实监控给不出的 magic observation [3]；SoK 把"完全掌握网络状态""抽象图结构上的防御"列为不现实假设，约 61% 的论文完全或部分把部分可观测当成完全可观测 [1]；红方架构优劣在 CAGE 4 与 Cyberwheel 间完全反转【预印本】[25] | A 的核心接口：只用防守方可得遥测构建攻击图状态；B 需要至少两个环境 |
| 5 | 评估可信度：种子、置信区间、基准缺陷、同信息量对照 | 准入门槛 | SoK [1]、Arp [9]、Agarwal [10]、CAGE 4 审计 [2] | 66 篇论文平均 5.8 个陷阱，约 67% 完全或部分缺方差分析，50% 的收益来自环境给的额外信息 [1]；CAGE 4 参考防守者在封装层读取了文档未暴露的"忙碌"标志，关掉后 KEEP 每回合差 99.58、H-MARL 差 145.98，88.9% 的回合方差来自策略采样 [2] | 不是贡献，缺了会被直接质疑 |
| 6 | AI 攻击 agent 在有防御系统上的表现；针对 AI 攻击 agent 的欺骗 | 2026 年增长最快 | UK AISI、US CAISI；USENIX、S&P | AISI 多步靶场没有主动防御者，检测只记录不阻断 [42]；2026-04 一文写明无法判断模型能否攻击防御良好的系统，后续将在有防御（主动监控、端点检测、实时响应）的靶场中评估 [43]；CHeaT 进 USENIX 2025 [7]，Incalmo 进 S&P 2026 [6] | B 的定位锚点；只能声称"对仿真对手有效" |
| 7 | 数据不全不准下的估计：资产、配置、漏洞元数据 | 强，且已制度化 | NIST NVD、EAP 厂商、ARCD、CASTLE | NVD 自 2026-04-15 起只优先补全 KEV、联邦在用软件和 EO 14028 关键软件的 CVE，其余标 Not Scheduled [38]；ARCD 任务中 OpenVAS 漏掉了刻意布置的漏洞 [39]；超过 25% 的设备缺 EDR【厂商自述】[27] | A 的直接动机：真实缺失机制比随机遮盖更有说服力 |

补充三点：
- **会刊分布**（笔记 A 的接收列表与全量标题过滤，CCS 未全量抓取）：主会接收的是 LLM 攻击 agent 系统与评估（最拥挤）[51]、针对攻击 agent 的欺骗 [7]、对手信念与误感知 [8][17][18]、有算法可解性的攻击图博弈 [20][21]；RL 攻击 agent、CAGE 类防御 agent、"攻击图 + RL"最高到 TIFS、TMLR、DSN 和 IAAI 应用 track [13]。
- **业界与政府的需求集中在决策量上**（choke point、修复集、复测），不在"图有多完整"；时效用"新暴露多久被发现、修复后多久确认"来表述，不是"重算快多少"【推断，依据 [35][36]】。
- **政府项目给攻击者 agent 三种定位**：训练防御的对手（CAGE、CASTLE TA3、ARCD）、测试与验证工具（CASTLE、AEV）、需被评估的风险（AISI/CAISI）[39][40][42]。B 属于第一种，借第三种的缺口作动机。

## 2. 攻击图在这些问题里的实际位置

结论：在需求侧（问题 1、2、7）攻击图是核心工具，在学术顶会里只是组件。"用现实观测估计攻击图状态、再用决策效用证明价值"这个位置，目前没有已接收工作占据。

| 角色 | 代表 | 档次 | 对用户的含义 |
|---|---|---|---|
| 博弈或规划的 arena | Durkota IJCAI 2015 [21]；Kulkarni & Fu IJCAI 2020 [17]；Guo 等 AAAI 2022/2023、IJCAI 2024 [20] | AI 主会能进，前提是清晰的组合或博弈问题加算法 | A 想进 AAAI，"稳健修复集"必须写成这类问题 |
| RL 的状态、动作或奖励 | Hu（EuroS&PW 2020）、Cody（DSC 2022）、Le（AutonomousCyber 2024）、Nyberg（WOSOC 2023）[16] | workshop 或次档 | 不做 |
| 被超越的静态基线 | DeepStage（IEEE CSR 2026）以 Le et al. 的 MulVAL 图为基线，正文批评其"静态、预计算" [15] | — | A 的增量部分必须正面回答 |
| agent 的记忆或世界模型 | Incalmo（S&P 2026）的攻击图服务只记录 agent 已发现的信息 [6] | 安全顶会能进，攻击图只是组件 | 印证"G_A 由攻击者自己的观测构建" |
| 业界修复优先级工具 | XM Cyber、BloodHound、MSEM、CTID [27]–[30] | 产品与报告 | A 的指标对齐 choke point 和 exposure |
| 评估真值或状态估计对象 | 未见已接收工作；现有基准用 flag、子任务、里程碑或金额 | 空白 | A 和 B 共同要占的位置 |

综述层面，SoK [1] 和环境指南 [3] 正文都不讨论攻击图；唯一接近正面的表态是指南推荐用 PDDL 式前置条件生成动作掩码（笔记 C §3.1），而 MulVAL 规则形式上正是前置条件和后果。推论【推断】：精确、静态、全知的攻击图会被看成"给 agent 塞信息"；只有来自现实观测、随时间更新、在同信息量对照下仍有优势的攻击图，才算回应部分可观测与非平稳问题。CASTLE 把"枚举可能攻击路径"写进红方技术方向 [40]，但目的是训练蓝方。

## 3. 论文 A：保留 / 调整 / 新增

技术核（事实层学习 + MulVAL 推导 + 单调包络）不动，改的是问题说法和证明方式。新的问题陈述【推断】：资产、配置和漏洞元数据不完整时，从防守方可得遥测估计攻击图状态，给出"已证明 / 待验证"两层输出，并证明这种估计让修复决策更稳健。

### 3.1 保留

1. **事实层概率学习 + MulVAL 推导 + 单调包络 M(L) ⊆ M(F\*) ⊆ M(U)。** 这是 A 与"攻击图 + DRL"工作唯一的硬区别；它直接回应 SoK 的"不现实假设"和"部分可观测"两个陷阱及"no magic observations"原则 [1][3]；综述里没有竞争者（笔记 C §4.4）。
2. **上一轮的基线组**：M(观测)、M(宽松)、启发式补全、ProbLog 手设先验、ThreatWeaver 原样运行、沿用上一窗口，分别对应 SoK 的"为什么要学"和 Arp 的"基线不当"[1][9]。
3. **逐谓词指标和良基有效率**继续报告，降为辅助指标。

### 3.2 调整

1. **卖点改为"部分观测下带保证的攻击图状态估计"。** M(L) 是"已证明"层；M(U)\M(L) 是"待验证"层，交给靶场或 AEV 验证；学习后验在两层之间给出校准概率。理由：业界认的是"证明"和"复测"，厂商卖点都是 proof of exploit 和 fix verification【厂商自述 / 二手】[33][34]。
2. **主指标换成决策量**：choke point recall@k、最小修复集 Jaccard、关键资产可达比例（仿 BloodHound 的 exposure）、包络宽度；节点、边 F1 降为辅助。理由：业界产品和 CTID 都以 choke point 为输出 [27]–[30]；SoK 和指南要求系统级指标 [1][3]。
3. **泛化只在跨数据源测试上声称**（AIT 训练 → CAM-LDS 测试、合成留出族、CybORG 真值动态）；AIT 八场景留一只称"同族未见实例"。理由：AIT-LDS 测试床由模型驱动生成、只变参数 [47]，留一基本是分布内测试，正中 Arp 的采样偏差陷阱 [9]。
4. **增量部分不报"快多少倍"，改报三个量**：暴露驻留时间（新暴露出现到图中反映）、修复确认延迟（修复后到确认相关路径全部断开）、陈旧度影响（图滞后时 choke point 和修复集偏移多少）。理由：推导本来不慢，MulVAL 是二次时间 [44]，精确增量引擎声称最快 740 倍 [45]，流水线中推理只占 2.7 s【预印本】[46]；实践者用"可容忍暴露时间"表述时效【二手】[35]，96% 的企业至少每季度变更一次环境【厂商自述】[36]；DeepStage 批评的正是"静态、预计算"[15]。
5. **范围声明（写一次即可）**：规则集覆盖 CVE 加网络可达性一类暴露；厂商报告的暴露主体是身份与凭证类错误配置（XM Cyber 称约 80%，本地环境 CVE 类不到 1%）【厂商自述】[27]，不在本文范围。

### 3.3 新增

1. **下游决策实验一：不确定性下稳健的 choke point 和最小修复集。** 修复集要对包络内所有可能事实集（或以高后验概率）都能切断目标；与只用 M(观测)、只用 M(宽松)、只用学习 MAP 得到的修复集比较漏切（修完仍有路径）和过修（多花的修复量）。理由：这是需求 1 的直接形式化；若写成带复杂度刻画和可扩展算法的组合问题，正是 AI 主会接收攻击图论文的方式 [20][21]【推断】。
2. **下游决策实验二：信息价值（下一步先补哪块数据）。** 对每个未知事实或数据源估计补齐后修复集的期望变化，画"采集预算—决策误差"曲线，与随机、按 CVSS、按度中心性的顺序比较。它把"待验证"层接上 CTEM 的验证阶段（需求 2、7），同一机制也回答"传感器放哪"，顺带覆盖检测缺口 [31]；上一轮的"主动事实获取"由此具体化。
3. **同信息量对照**：同一份原始观测分别交给拓扑图 GNN、无引擎的直接派生事实 GNN、启发式补全，另设 M(F\*) 上界和随机基线。理由：SoK 统计 50% 的论文收益来自环境给的额外信息，要求同等信息下比较 [1]；笔记 C 认为这是 A 能否成立的决定性实验。
4. **用真实缺失机制替代随机遮盖**：NVD Not Scheduled 造成的漏洞属性缺失、EDR 覆盖缺口造成的主机事实不可见、扫描器漏报 [38][39][27]。同一组证据直接构成动机段。
5. **统计**：AIT 只有 8 个场景，用场景级 bootstrap 并逐场景报告；学习部分多种子加置信区间 [1][10]。

## 4. 论文 B：保留 / 调整 / 新增

B 的问题本身在顶会有先例，风险几乎全在评估：脚本红方、有缺陷的诱饵、隐藏状态泄漏、单一环境、种子太少。新的问题陈述【推断】：在攻击图约束下操纵自适应模拟对手的信念，并量化这种操纵在不同攻击者知识水平下的价值。

### 4.1 保留

1. **G\*/G_D/G_A 三方形式化、欺骗价值（oracle 红方与误感知红方之间的防守效用差）和 level-2 防守方。** 以对手信念与误感知为核心的工作已进 AAMAS 2021/2024 主会、IJCAI 2020、USENIX Security 2021/2025、AIJ 2026、TIFS 2025 [7][8][17][18][19]；检索范围内没有工作把逻辑攻击图当作 G_A（笔记 A §4.2）。
2. **全知红方只作 oracle 基线；解概念只声称"各方在自己的感知博弈内最优反应"。**

### 4.2 调整

1. **超博弈降为建模工具**：标题和摘要卖"信念操纵与欺骗价值"，超博弈放进形式化一节。理由：网络安全方向以"超博弈"为名进 AI 主会的只有 IJCAI 2020 一篇 [17]；超博弈综述指出应用多是简化模型【预印本】[23]；欺骗综述指出已有工作里的攻击者往往比防守者"笨"、看不出欺骗 [22]。
2. **环境：CybORG++ 修复版 CAGE 2 做开发和主实验，CAGE 4（`DiscoverDeception`、随机拓扑、多蓝方）做第二环境。** 先做封装层审计（G_D 只读蓝方观测，G_A 只读红方观测，不读"忙碌"标志一类未暴露状态）和回合顺序敏感性实验。理由：原版 CAGE 2 有两处诱饵缺陷 [4]；隐藏标志影响约 100–146 分/回合 [2]；只换回合顺序 reward 就从 −17.2 掉到 −72.7 [1]；红方架构排名跨环境反转 [25]。
3. **对手梯度**，训练对手与评估对手分开，评估集含训练中没见过的策略：
   - L0 脚本红：B_line、Meander、CAGE 4 有限状态机红方。
   - L1 RL 红：无诱饵条件下训练、有诱饵条件下评估，保住它的无知。
   - L2 信念更新红：假设空间含"诱饵"，通过 `DiscoverDeception` 或等价机制更新信念、规避诱饵。
   - L3（可选）：已发表的 LLM agent，只接 CybORG 抽象动作接口，同预算报告成本 [49]。

   理由：过拟合官方红方的方案得分最高 [14]；蓝方遇到没见过的红方策略会退化，即使它更弱 [11]；自适应红方学会规避诱饵 [5]；CHeaT 评估了 7 种自适应对手策略 [7]；欺骗效果高度取决于攻击者知识【预印本】[24]。
4. **Tularosa 式 2×2：诱饵有无 × 攻击者是否被告知可能有欺骗。** "有诱饵、不告知"对应无知攻击者（超博弈），"有诱饵、告知"对应持有诱饵先验的攻击者（贝叶斯博弈）。Tularosa 的 130 多名职业红队员实验中，诱饵加告知影响最大 [8]；仿真设计与唯一的大规模人类实验结构同构，可部分回应"缺真实攻击者数据"【推断，笔记 C §3.2】。
5. **统计**：≥20 个训练种子 × 多次策略采样，两层方差分开报告；95% 分层 bootstrap 置信区间或 IQM；用近似最优反应报告可利用度。依据：SoK 建议 20–50 次运行 [1]；Agarwal [10]；CAGE 4 审计中 88.9% 的方差来自策略采样 [2]；综述把可利用度列为开放问题 [14]。
6. **G_D 只来自遥测**，与 A 共用观测管线，G\* 只用于评估。否则欺骗价值可能来自防守方拿到的额外信息（SoK 收益归因陷阱）[1][3]。
7. **定位与边界**：
   - 动机锚定两处：AISI 指出靶场缺主动防御者、并表示后续将在有防御的靶场中评估 [42][43]；CHeaT 说明"针对 AI 攻击 agent 的欺骗"已被 USENIX 接收 [7]。结论只声称"对仿真对手有效"。
   - 不声称直接响应 IARPA ReSCIND：BAA 排除只针对非人类攻击者的方案、纯欺骗技术和只在仿真网络中有效的方案 [41]。
   - 可借用 ReSCIND 的七项行为指标（攻击成功率、目标进度、首次告警时间、真阳性告警比、任务耗时、策略切换次数、浪费的尝试次数）和效应量门槛（Cohen's d ≥ 0.5），作为欺骗价值的落地度量。

### 4.3 新增

1. **主结果写成"欺骗价值随攻击者知识的衰减曲线"**：横轴为 L0→L3 及"告知"条件，纵轴为 Δ 及置信区间，另报 level-2 防守方能挽回多少。这是 CHeaT、Rouxii 和欺骗综述共同指向的问题 [7][22][24]；即使 L2 下 Δ 接近零，也是有信息量的结论。
2. **同信息量的蓝方对照**：Stackelberg/Nash 防守者之外，加"同样观测但不建模 G_A"的防守者和 CAGE 4 冠军风格的启发式蓝方。依据：CAGE 4 中排名靠前的启发式胜过所有 MARL 提交（部分核实）[13]；SoK 收益归因陷阱 [1]。
3. **（可选）用 MulVAL 枚举核对实验网络的设计外路径**，排除欺骗价值被设计外捷径扭曲；据笔记 B，AISI 在靶场中遇到过这类路径 [42]。

### 4.4 不采纳的建议

笔记 A 建议给 B 加仿真加真实（emulation）验证。不采纳：需要 CSLE 级基础设施（笔记 C），外部效度改由第二个仿真环境和 2×2 设计回应。

## 5. 不做清单

| # | 不做什么 | 原因与证据 | 对 A / B 的风险 |
|---|---|---|---|
| 1 | 新的进攻能力基准、LLM 渗透 agent 系统，或提升攻击 agent 能力的方法 | 最拥挤，ML 主会每届 3–5 篇 [51]；评分设计可让结论偏移最多 100% [50]；双重用途 [48] | B 的 LLM 红方只用已发表系统 |
| 2 | 把 NASim、CyberBattleSim 上 RL 攻击 agent 的成功率当贡献 | 2022–2026 未进任何安全四大或 ML 主会（笔记 A §2.1）；仿真器文档自承高度抽象，NASim 攻击者知道所有主机地址 [53] | B 不用它们做补充实验 |
| 3 | 只把 MulVAL 图转成 DRL 状态 | 这条线停在 workshop [16]；DeepStage 已把静态 MulVAL 当作被超越的基线 [15] | A 的下游实验不能写成这种形态 |
| 4 | 在原版 CAGE 2 上只对 B_line、Meander 刷 reward | 诱饵缺陷 [4]；赛后版本漂移 [12]；换红方后 −19.0 → −104.1 [1] | **B 高**：诱饵是核心机制 |
| 5 | 以"比 MulVAL 或 ThreatWeaver 快 X 倍"作头条 | 二次时间 [44]；740 倍 [45]；推理只占 2.7 s [46] | **A 中**：摘要不出现倍数 |
| 6 | 全路径枚举、可视化、"图更大" | 业界输出是 choke point 和 top-k；74% 暴露是死路【厂商自述】[27] | A：图规模只作工程报告 |
| 7 | 从零造新的通用 gym 或数字孪生 | 指南提醒谨慎自建中保真仿真 [3]；Yawning Titan 已归档、CybORG 已冻结（笔记 C §3.3） | 只做 CybORG 到 MulVAL 事实的桥接层并开源 |
| 8 | 以真实网络部署为主张的 sim-to-real | 需要 CSLE 级基础设施（笔记 C §4.3） | A 用真实日志数据集做事实级评估即可 |
| 9 | 以"攻破 DRL 防御者"为卖点的红队框架 | 2026 年已有 Trident 等多篇 [5]；双重用途 | B：自适应红方只作评估对手 |
| 10 | 没有人类数据却宣称"对真实攻击者有效" | Tularosa 是少数有真实红队数据的研究，作者自承只有两天、无在线防守者 [8] | **B 高**：措辞统一为"对仿真对手" |
| 11 | 人类被试实验（除非有合作方） | 需要 IRB 和专家样本；ReSCIND 已在系统性开展 [41] | B 用仿真 2×2 代替 |
| 12 | 只在"攻击者不知道诱饵、也不学习"的设定下报告欺骗价值 | 综述批评攻击者被设得比防守者笨 [22]；Kulkarni 等把攻击者发现欺骗后的行为列为超出范围【预印本】[26] | **B 高** |
| 13 | 把 AIT 留一场景当泛化 | 同模板参数化生成 [47]；Arp 的采样偏差 [9] | **A 高** |
| 14 | 声称直接响应 ReSCIND、收敛到超博弈纳什均衡，或以可解释性为主卖点 | BAA 排除条款 [41]；学习型 agent 只能声称感知博弈内最优反应；可解释性不是 agent 文献的顶会接收理由（笔记 A §3） | B；A 的推导链只作案例研究 |

## 6. 过审必做清单

| 项 | 论文 A | 论文 B | 依据 |
|---|---|---|---|
| 威胁模型与知识显式化 | 写清 L、U、F\* 对应的观测假设；图是防守方的感知，由防守方用自己的遥测计算，不公开真实网络的图 | 写清谁知道什么、G_A 怎样随时间更新、"告知"条件的含义 | [9]；笔记 D M1 |
| 强基线 | §3.1 基线组 + §3.3 同信息量对照 | 脚本、启发式、随机蓝方；Stackelberg/Nash；同观测不建模 G_A 的防守者 | [1][13] |
| 对手梯度 | 下游若接 CybORG，至少 L0、L1 | L0–L2 必做，L3 可选；训练与评估对手分开 | [1][3][5][14] |
| 信息量对照 | 同一观测交给拓扑 GNN、无引擎 GNN、启发式 | 欺骗价值来自 G_A 与 G\* 的差，不来自额外信息；通过封装层审计 | [1][2] |
| 迁移 | 跨数据源（CAM-LDS、合成留出族）；写明 LANL 标注偏差 | 两个环境、跨主机规模 | [9][25] |
| 统计 | 场景级 bootstrap，逐场景报告；学习部分多种子 | ≥20 种子 × 多次策略采样；CI 或 IQM；可利用度 | [1][2][10] |
| 指标 | 决策量为主，逐谓词和良基有效率为辅 | 失陷率、失陷时间、欺骗价值、感知差距、ReSCIND 式行为指标与效应量、蓝方动作分布、对正常业务的影响 | [3][41] |
| 伦理声明 | 防御用途、攻击图的双重用途、数据许可、不做再识别 | 红方只在仿真中运行，动作抽象，不接真实工具链；LLM 对手只用已发表系统；说明红方策略是否开源 | S&P 2027、CCS 2026、NeurIPS 清单 [48] |
| 开放 artifact | 规则、事实抽取器、合成生成器、评估脚本 | CybORG 补丁、三路观测桥接、红蓝策略、种子与 checkpoint | USENIX '27、CCS 要求 Open Science appendix [48]；对比表普遍缺可比信息 [2] |
| 成本报告（若用 LLM） | 报告抽取成本和留出集 | 报告成本、延迟，与 RL 红方同预算比较 | [49] |

## 7. 投稿目标与路线图的修改

### 7.1 会刊判断

1. **AI 主会**接收攻击图论文靠组合或博弈问题加算法 [20][21]；"攻击图 + 学习"和 CAGE 类 agent 从未进主技术 track，CAGE 4 论文在 AAAI 2025 的 IAAI 应用 track [13]。A 的学习部分撑不起 AAAI 主会，需要稳健修复集提供算法贡献。
2. **TDSC/TIFS**（CCF-A）有攻击图和靶场数据的传统：AIT-LDS 在 TDSC [47]，误设猜想博弈在 TIFS [19]，与 A 的新定位最吻合。
3. **对手信念类工作**在 AAMAS 主会、IJCAI 2020、USENIX 有先例 [7][8][17][18]；攻击图上的诱饵分配多在 AAMAS 扩展摘要或 GameSec [52]，进主会需要 B 的对手梯度和衰减曲线这类实证深度。ICLR 只在有一般性 ML 方法时现实（笔记 A §5.1）。

### 7.2 明确建议

| 论文 | 上一轮目标 | 调整后 | 理由 |
|---|---|---|---|
| A | AAAI-28 首选，TDSC/TIFS 期刊主线 | **默认 TDSC/TIFS**，2027-08/09 投出；AAAI-28 改为条件投稿：2027-06 底前稳健修复集有形式化（复杂度刻画加可扩展算法）且跨源结果过检查点才投 | 7.1 第 1、2 点 |
| B | IJCAI 2027（截稿约 2027-01 上中旬；官方 CFP 未发布，第三方站点给出 01-04 或 01-15，【未核实】）或 AAMAS 2028 | **放弃 IJCAI 2027，主投 AAMAS 2028**（按惯例约 2027-10，CCF-B）；IJCAI 2028 备选 | 对手梯度、≥20 种子、封装层审计在 Stage 0 结束（2027-02）前完成不了，IJCAI 2027 截稿更早 |
| AAAI-28 | — | 按惯例约 2027-07 下旬，CCF-A。**只投一篇**：A 满足上述条件投 A；否则 B 通过 2027-05-31 检查点且已有 CAGE 4 结果则投 B；都不满足不投 | 两篇压同一截稿会挤占评估时间【推断】 |
| 安全四大 | — | 不作首投；B 只有加入已发表 LLM agent 对手并有隔离靶场评估时才考虑 USENIX/CCS（先例 CHeaT），且伦理节和 artifact 齐备 | [7][48] |
| AICS@AAAI-27（AAAI-27 各 workshop 的统一截稿为 2026-11-20；AICS 本届是否开设、是否另定截稿【未核实】） | 投短版拿反馈 | 先到 AAAI-27 workshop 列表确认 AICS 存在；本周内能拿出形式化加小规模 CybORG++ 试跑才投，否则跳过 | 最多只剩 6 天；workshop 不计入 CCF |

### 7.3 路线图要改的节点

| 阶段 / 节点 | 时间 | 保留 | 新增或修改 | 截止或分支 |
|---|---|---|---|---|
| Stage 0 共享事实层 | 2026-11 至 2027-02 | 上一轮全部内容 | (a) 接入 CybORG++ 修复版 CAGE 2 和 CAGE 4，完成封装层审计和回合顺序检查；(b) 固定跨数据源划分协议（预注册式文档）；(c) 三种真实缺失机制的遮盖；(d) 决策量与同信息量基线的评估接口；(e) 对手梯度 L0、L1；(f) 统计脚手架 | (a) 2026-12-31；(b)(c) 2027-01-31；(d)–(f) 2027-02-28 |
| 外部节点 | 2026-12-16 | — | ICLR 2027 决定公布后复核 Trident、CyberAEBench [5][55]，被接收则更新 B 的新颖性表述 | 2026-12-31 |
| A 主体 | 2027-03 至 07 | 上一轮内容 | 新增稳健修复集与信息价值实验、增量三量、同信息量对照 | — |
| **A 检查点（保留）** | **2027-04-30** | 原判据：execCode、principalCompromised 召回显著高于 M(观测) 和 ProbLog 手设先验 | (i) 测试集至少含一个跨数据源划分；(ii) 新增：同信息量对照下，稳健 choke point recall@k 或修复集 Jaccard 的场景级 bootstrap 改进下界 > 0 | 都过：按计划；仅 (ii) 不过：收缩为"带保证的状态估计 + 基准"，走 TDSC/TIFS；(i) 不过：执行上一轮预案 |
| B 主体 | 2027-03 至 09 | 上一轮内容 | 03–05：CAGE 2 修复版上的 L0–L2 与 2×2；06–08：CAGE 4、可利用度、行为指标；09：写作 | AAMAS 2028 |
| **B 检查点（新增）** | **2027-05-31** | — | CAGE 2 修复版上，L1、L2 红方下欺骗价值 Δ 的 95% CI 下界 > 0（≥20 种子），并报告"告知"条件下的 Δ；封装层审计未过不报告 CAGE 4 数字 | 通过：按计划，参与 AAAI-28 取舍；不通过：主结论改为"欺骗价值随攻击者知识的衰减及 level-2 防守方能挽回多少"，仍投 AAMAS 2028 |
| C 联合主张 | 2027-07 后 | 上一轮内容 | 在精确、学习、陈旧三种 G_D 来源外，加"只用已证明层"作第四种【推断】 | — |

## 8. 已核实项、冲突裁定与仍未核实的点

### 8.1 已核实

- **主会话核实**：SoK 已被 USENIX Security 2026 接收 [1]；CAGE 4 审计的忙碌标志、99.58 / 145.98 和 88.9% [2]；Trident 摘要的 522% 与 decoy avoidance [5]；Incalmo [6]、CHeaT [7] 的接收状态；Hicks et al. 为预印本 [3]；NVD 新政 [38]；AISI 2026-03-16 一文 [42]。
- **本报告核实**：
  - **AISI 2026-04-13 博客** [43]：原文说靶场缺主动防御者和防御工具、告警不受惩罚，因此无法确定模型能否攻击防御良好的系统；并以确定语气写明后续将在模拟加固、有防御（主动监控、端点检测、实时事件响应）的靶场中评估能力。原文没说由 AISI 自己建设，故不写"建设计划"。
  - **DeepStage** [15]：arXiv comments 写明被 IEEE CSR 2026 接收；摘要没提 MulVAL，对 Le et al. 的批评出自正文（据笔记 C）。

### 8.2 冲突裁定

| 冲突 | 一方 | 另一方 | 裁定 |
|---|---|---|---|
| SoK 状态 | 笔记 C：预印本 | 笔记 A、D：已接收 | **已接收**（USENIX Security 2026） |
| Trident 降幅 | 笔记 D：628%（OpenReview） | 笔记 C：522%（arXiv） | 写 **522%**，注明 OpenReview 版本数字不同、指标定义需读原文 |
| AISI 是否"计划建设"带防御靶场 | 笔记 B：计划建设 | 主会话：03-16 一文只是试探语气 | 03-16 是试探语气；04-13 对"后续在有防御靶场中评估"用确定语气，但不涉及谁来建设 |
| B 是否加仿真加真实验证 | 笔记 A：加 | 笔记 C：不做真实部署式 sim-to-real | **不加**（§4.4） |
| SoK 陷阱占比 | 笔记 C："完全没有"口径（非平稳 34.9%、无方差分析 57.6%） | 笔记 D："完全或部分"口径（54.6%、66.7%） | 口径不同，不矛盾；本报告统一用"完全或部分" |
| B 的对手是否必含 LLM agent | 笔记 A：应含 | 笔记 C、D：可选，只放在抽象接口 | **可选**（L3），理由是双重用途和成本；"顶会对手正向 LLM 迁移"的风险在相关工作中正面说明 |

### 8.3 仍未核实

1. **会议覆盖缺口**：CCS 2025/2026 未全量抓取，AAAI-26、ICML 2026、IJCAI 2026 未做全量标题过滤，"攻击图 + DRL 从未进主会"在这些会议上可能有遗漏（笔记 A §0）。
2. **ICLR 2027 结果**：Trident、CyberAEBench 在审，2026-12-16 公布 [5][55]。
3. **CAGE 4"启发式胜过所有 MARL"**只部分核实（Wiley 403）[13]。
4. **厂商与 Gartner 数字**均为自有样本或转述；NVD 未补全比例各来源 32%–80% 不等。
5. **实践者是否信任概率化攻击路径**：没有用户研究，"已证明 / 待验证"的说服力只是推断。
6. **会议日期与规则**：AAAI-28、AAMAS 2028、IJCAI 2028 截稿按惯例推测；AAAI-28 规则未发布。
7. **稳健修复集的复杂度**：本报告没有检索 AND/OR 攻击图割集问题的已有复杂度结论，写形式化前需补。
8. **其他**：Rouxii 等 2026 年欺骗预印本未见接收；AAMAS 2026 两篇欺骗主会论文是否涉及网络安全未核实；CAM-LDS 是否含防火墙规则集仍未核实。

## 9. 参考文献

[1] McFadden et al., *SoK: The Pitfalls of Deep Reinforcement Learning for Cybersecurity*.【已接收】USENIX Security 2026. https://arxiv.org/abs/2602.08690
[2] Rice, Park & Kwasinski, *What a CAGE 4 Score Measures*.【预印本】2026-11-10. https://arxiv.org/abs/2611.14068
[3] Hicks et al., *Building Better Environments for Autonomous Cyber Defence*.【预印本】https://arxiv.org/abs/2604.08805
[4] Emerson et al., *CybORG++*.【预印本】https://arxiv.org/abs/2410.16324
[5] Trident.【预印本】arXiv 2608.04317；OpenReview 版本在 ICLR 2027 审稿中. https://arxiv.org/abs/2608.04317
[6] *Incalmo: An Autonomous LLM-assisted System for Red Teaming Multi-Host Networks*.【已接收】IEEE S&P 2026. https://sp2026.ieee-security.org/accepted-papers.html
[7] Ayzenshteyn et al., *Cloak, Honey, Trap: Proactive Defenses Against LLM Agents*.【已接收】USENIX Security 2025. https://usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn
[8] Ferguson-Walter et al., *Examining the Efficacy of Decoy-based and Psychological Cyber Deception*.【已接收】USENIX Security 2021. https://www.usenix.org/conference/usenixsecurity21/presentation/ferguson-walter
[9] Arp et al., *Dos and Don'ts of Machine Learning in Computer Security*.【已接收】USENIX Security 2022. https://www.usenix.org/conference/usenixsecurity22/presentation/arp
[10] Agarwal et al., *Deep RL at the Edge of the Statistical Precipice*.【已接收】NeurIPS 2021. https://arxiv.org/abs/2108.13264
[11] Wolk et al., *Beyond CAGE: Investigating Generalization of Learned Autonomous Network Defense Policies*.【已接收·workshop】NeurIPS 2022 RL4RealLife. https://arxiv.org/abs/2211.15557
[12] Claypoole et al., *Interpreting Agent Behaviors in RL-Based Cyber-Battle Simulation Platforms*.【已接收·workshop】AICS@AAAI-25. https://arxiv.org/abs/2506.08192
[13] Kiely et al., *Exploring the Efficacy of MARL for ACD: A CAGE Challenge 4 Perspective*.【已接收】AAAI 2025（IAAI 应用 track）；"启发式胜过 MARL"【部分核实】. https://ojs.aaai.org/index.php/AAAI/article/view/35158
[14] Palmer et al., *Deep Reinforcement Learning for Autonomous Cyber Defence: A Survey*.【预印本】https://arxiv.org/abs/2310.07745
[15] Phan, Nguyen & Bauschert, *DeepStage*.【已接收】IEEE CSR 2026. https://arxiv.org/abs/2603.16969
[16] 攻击图作为 RL 状态：Le et al., AutonomousCyber@CCS 2024（https://openreview.net/forum?id=d7gnO6rvsk ）；Hu et al., EuroS&PW 2020；Cody et al., IEEE DSC 2022（https://arxiv.org/abs/2201.12416 ）；Nyberg & Johnson, WOSOC@NDSS 2023（https://arxiv.org/abs/2304.11084 ）.【已接收·workshop/次档】
[17] Kulkarni & Fu, *Synthesis of Deceptive Strategies in Reachability Games with Action Misperception*.【已接收】IJCAI 2020. https://www.ijcai.org/proceedings/2020/31
[18] Shinde, Doshi 等：Factored I-POMDPs（AAMAS 2021）；认知偏差建模（AAMAS 2024）；AIJ 356（2026）.【已接收】https://doi.org/10.1016/j.artint.2026.104540
[19] Hammar et al., *Automated Security Response through Online Learning with Adaptive Conjectures*.【已接收】IEEE TIFS 2025. https://arxiv.org/abs/2402.12499
[20] Guo et al., AD 攻击图：AAAI 2022、AAAI 2023、IJCAI 2024.【已接收】https://ojs.aaai.org/index.php/AAAI/article/view/21167
[21] Durkota et al., *Optimal Network Security Hardening Using Attack Graph Games*.【已接收】IJCAI 2015. https://ijcai.org/proceedings/2015/80
[22] Zhu et al., 防御性欺骗综述（博弈论与机器学习）. 据检索为 IEEE COMST 2021【卷期未核对】. https://arxiv.org/abs/2101.10121
[23] Trencsenyi, Mensfelt & Stathis, 超博弈综述.【预印本】https://arxiv.org/abs/2507.19593
[24] Rouxii.【预印本】https://arxiv.org/abs/2609.26555
[25] *No One Architecture Fits All*.【预印本】https://arxiv.org/abs/2610.00557
[26] Kulkarni, Cohen, Kamhoua & Fu, 图上安全博弈中的诱饵分配.【预印本】https://arxiv.org/abs/2407.14436
[27] XM Cyber / Cyentia, *Navigating the Paths of Risk*（2024）.【厂商自述】https://www.cyentia.com/publication/2024-navigating-the-paths-of-risk/
[28] BloodHound Glossary.【厂商文档】https://bloodhound.specterops.io/resources/glossary/overview
[29] Microsoft Security Exposure Management.【厂商文档】https://learn.microsoft.com/en-us/security-exposure-management/work-attack-paths-overview
[30] MITRE CTID, *Top ATT&CK Techniques*.【报告】https://ctid.mitre.org/projects/top-attack-techniques/
[31] Picus, *Blue Report 2025*（转述）.【厂商自述】https://www.bleepingcomputer.com/news/security/known-emerging-unstoppable-ransomware-attacks-still-evade-defenses/
[32] CardinalOps 2025（转述）.【厂商自述】https://www.helpnetsecurity.com/2025/06/09/siem-detection-coverage/
[33] Horizon3.ai NodeZero.【厂商自述】https://horizon3.ai/intelligence/blogs/fix-what-matters-most-six-new-nodezero-capabilities-that-redefine-risk-based-vulnerability-management/
[34] Gartner, *Market Guide for Adversarial Exposure Validation*（2025-03）.【二手】https://www.gartner.com/en/documents/6255151
[35] Gartner 2026"tolerable exposure time"（博客转述）.【二手】https://softwarestrategiesblog.com/2026/10/12/gartner-frontier-ai-vulnerability-management-tolerable-exposure-time/
[36] Pentera, *State of Pentesting 2025*.【厂商自述】https://pentera.io/blog/aligning-security-testing-with-it-infrastructure-changes/
[37] Cyentia, *Prioritization to Prediction* Vol. 8.【报告】https://www.cyentia.com/publication/prioritization-to-prediction-vol-8/
[38] SecurityWeek, NIST 调整 NVD 补全优先级（2026-04-16）.【新闻，已核实】https://www.securityweek.com/nist-prioritizes-nvd-enrichment-for-cves-in-cisa-kev-critical-software/
[39] Frazer-Nash, *ARCD Track 1 Newsletter*（2025-02）.【报告】https://fnc.co.uk/media/zgfplvu0/arcd-newsletter-feb-2025.pdf
[40] DARPA CASTLE.【政府】https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments
[41] IARPA ReSCIND BAA.【政府】https://www.iarpa.gov/images/research-programs/RESCIND/ReSCIND_BAA.pdf
[42] UK AISI, 多步网络攻击场景评估（2026-03-16）.【政府博客，已核实】https://www.aisi.gov.uk/blog/how-do-frontier-ai-agents-perform-in-multi-step-cyber-attack-scenarios
[43] UK AISI, Claude Mythos Preview 网络能力评估（2026-04-13）.【政府博客，已核实】https://www.aisi.gov.uk/blog/our-evaluation-of-claude-mythos-previews-cyber-capabilities
[44] Ou, Boyer & McQueen, *A Scalable Approach to Attack Graph Generation*.【已接收】ACM CCS 2006. https://cse.usf.edu/~xou/publications/ccs06.pdf
[45] ThreatWeaver.【已接收】Computers & Security 2026. https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586
[46] LLM + MulVAL 流水线.【预印本】https://arxiv.org/abs/2609.15523
[47] Landauer et al., *Maintainable Log Datasets for Evaluation of Intrusion Detection Systems*.【已接收】IEEE TDSC 2023. https://doi.org/10.1109/TDSC.2022.3201582
[48] 会议政策：S&P 2027 CFP（https://sp2027.ieee-security.org/cfpapers.html ）；USENIX Security '27 CFP（https://www.usenix.org/node/321195 ）；CCS 2026 CFP（https://sigsac.org/ccs/CCS2026/call-for/call-for-papers.html ）；NeurIPS Paper Checklist.【官方】
[49] Kapoor et al., *AI Agents That Matter*.【已接收】TMLR 2025. https://arxiv.org/abs/2407.01502
[50] Zhu et al., *Establishing Best Practices in Building Rigorous Agentic Benchmarks*.【已接收】NeurIPS 2025 D&B. https://arxiv.org/abs/2507.02825
[51] LLM 攻击 agent 基准：Cybench（ICLR 2025）、CVE-Bench（ICML 2025）、BountyBench（NeurIPS 2025 D&B）、CyberGym（ICLR 2026）、PACEbench（ICLR 2026，据笔记 A；https://arxiv.org/abs/2510.11688 ）.【已接收】
[52] 攻击图上的欺骗分配：Milani et al., GameSec 2020（https://doi.org/10.1007/978-3-030-64793-3_8 ）；Ma et al., AAMAS 2023 扩展摘要.【已接收】
[53] NASim 文档 *Sim-to-Real Gap Considerations*；CyberBattleSim README.【官方文档】https://networkattacksimulator.readthedocs.io/en/latest/explanations/sim_to_real.html
[54] Lohn et al., *Autonomous Cyber Defence: A roadmap from lab to ops*（CETaS/CSET 2023）.【报告】https://cetas.turing.ac.uk/sites/default/files/2023-06/autonomous_cyber_defence_final_report.pdf
[55] CyberAEBench.【ICLR 2027 在审】https://openreview.net/forum?id=6d3RP66ANZ
