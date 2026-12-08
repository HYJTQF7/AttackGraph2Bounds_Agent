# OpenReview顶会尚未接收学习式MulVAL攻击图工作

截至2026-11-12，在OpenReview上审稿的ML/AI顶会和期刊里，**没有一篇已接收论文用GNN等学习方法生成MulVAL规则语义的逻辑攻击图，也没有一篇对它做增量更新**。已接收的LLM agent和RL agent论文同样没有生成或增量更新过逻辑攻击图。在OpenReview检索中，“MulVAL”只有10条记录，“logical attack graph”只有5条，全部是从dblp导入的非ML会议论文，会议自己托管的投稿为零（[OpenReview search API](https://api2.openreview.net/notes/search?term=MulVAL&source=forum)）。

逐年核实后，最契合的OpenReview平台有以下几个：
- AAAI主技术track：从AAAI-25起才迁到OpenReview，有“APP: Security & Privacy Applications”和“KRR: Neuro-Symbolic Reasoning”等关键词。
- ICLR：第七版CCF目录把它新列为A类。
- ICML的“application-driven machine learning”领域。
- NeurIPS Evaluations and Datasets Track。
- KDD Research Track。

2026-11-12之后最近的CCF-A窗口是ICML 2027，预计2027年1月下旬截稿，但官方CFP尚未发布。11月20日截稿的AICS@AAAI-27 workshop适合拿早期反馈，但不计入CCF。

已接收的近邻工作分在两端，彼此还没有交汇：
- 一端是动态溯源图检测、流量图入侵检测这类“图由确定性流程构建、模型只负责打分”的安全图学习。
- 另一端是“GNN等价于Datalog”、忠实规则抽取、神经算法推理这类方法论文。

安全领域的期刊和会议（非OpenReview）已经有两类工作：
- 精确的符号增量引擎：ThreatWeaver（很可能即Gao et al., Computers & Security 2026）和Saha（CCS 2008）。
- 学习式攻击路径或攻击图生成：SPGNN-API（IEEE TIFS 2024）和DeepAG（IEEE TDSC 2023）。

所以“ML生成攻击图”和“增量逻辑攻击图”单独拿出来都不新，能主张的创新只在一个组合上：学习MulVAL推导事实，做增量更新，评估对MulVAL的忠实度，并在公开遥测数据上建基准。最大的审稿风险有两个。一是审稿人会问：既然精确增量引擎已经存在，为什么还要学？二是已有一批反例证明，有界深度的GNN表达不了可达性，高准确率也不等于学会了规则。

## 逐年核实后，同时具备OpenReview、CCF-A和安全应用入口的只有AAAI、KDD和WWW 2027

会议是否在OpenReview上审稿要按年份逐一确认，不能当成固定属性。本次逐年查询了OpenReview API里各会议的venue group，并和官方CFP交叉核对；group存在只说明该track设在OpenReview上。

**AAAI主技术track直到AAAI-25才迁到OpenReview**：`AAAI.org/2024/Conference`返回“Group Not Found”，AAAI-25、AAAI-26、AAAI-27都有group（[OpenReview API AAAI-24](https://api2.openreview.net/groups?id=AAAI.org/2024/Conference)；[OpenReview AAAI-25](https://openreview.net/group?id=AAAI.org/2025/Conference)；[OpenReview API AAAI-27](https://api2.openreview.net/groups?id=AAAI.org/2027/Conference)）。有说法称AAAI-24主track用的是CMT，但只有博客来源，未核实。因此AAAI 2022、2023、2024的论文都不是在OpenReview上审的。

**The Web Conference来回切换过平台**：
- 2024、2025年研究track在OpenReview。
- 2026年研究track改用EasyChair，CFP原文为“We will use EasyChair to manage the submissions and reviewing”；当年OpenReview上只有Industry track和workshop。
- 2027年又回到OpenReview。
- 来源：[WWW 2026 research CFP](https://www2026.thewebconf.org/calls/research-tracks.html)；[OpenReview WWW 2026 prefix](https://api2.openreview.net/groups?prefix=ACM.org/TheWebConf/2026)；[WWW 2027 research CFP](https://www2027.thewebconf.org/?p=296)。

**IJCAI主track从未用过OpenReview**：IJCAI 2025用CMT，IJCAI-ECAI 2026用Chairing Tool，IJCAI 2027主页没有说明平台（[IJCAI-ECAI 2026 CFP](https://2026.ijcai.org/ijcai-ecai-2026-call-for-papers-main-track/)；[IJCAI 2025 CFP](https://2025.ijcai.org/?p=1068)）。

最懂MulVAL和攻击图的S&P、USENIX Security、CCS、NDSS、ACSAC、RAID**全部使用HotCRP**（[USENIX Security '27 CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers)；[CCS 2026 CFP](https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html)；[NDSS 2027 CFP](https://www.ndss-symposium.org/ndss2027/submissions/call-for-papers/)）。SaTML 2023–2024在OpenReview，2025年和2027年用HotCRP，2026年未核实（[OpenReview SaTML 2024](https://openreview.net/group?id=IEEE.org/SaTML/2024/Conference)；[SaTML 2025 CFP](https://satml.org/2025/participate-cfp/)）。

下表中的平台依据OpenReview group和官方CFP；等级依据CCF第七版官方PDF（[CCF第七版目录PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)）和CORE门户ICORE2026（[CORE ICORE2026](https://portal.core.edu.au/conf-ranks/?search=ICLR&by=all&source=ICORE2026&sort=arank&page=1)）。

| 会议 / track | 2024 | 2025 | 2026 | 2027 | CCF第七版（2026） | ICORE2026 |
|---|---|---|---|---|---|---|
| ICLR（[2026 group](https://openreview.net/group?id=ICLR.cc/2026/Conference)） | ✓ | ✓ | ✓ | ✓（已截稿） | **A（新增，人工智能#7）** | A* |
| NeurIPS 主track（[2026 group](https://openreview.net/group?id=NeurIPS.cc/2026/Conference)） | ✓ | ✓ | ✓ | 尚无group（[API 404](https://api2.openreview.net/groups?id=NeurIPS.cc/2027/Conference)） | A | A* |
| NeurIPS D&B，2026年更名Evaluations and Datasets Track（[E&D group](https://openreview.net/group?id=NeurIPS.cc/2026/Evaluations_and_Datasets_Track)） | ✓ | ✓ | ✓ | 尚无group | 非主研究track，能否按A认定看单位政策 | — |
| ICML（[2027 group](https://openreview.net/group?id=ICML.cc/2027/Conference)） | ✓ | ✓ | ✓ | ✓（group已建，尚无Submission邀请） | A | A* |
| AAAI 主技术track | **✗（无group）** | ✓ | ✓ | ✓ | A | A* |
| KDD Research / ADS / D&B（[2024](https://openreview.net/group?id=KDD.org/2024/Research_Track)） | ✓ | ✓ | ✓ | ✓（Cycle 1） | A（数据库/数据挖掘/内容检索） | A* |
| WWW 研究track | ✓ | ✓ | **✗（EasyChair）** | ✓ | A（交叉/综合/新兴） | A* |
| TMLR（期刊，[主页](https://jmlr.org/tmlr/)） | 滚动 | 滚动 | 滚动 | 滚动 | 未列入 | — |
| COLM（[2026 group](https://openreview.net/group?id=colmweb.org/COLM/2026/Conference)） | ✓ | ✓ | ✓ | 尚无group | 未列入 | 未排名 |
| UAI（[2026 group](https://openreview.net/group?id=auai.org/UAI/2026/Conference)） | ✓ | ✓ | ✓ | 尚无group | B | A |
| AISTATS（[parent](https://api2.openreview.net/groups?parent=aistats.org/AISTATS)） | 未核实 | ✓ | ✓ | ✓ | C | A |
| LoG（[2026 group](https://openreview.net/group?id=logconference.io/LOG/2026/Conference)） | ✓ | ✓ | ✓ | — | 未列入 | 未排名 |
| ARR（ACL / EMNLP / NAACL） | ✓ | ✓ | ✓ | 周期未公布 | A / B / B | A* / A* / A |
| IJCAI 主track | ✗ | ✗（CMT） | ✗（Chairing Tool） | 未核实 | **B（由A降级，#14）** | A* |
| CIKM（[2026 CFP](https://cikm2026.diag.uniroma1.it/full-research-papers/)） | ✗ | ✗ | ✗（EasyChair） | — | B | A |
| S&P / USENIX Sec / CCS / NDSS | 未逐年核实 | HotCRP（CCS） | HotCRP（USENIX、CCS、NDSS） | HotCRP（S&P、USENIX、NDSS） | A | A* |
| ACSAC / RAID | 未核实 | HotCRP（RAID） | HotCRP（ACSAC） | — | B | A |

关于CCF目录有三点要注意。

第一，引用时以官方PDF为准。CCF于**2026-03-31正式发布第七版目录**，4月9日修正了一处勘误。与2022版相比，新增期刊14个、会议23个，升级期刊6个、会议5个，移除会议1个，降级会议2个、期刊1个（[CCF第七版发布通知](https://www.ccf.org.cn/Academic_Evaluation/By_category/)）。截至2026-11-12，CCF官网“人工智能”分领域HTML页面仍是2022版内容：IJCAI列A类第7，没有ICLR（[CCF AI分领域页面（旧版内容）](https://www.ccf.org.cn/Academic_Evaluation/AI/)），所以必须引用官方PDF。按PDF：
- ICLR新列为人工智能A类第7，出版方标为“OpenReview”。
- IJCAI降为B类第14，但它在CORE仍是A*。面向CCF评价时，这一分歧要单独说明（[CORE IJCAI](https://portal.core.edu.au/conf-ranks/?search=IJCAI&by=all&source=ICORE2026&sort=arank&page=1)）。
- WWW的A类属于“交叉/综合/新兴”领域，不在数据挖掘领域。

第二，**只有“Full paper”或“Regular paper”计入目录**。通知原文明确排除Short paper、Demo paper、Findings和伴随会议的Workshop（[CCF第七版发布通知](https://www.ccf.org.cn/Academic_Evaluation/By_category/)）。所以WWW 2027短文、AICS workshop论文即使挂在CCF-A会议名下，也不算CCF-A。

第三，由此筛下来，OpenReview平台中既是CCF-A、CFP里又有明确安全应用入口的，只有**AAAI、KDD和WWW 2027**。ICLR、NeurIPS、ICML也是A类，但偏方法导向。只看OpenReview会议还有一个代价：会把最懂攻击图的安全审稿人群体排除在外。

## AAAI-28主技术track最对口，ICML 2027是11月12日之后最近的CCF-A窗口

各会议的主题文本决定了论文需要怎样包装。

**AAAI-27**的关键词表原文同时覆盖安全应用和神经符号逻辑：
- 安全类：“APP: Security & Privacy Applications”“PEAI: Privacy & Security”“MAS: Agentic Safety, Security & Alignment”。
- 逻辑/神经符号类：“KRR: Neuro-Symbolic Reasoning”“KRR: Logic Programming & Description Logics”“ML: Neuro-Symbolic Learning”“KRR: Action, Change & Spatio-Temporal Reasoning”。
- 图学习类：“ML: Graph-based Machine Learning”。
- 和超博弈下游衔接有关的：“GTEP: Game Theory, Equilibrium & Imperfect Information”“MAS: MAS under Uncertainty & Adversarial Agents”。
- 但没有任何关键词直接点名Datalog或cybersecurity（[AAAI-27 Areas and Topics](https://aaai.org/conference/aaai/aaai-27/areas-and-topics/)）。
- AAAI-27第一阶段采用“两份评审加一份AI生成的、不参与决策的评审”（[AAAI-27 main track call](https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/)）。

**ICLR 2027**的主题列表里有“neurosymbolic & hybrid AI systems (physics-informed, logic & formal reasoning, etc.)”“learning on graphs and other geometries & topologies”和“datasets and benchmarks”（[ICLR 2027 CFP](https://iclr.cc/Conferences/2027/CallForPapers)）。

**ICML 2026**设有“application-driven machine learning”领域，面向“driven by the needs of end-users in applications”的技术、问题和数据集（[ICML 2026 CFP](https://icml.cc/Conferences/2026/CallForPapers)）；ICML 2027的CFP页面仍写着“will be posted here soon”（[ICML 2027 CFP](https://icml.cc/Conferences/2027/CallForPapers)）。

**NeurIPS 2026**主track没有安全类主题，同一篇论文不能同时投多个track。E&D Track原名Datasets & Benchmarks，现在面向“the science and practice of evaluation in AI/ML”（[NeurIPS 2026 CFP](https://neurips.cc/Conferences/2026/CallForPapers)；[NeurIPS 2026 E&D CFP](https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets)）。

**KDD 2027 Research Track**的相关主题组有“Trustworthy and Responsible Data Science”（含data security）、“structured and relational learning”和“knowledge graph construction”，但没有点名网络安全。ADS track要求报告“post-launch performance”（[KDD 2027 Research CFP](https://kdd2027.kdd.org/research-track-call-for-papers/)；[KDD 2027 ADS CFP](https://kdd2027.kdd.org/applied-data-science-ads-track-call-for-papers/)）。

**WWW 2027**的“Security and Privacy”track以Web和agent安全为主，企业网络攻击图投过去需要补一个Web角度（[WWW 2027 research CFP](https://www2027.thewebconf.org/?p=296)）。

下表的契合度是根据上述CFP范围文本作出的判断。

| OpenReview会议 | 建议track / 主题领域 | 契合度 | 理由与风险 |
|---|---|---|---|
| AAAI-28主技术track（AAAI-27已截稿） | APP: Security & Privacy Applications，加KRR: Neuro-Symbolic Reasoning或ML: Graph-based Machine Learning | **高** | 唯一同时具备CCF-A、安全应用关键词和逻辑编程/神经符号关键词的OpenReview会议 |
| ICML 2027 | application-driven machine learning | 中高 | 欢迎问题驱动、数据集驱动的工作；截稿时间最近 |
| ICLR 2028 | neurosymbolic & hybrid AI systems；learning on graphs | 中高 | 已是CCF-A；需要一个超出MulVAL的一般性ML主张，例如增量Datalog不动点的神经近似 |
| NeurIPS 2027 E&D | Evaluations and Datasets Track | 若主贡献是基准则高 | 适合在AIT-LDS、LANL、CybORG时间窗上带MulVAL标注的基准；纯方法论文投主track契合度弱 |
| KDD 2027 Cycle 2 / KDD 2028 | Research Track（Trustworthy and Responsible Data Science；图应用）或D&B | 中高 | ADS需要真实部署和上线后指标，难度大 |
| WWW 2028 | Security and Privacy；Graph Algorithms and Modeling for the Web | 中低 | 主题偏Web |
| LoG / TMLR | 主会 / 滚动投稿 | 社区契合中等，评价价值低 | 均不在CCF目录 |

论文框架决定投哪个会：
- 写成“学习执行或近似增量Datalog推理”，对应ICLR神经符号领域或AAAI的KRR关键词。
- 写成“有真实数据的安全应用GNN”，对应AAAI的APP关键词、ICML application-driven或KDD。
- 写成“漂移下的攻击图生成基准”，对应NeurIPS E&D或KDD D&B。

**Workshop方面，最直接相关的是AAAI的AICS（Artificial Intelligence for Cyber Security）**：
- AAAI-25、-26、-27三届都在OpenReview上；AAAI-24的OpenReview workshop列表里没有AICS（[OpenReview AICS 2027](https://openreview.net/group?id=AAAI.org/2027/Workshop/AICS)；[AAAI-24 workshops](https://api2.openreview.net/groups?parent=AAAI.org/2024/Workshop)）。
- AICS-27截稿为**2026-11-20 AoE**，OpenReview提交邀请的duedate是2026-11-21 10:59 UTC，通知日期为12月11日（[OpenReview AICS-27 invitation](https://api2.openreview.net/invitations?id=AAAI.org/2027/Workshop/AICS/-/Submission)；[AICS 2027站点](https://aics.site/AICS2027/)）。
- AICS站点上其他日期有明显笔误，例如“December 15, 2016”，只应采信上面这两个日期。

其他OpenReview workshop：
- 神经符号：AAAI-27的NeSy-FM（[group](https://openreview.net/group?id=AAAI.org/2027/Workshop/NeSy-FM)）和NeusymBridge（[group](https://openreview.net/group?id=AAAI.org/2027/Workshop/NeusymBridge)）。
- 网络运维agent：AAAI-27 A2NetOps（[group](https://openreview.net/group?id=AAAI.org/2027/Workshop/A2NetOps)）。
- 时序图学习：NeurIPS 2023 TGL（[group](https://openreview.net/group?id=NeurIPS.cc/2023/Workshop/TGL)）、KDD 2025 TGL（[group](https://openreview.net/group?id=KDD.org/2025/Workshop/TGL)）。
- 图基础模型：ICML 2026 GFM（[group](https://openreview.net/group?id=ICML.cc/2026/Workshop/GFM)）。
- agent安全：ICLR 2026和NeurIPS 2026的AIWILD（[ICLR 2026](https://openreview.net/group?id=ICLR.cc/2026/Workshop/AIWILD)；[NeurIPS 2026](https://openreview.net/group?id=NeurIPS.cc/2026/Workshop/AIWILD)）、NeurIPS 2023 MASEC（[group](https://openreview.net/group?id=NeurIPS.cc/2023/Workshop/MASEC)）。

截至11月12日，ICLR 2027的workshop尚未在OpenReview建group（[ICLR 2027 workshop children](https://api2.openreview.net/groups?parent=ICLR.cc/2027/Workshop)）。没有找到专门讨论攻击图或CybORG的OpenReview workshop。

| 会议 | 2026-11-12之后的截稿 / 节点 | 平台 | 是否计入CCF | 来源 |
|---|---|---|---|---|
| WWW 2027 Short Papers | 全文**2026-11-16 AoE**（摘要11-09已过）；通知2027-01-04 | OpenReview | 短文不计入 | [WWW 2027 CFP](https://www2027.thewebconf.org/?p=296)；[OpenReview](https://openreview.net/group?id=ACM.org/TheWebConf/2027/Conference_Short_Papers) |
| AICS @ AAAI-27 | **2026-11-20 AoE**；通知2026-12-11 | OpenReview | workshop不计入 | [AICS 2027](https://aics.site/AICS2027/) |
| IJCAI 2027 | 摘要**2027-01-04**，全文**01-11** AoE；通知04-21；Kyoto，8月7–13日 | 非OpenReview（具体平台未核实） | B | [IJCAI 2027](https://2027.ijcai.org/) |
| ICML 2027 | **预计2027年1月下旬**；官方CFP截至11-12未发布；第三方聚合站给出的1月16日/22日为“projected”估计，不可当作事实 | OpenReview | A | [ICML 2027 CFP](https://icml.cc/Conferences/2027/CallForPapers)；[OpenCurious（非官方）](https://www.opencurious.com/ai-conference-deadlines/icml-2027) |
| KDD 2027 Cycle 2 | 未公布；按KDD 2026 Cycle 2（2026-02-09 UTC）推测约2027年2月初 | OpenReview | A | [KDD 2026 C2](https://openreview.net/group?id=KDD.org/2026/Research_Track_Cycle_2) |
| NeurIPS 2027 主track / E&D | 未公布；往年在5月（2026年全文截稿为05-06 AoE） | OpenReview | A（主track） | [NeurIPS 2026 CFP](https://neurips.cc/Conferences/2026/CallForPapers) |
| AAAI-28 | 未公布；按AAAI-27（OpenReview截稿2026-07-29 UTC）推测约2027年7月底 | OpenReview | A | [AAAI-27](https://aaai.org/conference/aaai/aaai-27/) |
| ICLR 2028 | 未公布；按ICLR 2027（全文09-25）推测约2027年9月底 | OpenReview | A | [ICLR 2027 Dates](https://iclr.cc/Conferences/2027/Dates) |
| TMLR | 滚动投稿 | OpenReview | 不在目录 | [TMLR](https://jmlr.org/tmlr/) |
| ARR | 2027周期表未公布；ACL 2027的最终ARR提交为“January 2027” | OpenReview | ACL为A，EMNLP、NAACL为B | [ARR dates](http://aclrollingreview.org/dates) |

还有几个正在进行的周期：
- ICLR 2027作者-审稿人讨论到11月18日，最终决定**12月16日**公布（[ICLR 2027 Dates](https://iclr.cc/Conferences/2027/Dates)）。
- AAAI-27最终通知在**11月30日**（[AAAI-27](https://aaai.org/conference/aaai/aaai-27/)）。
- KDD 2027 Cycle 1在**11月14日**通知（[KDD 2027 Research CFP](https://kdd2027.kdd.org/research-track-call-for-papers/)）。

ICLR 2027的投稿队列里有若干相关论文（见下两节），12月16日之后应重新核对一遍相关工作。

## 已接收论文中没有一篇学习MulVAL推导，近邻分别在安全图检测和神经Datalog两端

**检索方法**：用OpenReview API v2执行了78个短语查询，又在旧版API v1上执行了30个查询（覆盖ICLR 2023及以前、NeurIPS 2022及以前）。

**结果**：venue托管的投稿中，“MulVAL”“logical attack graph”“attack graph generation”的命中数都是零。各查询结果合并后共823个不重复forum，其中只有约33篇是非agent的图/序列ML安全论文（[OpenReview API “attack graph”](https://api2.openreview.net/notes/search?term=%22attack%20graph%22&source=forum&limit=1000)）。独立复核又跑了24个查询变体和两轮扩展网页搜索，没有发现反例。

**局限**：
- 搜索只索引标题、摘要和关键词，因此结果只是覆盖率的下界。
- NeurIPS、ICML的被拒稿件不公开。
- AAAI、KDD、WWW的论文集只能通过dblp导入记录和网页搜索补查，因为ojs.aaai.org和dl.acm.org有bot拦截。
- OpenReview的单篇note和forum端点返回`403 ChallengeRequiredError`，本次没有绕过，所以**没能读取任何审稿意见**。下文的接收状态都来自搜索端点返回的`venue`/`venueid`字段，或官方论文集（[OpenReview forum挑战页示例](https://openreview.net/forum?id=GZVKo8T3EK)）。

下表列出已接收的安全图学习和攻击图应用论文。“相近程度”按四个维度判断：是否生成推导事实或攻击图结构；是否忠实于规则；是否处理增量或动态；是否使用MulVAL。

| 论文 | 会议与接收状态 | 审稿平台 | 与本方向的相近程度 | 链接 |
|---|---|---|---|---|
| The Case for Learned Provenance-based System Behavior Baseline | ICML 2025 poster | OpenReview | **中**：在动态溯源图上学习行为基线，嵌入类规则的tag propagation，并做anomaly path mining；处理了正常行为漂移，但不生成推导事实，也不用MulVAL | [OpenReview](https://openreview.net/forum?id=SY4owu5BK6) |
| STGAN: Detecting Host Threats via Fusion of Spatial-Temporal Features in Host Provenance Graphs | WWW 2025 Oral | OpenReview | 中低：动态溯源图的时空融合检测 | [OpenReview](https://openreview.net/forum?id=2sQgjUKXnb) |
| Brewing Vodka: Distilling Pure Knowledge for Lightweight Threat Detection in Audit Logs | WWW 2025 Poster | OpenReview | 低：把GNN蒸馏成个性化PageRank式标签传播 | [OpenReview](https://openreview.net/forum?id=7D5Q2eDJBf) |
| FALCON: Adaptive Cross-Domain APT Attack Investigation with Federated Causal Learning | UAI 2025（PMLR 286） | OpenReview | 中低：在跨域因果溯源图上重建攻击链，但不是规则推导 | [PMLR](https://proceedings.mlr.press/v286/tang25a.html) |
| Self-Supervised Learning of Graph Representations for Network Intrusion Detection（GraphIDS） | NeurIPS 2025 poster | OpenReview | 低：静态流图上的入侵检测 | [OpenReview](https://openreview.net/forum?id=5bu1IOOvf0) |
| Divide, Conquer, and Coalesce: Meta Parallel GNN for IoT Intrusion Detection at Scale | WWW 2024 | OpenReview | 低 | [OpenReview](https://openreview.net/forum?id=tYAAkWIvFk) |
| Sentient: Detecting APTs via Capturing Indirect Dependencies and Behavioral Logic | AAAI 2026（状态经OJS核实） | OpenReview（AAAI-26） | 低：溯源图上的图Transformer预训练 | [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/37115) |
| Web Scale Graph Mining for Cyber Threat Intelligence（TITAN） | KDD 2025 | OpenReview（KDD 2025） | **中**：动态图上做声誉传播，实时更新时让过时情报衰减并剪枝，属于“增量图”思路，但没有逻辑推导 | [DOI](https://doi.org/10.1145/3711896.3737274) |
| ReCDA: Concept Drift Adaptation with Representation Enhancement for Network Intrusion Detection | KDD 2024 | OpenReview（KDD 2024） | 低：漂移适应 | [DOI](https://doi.org/10.1145/3637528.3672007) |
| CTIKG: LLM-Powered Knowledge Graph Construction from Cyber Threat Intelligence | COLM 2024 | OpenReview | 中低：多个LLM agent构建CTI知识图，不是攻击图 | [OpenReview](https://openreview.net/forum?id=DOMP5AgwQz) |
| CTIBench: A Benchmark for Evaluating LLMs in Cyber Threat Intelligence | NeurIPS 2024 D&B Spotlight | OpenReview | 低 | [OpenReview](https://openreview.net/forum?id=iJAOpsXo2I) |
| Anomaly Detection in Continuous-Time Temporal Provenance Graphs | NeurIPS 2023 TGL Workshop（long paper） | OpenReview workshop | 中：把TGN用于连续时间溯源图，并发布两个基准图 | [OpenReview](https://openreview.net/forum?id=88tGIxxhsf) |
| Practical Fixed-Parameter Algorithms for Defending Active Directory Style Attack Graphs | AAAI 2022 | **非OpenReview**（AAAI-25之前） | **中**：已接收AI顶会论文中唯一在攻击图上用GCN启发式的；但做的是防御方边阻断，不是生成攻击图 | [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/21167) |
| Scalable Edge Blocking Algorithms for Defending Active Directory Style Attack Graphs | AAAI 2023 | 非OpenReview | 低中：动态规划转成RL环境 | [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/25701) |
| Practical Anytime Algorithms for Judicious Partitioning of AD Attack Graphs；Adaptive Wizard for Removing Cross-Tier Misconfigurations in AD | IJCAI 2024；IJCAI 2025 | 非OpenReview | 低：AD攻击图上的组合算法，不含学习 | [IJCAI 2024](https://www.ijcai.org/proceedings/2024/0782)；[IJCAI 2025](https://www.ijcai.org/proceedings/2025/852) |
| A Framework for Modeling Cyber Attack Techniques from Security Vulnerability Descriptions | KDD 2021 | 在已核实的OpenReview年份之外（KDD自2024年起核实为OpenReview） | **就MulVAL而言最高**：用ML从CVE文本推导出新的interaction rule，并接入MulVAL；但生成的是规则而非推导事实，也没有增量更新 | [DOI](https://doi.org/10.1145/3447548.3467159) |

这些论文有一个共同模式：**图由确定性流程构建（溯源采集、NetFlow、认证日志），学习模型只对节点、边或路径打分**。没有一篇学习的是建图语义本身，也就是MulVAL interaction rule所编码的那部分内容。

其他已接收论文的相关性更低：
- NeurIPS 2024的DiffuPac，用扩散模型生成可规避检测的数据包（[OpenReview](https://openreview.net/forum?id=KYHVBsEHuC)）。
- NeurIPS 2023的入侵检测持续学习论文（[OpenReview](https://openreview.net/forum?id=yGLokEhdh9)）。
- TMLR的SAFE-NID（[OpenReview](https://openreview.net/forum?id=hDywd5AbIM)）。

WWW 2026的HyperDetector属于EasyChair那一年，不算OpenReview审稿（[DOI](https://doi.org/10.1145/3774904.3792201)）。

方法层面的近邻全部在ICLR、NeurIPS、ICML。它们提供了“让神经网络忠实执行Datalog或增量算法”所需的理论和评估协议，但都没有用在攻击图上。

| 论文 | 会议与接收状态 | 与本方向的相近程度 | 链接 |
|---|---|---|---|
| Explainable GNN-Based Models over Knowledge Graphs | ICLR 2022 Poster | **高（方法）**：单调GNN（MGNN）的每一层等价于一轮Datalog规则应用，并能抽取出完整刻画模型的规则集 | [OpenReview](https://openreview.net/forum?id=CrCvGNHAIrz) |
| Faithful Rule Extraction for Differentiable Rule Learning Models | ICLR 2024 poster | **高**：其soundness/completeness定义可以直接迁移为“相对MulVAL的逐谓词精确率和召回率” | [OpenReview](https://openreview.net/forum?id=kBTzlxM2J1) |
| The Logical Expressiveness of Graph Neural Networks | ICLR 2020 | 中：GNN与逻辑对应关系的奠基结果 | [OpenReview](https://openreview.net/forum?id=r1lZ7AEKvB) |
| Systematic Relational Reasoning With Epistemic Graph Neural Networks | ICLR 2025 poster | 中：指出普通GNN在更长推理链上无法系统泛化，并给出测试协议 | [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/6590cb829f5ffef50050f3e5845fbb4c-Abstract-Conference.html) |
| Logical characterizations of recurrent graph neural networks with reals and floats | NeurIPS 2024 | 中：递归Datalog需要循环GNN | [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2024/hash/bca7a9a0dd85e2a68420e5cae27eccfb-Abstract-Conference.html) |
| Neural Bellman-Ford Networks；A\*Net | NeurIPS 2021 Poster；NeurIPS 2023 poster | 中：路径式GNN，结构上和可达性推导对齐 | [NBFNet](https://openreview.net/forum?id=DEsIX_D_vR)；[A\*Net](https://openreview.net/forum?id=dAJrxQz1lk) |
| Learning To Solve Circuit-SAT | ICLR 2019 | 中：用DAG循环GNN编码AND/OR电路，结构上类似MulVAL的AND/OR图 | [OpenReview](https://openreview.net/forum?id=BJxgz2R9t7) |
| Learning to Configure Computer Networks with Neural Algorithmic Reasoning | NeurIPS 2022 | **高（论证模板）**：比最先进的SMT方法快“up to 490x”，平均满足超过93%的需求 | [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract.html) |
| Incremental Topological Ordering and Cycle Detection with Predictions | ICML 2024 | **中高（增量）**：learning-augmented增量算法，预测完美时最快，最坏情况也不劣于传统方法 | [PMLR](https://proceedings.mlr.press/v235/mccauley24a.html) |
| LayerDAG；Generative Modelling of Structurally Constrained Graphs（ConStruct） | ICLR 2025 Spotlight；NeurIPS 2024 | 中：DAG生成，以及在整个扩散过程中保持无环等硬约束 | [LayerDAG](https://openreview.net/forum?id=kam84eEmub)；[ConStruct](https://papers.nips.cc/paper_files/paper/2024/hash/f82385b8804009f9a81e1a30f1ff14e3-Abstract-Conference.html) |
| Towards Better Evaluation for Dynamic Link Prediction；Temporal Graph Benchmark | NeurIPS 2022 D&B；NeurIPS 2023 D&B Poster | 中（评估）：纯记忆基线EdgeBank表现出人意料地强 | [EdgeBank](https://papers.nips.cc/paper_files/paper/2022/hash/d49042a5d49818711c401d34172f9900-Abstract-Datasets_and_Benchmarks.html)；[TGB](https://openreview.net/forum?id=qG7IkQ7IBO) |
| Interpreting Unsupervised Anomaly Detection in Security via Rule Extraction | NeurIPS 2023 | 中低：从安全检测器中抽取规则 | [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2023/hash/c43b987f23fd5ea840df2b2be426315c-Abstract-Conference.html) |
| Neural Datalog Through Time | ICML 2020（PMLR；ICML 2023之前不在OpenReview审稿） | **高（增量）**：用时序演绎数据库跟踪随事件变化的事实 | [PMLR](https://proceedings.mlr.press/v119/mei20a.html) |
| Pointer Graph Networks | NeurIPS 2020（NeurIPS 2021之前不在OpenReview审稿） | 中高：学习动态连通性，能泛化到约5倍于训练规模的输入 | [NeurIPS proceedings](https://proceedings.neurips.cc/paper/2020/hash/176bf6219855a6eb1f3a30903e34b6fb-Abstract.html) |

未接收和在审的稿件能反映这一领域的审稿氛围：
- ProvCreator是找到的最接近“安全图生成模型”的投稿，**ICLR 2025被拒**（[OpenReview](https://openreview.net/forum?id=GZVKo8T3EK)）。
- LLM4CTI于ICLR 2026被拒（[OpenReview](https://openreview.net/forum?id=QlztwhIEs8)）。
- 截至11月12日，ICLR 2027在审的有：AsymGAD，在认证流上构建自适应观测图，对横向移动跳板机排序（[OpenReview](https://openreview.net/forum?id=NvtqZxTRiI)）；SecBFF，用拓扑条件化的安全LLM，已先作为MLForSys 2026 Poster发表（[ICLR 2027](https://openreview.net/forum?id=0Ue24iW30R)；[workshop](https://openreview.net/forum?id=lFfYYVZMzc)）；Faithful Rule Learning for Tabular Cell Completion，ICLR 2026被拒后重投（[2027](https://openreview.net/forum?id=Xn8oyweIG7)；[2026](https://openreview.net/forum?id=cAL8Gmzb6l)）；Project Auto-World，用Datalog规则参数化世界来测试神经关系推理器（[OpenReview](https://openreview.net/forum?id=m3eJrKoGzl)）。

由于bot拦截，这些稿件的审稿意见都无法读取，所以ProvCreator等被拒的具体原因仍然未知；有浏览器登录会话的人可以直接打开上面的forum链接查看。

## 近三十篇已接收的agent论文，没有一篇生成或增量更新逻辑攻击图

基于agent的已接收工作很多，主要是LLM agent在CTF、CVE、渗透测试上的基准和系统，另有少量RL网络防御论文。

注意ICML 2026的OpenReview标签：主会接收为**“ICML 2026 regular”**，spotlight为“ICML 2026 spotlight”，在约600条样本中没有出现“ICML 2026 Poster”这样的标签（[OpenReview search API](https://api2.openreview.net/notes/search?term=ICML%202026&source=forum)）。由于决定页面打不开，“regular”指非spotlight接收论文，这是推断。

| 论文 | 会议 / OpenReview标签 | agent类型 | 与攻击图的关系 | 链接 |
|---|---|---|---|---|
| Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models | ICLR 2025 Oral | LLM | 无 | [OpenReview](https://openreview.net/forum?id=tc90LV0yRL) |
| CyberGym: Evaluating AI Agents' Real-World Cybersecurity Capabilities at Scale | ICLR 2026 Oral | LLM | 无 | [OpenReview](https://openreview.net/forum?id=2YvbLQEdYt) |
| Comparing AI Agents to Cybersecurity Professionals in Real-World Penetration Testing（ARTEMIS） | ICLR 2026 Poster | 多agent LLM，在约8000台主机的真实网络上与10名专业人员对比 | 摘要未提及攻击图 | [OpenReview](https://openreview.net/forum?id=Us00XndbVi) |
| PACEbench: A Framework for Evaluating Practical AI Cyber-Exploitation Capabilities | ICLR 2026 Poster | LLM | 无 | [OpenReview](https://openreview.net/forum?id=kGEuZXaXU6) |
| HackWorld: Evaluating Computer-Use Agents on Exploiting Web Application Vulnerabilities | ICLR 2026 Poster | computer-use agent，利用率低于12%，难以规划多步攻击 | 无 | [OpenReview](https://openreview.net/forum?id=nLfZPoJbO7) |
| Cyber-Zero: Training Cybersecurity Agents without Runtime | ICLR 2026 Poster | 训练LLM agent | 无 | [OpenReview](https://openreview.net/forum?id=1gRTeAik4G) |
| EnIGMA: Interactive Tools Substantially Assist LM Agents in Finding Security Vulnerabilities | ICML 2025 poster | LLM | 无 | [OpenReview](https://openreview.net/forum?id=Of3wZhVv1R) |
| CVE-Bench: A Benchmark for AI Agents' Ability to Exploit Real-World Web Application Vulnerabilities | ICML 2025 spotlightposter | LLM | 无 | [OpenReview](https://openreview.net/forum?id=3pk0p4NGmQ) |
| AutoAdvExBench: Benchmarking Autonomous Exploitation of Adversarial Example Defenses | ICML 2025 oral（ICLR 2025被拒） | LLM，攻击的是ML防御而非网络 | 无 | [OpenReview](https://openreview.net/forum?id=FJKnru1xUF) |
| Co-RedTeam: Orchestrated Security Discovery and Exploitation with LLM Agents | ICML 2026 regular | 多agent LLM | 无 | [OpenReview](https://openreview.net/forum?id=wz57SLSTk3) |
| Training Language Model Agents to Find Vulnerabilities with CTF-Dojo | ICML 2026 regular（ICLR 2026被拒） | LLM | 无 | [OpenReview](https://openreview.net/forum?id=n1eBQxKBne) |
| CyberGym-E2E: Scalable Real-World Benchmark for AI Agents' End-to-End Cybersecurity Capabilities | ICML 2026 regular | LLM | 无 | [OpenReview](https://openreview.net/forum?id=jXaBRLQrcM) |
| Quantifying Frontier LLM Capabilities for Container Sandbox Escape（SandboxEscapeBench） | ICML 2026 spotlight | LLM | 无 | [OpenReview](https://openreview.net/forum?id=19AbP986bv) |
| EVMbench: Evaluating AI Agents on Smart Contract Security | ICML 2026 regular | LLM | 无 | [OpenReview](https://openreview.net/forum?id=K5S8N5NgD8) |
| Benchmarking LLM-Assisted Blue Teaming via Standardized Threat Hunting（CYBERTEAM） | ICML 2026 regular（ICLR 2026被desk reject） | LLM | 无 | [OpenReview](https://openreview.net/forum?id=TcaAbpw9OI) |
| Beyond Rewards in RL for Cyber Defence | ICML 2026 regular（前身“Rewards Simplified”在ICLR 2026被拒） | 深度RL | 无 | [OpenReview](https://openreview.net/forum?id=OFFHV53icH) |
| NYU CTF Bench | NeurIPS 2024 Track Datasets and Benchmarks Poster | LLM | 无 | [OpenReview](https://openreview.net/forum?id=itBDglVylS) |
| BountyBench: Dollar Impact of AI Agent Attackers and Defenders on Real-World Cybersecurity Systems | NeurIPS 2025 Datasets and Benchmarks Track poster | LLM攻防 | 无 | [OpenReview](https://openreview.net/forum?id=pIsP4lMlFd) |
| Dynamic Risk Assessments for Offensive Cybersecurity Agents | NeurIPS 2025 Datasets and Benchmarks Track poster | LLM | 无 | [OpenReview](https://openreview.net/forum?id=uGuy73Dx6I) |
| InterCode: Standardizing and Benchmarking Interactive Coding with Execution Feedback | NeurIPS 2023 Datasets and Benchmarks Poster | 通用交互式编码基准（含CTF子集） | 无 | [OpenReview](https://openreview.net/forum?id=fvKaLF1ns8) |
| Guided Reasoning in LLM-Driven Penetration Testing Using Structured Attack Trees | COLM 2025（主会） | LLM渗透测试 | **使用一棵由MITRE ATT&CK构建的固定任务树来约束推理**，树本身不生成也不更新 | [OpenReview](https://openreview.net/forum?id=x4sdXZ7Jdu) |
| Failure-Aware Penetration Testing via Typed Failure Tokens: From Calibrated Prediction to Structured Recovery | COLM 2026 | LLM | 无 | [OpenReview](https://openreview.net/forum?id=uKNhzxTrUv) |
| Learning Robust Penetration Testing Policies under Partial Observability: A systematic evaluation | TMLR（Accepted） | RL | 摘要中无显式攻击图 | [OpenReview](https://openreview.net/forum?id=YkUV7wfk19) |
| Hierarchical Multi-agent Reinforcement Learning for Cyber Network Defense；Quantitative Resilience Modeling for Autonomous Cyber Defense | RLC 2025 | MARL / RL，基于CybORG | 无 | [OpenReview](https://openreview.net/forum?id=ew58AyvrlH)；[OpenReview](https://openreview.net/forum?id=wgz2rpXptd) |
| Exploring the Efficacy of Multi-Agent Reinforcement Learning for Autonomous Cyber Defence: A CAGE Challenge 4 Perspective | AAAI 2025 | MARL | 未读正文 | [DOI](https://doi.org/10.1609/aaai.v39i28.35158) |
| Bounded Reasoning: Cognitive Hierarchy in Human-versus-AI Cyber Defense | NeurIPS-26 HAIC Workshop | DQN / CHT-DQN | **以给定的攻击图作为博弈棋盘**，不生成攻击图 | [OpenReview](https://openreview.net/forum?id=eJMtvfjIVB) |

所以问题(3)的答案分两层。

**基于agent的已接收工作：有，而且很多。**

**生成或增量更新逻辑攻击图的已接收agent工作：一篇也没有。** OpenReview平台上最接近的三项是：
- COLM 2025的Guided Reasoning：agent受一棵静态ATT&CK任务树引导。
- NeurIPS-26 HAIC workshop的Bounded Reasoning：RL攻防双方在给定攻击图上博弈。
- COLM 2024的CTIKG：多个LLM agent生成CTI知识图，但不是攻击图。

workshop层面还有以下几篇，都不涉及攻击图：
- InterCode-CTF，MASEC@NeurIPS 2023 Oral（[OpenReview](https://openreview.net/forum?id=KOZwk7BFc3)）。
- NASimJax，ALA 2026 / EWRL 2026（[OpenReview](https://openreview.net/forum?id=G0t0BQ2iOK)）。
- Let It Hack，ALA 2026，用LangGraph编排工作流（[OpenReview](https://openreview.net/forum?id=6wkbjeOSdR)）。

会在运行时构建或更新“攻击图类结构”的agent系统，全部在OpenReview之外：
- PentestGPT（USENIX Security 2024）维护一棵“based on the cybersecurity attack tree”的Pentesting Task Tree（[USENIX](https://www.usenix.org/conference/usenixsecurity24/presentation/deng)）。
- VulnBot维护任务DAG（Penetration Task Graph），仅arXiv（[arXiv](https://arxiv.org/html/2501.13411v1)）。
- Incalmo的attack graph service从随agent执行而更新的环境状态库中取当前知识，在40个MHBench网络中有37个达成目标，仅arXiv（[arXiv](https://arxiv.org/abs/2501.16466v4)）。
- CAI的G-CTR从agent上下文中抽取攻击图并计算纳什均衡，仅arXiv（[arXiv](https://arxiv.org/abs/2601.05887)）。
- IJCAI 2026的PENTESTLLMAGENT用任务依赖图做规划，但IJCAI不在OpenReview审稿（[IJCAI](https://ijcai.org/proceedings/2026/725)）。

**与MulVAL最直接相关的是Stevanovic & Wachter（arXiv 2609.15523，2026-09）**：
- 方法：把Trivy、Semgrep、Nmap的输出解析成MulVAL谓词，由LLM辅助编写Datalog规则，推理仍交给MulVAL/XSB。
- 结果：在54个CyBench web任务上，平均覆盖率53.7%，噪声路径率83.9%，端到端中位时间24.9 s（MulVAL本身2.7 s）。
- 没有GNN，也不做增量更新。
- 发表状态：作者在arXiv注释中自述收录于ESORICS 2026 workshops（Springer），但具体是哪个workshop无法独立核实（[arXiv](https://arxiv.org/abs/2609.15523)；[ESORICS 2026 Call for Workshops](https://sites.google.com/di.uniroma1.it/esorics2026/call-for/workshops)）。

其余同类工作：
- ATAG扩展了MulVAL的facts和rules来给AI agent应用做威胁建模，仅arXiv（[arXiv](https://arxiv.org/abs/2506.02859)）。
- CrystalBall用RAG-LLM按前置条件和后果串联CVE，是ICDCS 2024 poster（[DOI](https://doi.org/10.1109/icdcs60910.2024.00146)）。
- ThreatCompute在CCSW 2025为Kubernetes生成威胁模型和攻击图（[DOI](https://doi.org/10.1145/3733812.3765533)）。

在这些工作里，**LLM都处在上游，负责写规则、写事实或直接写图，推导步骤仍由符号引擎完成或被跳过**。

RL方面：
- King et al.的图式RL防御者把动作建模为对系统状态图的编辑，ICLR 2026被desk reject，后来发表于DSN 2026（[OpenReview](https://openreview.net/forum?id=0xhv8mOHck)；[arXiv](https://arxiv.org/html/2509.16151v1)）。
- Nyberg & Johnson（WOSOC 2023）在MAL攻击图上训练防御者，并承认agent“could not handle changes to the graph”。这句话可以直接用来支撑增量更新的动机（[arXiv](https://arxiv.org/abs/2304.11084)）。

ICLR 2027的在审队列预示竞争正在逼近：
- CyberClear要求agent从长日志中生成含ATT&CK技术的溯源图，是OpenReview平台上最接近“agent输出攻击图”的投稿（[OpenReview](https://openreview.net/forum?id=xltpXfyZDL)）。
- AgentCyberRange评估“network reachability evolves”下的多步入侵（[OpenReview](https://openreview.net/forum?id=MbwCn5aoIR)）。
- Trident和Reflective Prompt Optimization分别在CAGE 4和CAGE-2上评估（[Trident](https://openreview.net/forum?id=0JQgo3xnjc)；[RPO](https://openreview.net/forum?id=05aSEN2MGz)）。
- 世界模型方法Cyberworld已撤稿（[OpenReview](https://openreview.net/forum?id=NrSZYbfZ7i)）。

还有一个现象：CTF-Dojo、Rewards Simplified/Beyond Rewards、AutoAdvExBench、CYBERTEAM、面向网络安全的小语言模型，都是先在ICLR被拒或desk reject，随后被ICML接收（[CTF-Dojo ICLR](https://openreview.net/forum?id=FAPEir5GyY)；[SLM ICLR](https://openreview.net/forum?id=0yu5YbsSgo) → [ICML](https://openreview.net/forum?id=4Ec15Uj8Nd)）。这只是从少数案例得出的推断：安全应用论文常常需要第二个ML会议才能落地，ICML目前更接纳这类工作。

## 安全领域已有精确的增量引擎，学习式方案必须回答“为什么要学”

### 最接近的先行工作分两半：符号增量引擎和学习式攻击路径

| 工作 | 发表处与状态 | 做了什么 | 与本方向的差距 | 链接 |
|---|---|---|---|---|
| Gao et al., “Scalable logical attack graph generation for enterprise networks through endpoint data” | Computers & Security 169:104982（2026-10期，2026-05-27在线） | 基于attack function、由端点日志驱动的增量逻辑攻击图生成，分为local update和timely query两部分；据ScienceDirect页面的搜索引擎摘要片段，生成速度最高快740倍，并覆盖MulVAL 100%的推理结果，实验用了1011台主机7天共1.2 TB日志 | **任务相同，但完全是符号方法，没有学习**；全文受Cloudflare 403阻挡未能阅读 | [Crossref](https://api.crossref.org/works/10.1016/j.cose.2026.104982)；[ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586) |
| ThreatWeaver（PyPI `threat-weaver`，GitHub GchlDev/ThreatWeaver） | 代码发布，v1.0.0于2025-10-31 | README称其目标是克服“static tools like MulVAL, which struggle to incrementally generate attack graphs in dynamic environments”，附带MulVAL格式的基准和interaction.yaml | **很可能就是Gao et al.的代码**，但这只是推断：两者用语一致，GchlDev疑似Gao Chengliang的缩写，可仓库和PyPI都没有引用论文；许可证禁止修改和衍生 | [GitHub](https://github.com/GchlDev/ThreatWeaver)；[PyPI](https://pypi.org/project/threat-weaver/) |
| Saha, “Extending logical attack graphs for efficient vulnerability analysis” | ACM CCS 2008 | 扩展MulVAL，加入否定；给出在输入变化时高效重算攻击图的增量算法，用于what-if分析 | 精确的符号方法；“基于XSB增量tabling”这一机制摘要中没有，全文无法访问，未核实 | [OpenAlex](https://api.openalex.org/works/doi:10.1145/1455770.1455780) |
| Yang et al., “A self-evolution cyber attack scheme generation system for cybersecurity evaluation” | Scientific Reports 16:6451（2026） | 规则以Datalog存储，只重算受影响子图；100台主机时58 s对MulVAL的1073 s，200台和500台时MulVAL跑不完 | 与MulVAL**只在可达主机集合上一致**，不等于逻辑攻击图等价 | [Nature](https://www.nature.com/articles/s41598-026-37012-0)；[Table 8](https://www.nature.com/articles/s41598-026-37012-0/tables/8) |
| SPGNN-API: A Transferable GNN for Attack Paths Identification and Autonomous Mitigation | **IEEE TIFS 19:1601–1613（2024）**；arXiv 2305.19487是预印本 | 可迁移GNN识别最短攻击路径，并自动调整防火墙和零信任策略；摘要报告最短路径准确率“>= 95%”，比攻击图基线高47% | 不学习MulVAL语义，也不做增量；摘要没有点名该攻击图基线就是MulVAL，与MulVAL的具体对比未经核实 | [Crossref](https://api.crossref.org/works/10.1109/TIFS.2023.3338965)；[arXiv](https://arxiv.org/abs/2305.19487) |
| DeepAG: Attack Graph Construction and Threats Prediction With Bi-Directional Deep Learning | IEEE TDSC 20:740–757（2023） | Transformer加双向LSTM从系统日志构建攻击图，带OOV处理和online update | 基于日志、不用MulVAL；online update指模型适应新模式，不是增量维护逻辑攻击图 | [DOI](https://doi.org/10.1109/tdsc.2022.3143551) |
| Alert-driven Attack Graph Generation using S-PDFA（SAGE） | IEEE TDSC（2021/2022） | 用自动机学习从IDS告警生成攻击图，已用于AIT-ADS | 不是MulVAL语义 | [DOI](https://doi.org/10.1109/tdsc.2021.3117348) |
| Koo et al., “Attack Graph Generation with Machine Learning for Network Security” | Electronics 11(9):1332（2022） | 用漏洞库生成的攻击图训练ML模型，再由拓扑和系统信息生成攻击图；攻击路径检测准确率89.52%和80.68% | 最接近“模仿符号生成器”的思路，但不用GNN，没有谓词级输出和增量，使用自有数据 | [DOI](https://doi.org/10.3390/electronics11091332) |
| PIGNN: Physics-Informed Graph Neural Networks for Attack Path Prediction | Journal of Cybersecurity and Privacy 5(2):15（2025） | 发布1033个环境图，全路径预测F1为0.9308 | 只到路径级，且是静态的；第一作者的姓名顺序在Crossref和DBLP之间不一致，引用前需到MDPI页面确认 | [Crossref](https://api.crossref.org/works/10.3390/jcp5020015) |
| Stevanovic & Wachter（2026）；Tayouri et al., “Extending the ATT&CK coverage of logical attack graphs” | ESORICS 2026 workshops（作者自述）；Computers & Security（2026） | 前者见上一节；后者指出现有MulVAL规则只覆盖约20%的ATT&CK技术，整理统一了351条规则，并提出半自动规则开发框架 | 都是生成规则，不学习推导 | [arXiv](https://arxiv.org/abs/2609.15523)；[DOI](https://doi.org/10.1016/j.cose.2026.105040) |
| Euler；Jbeil | NDSS 2022；IEEE S&P 2024（AUC 99.73%） | 在LANL演化企业图上做时序GNN链路预测，用于检测横向移动 | 预测的是认证边，不是逻辑攻击图事实 | [Euler](https://doi.org/10.14722/ndss.2022.24107)；[Jbeil](https://computer.org/csdl/proceedings-article/sp/2024/313000a009/1RjE9NF72De) |
| GNN-IDS | ARES 2024 | 把MulVAL生成的攻击图作为GNN输入做入侵检测 | MulVAL是输入，不是输出 | [ACM](https://dl.acm.org/doi/fullHtml/10.1145/3664476.3664515) |

精确的增量维护已经被符号方法解决过不止一次。除上表外，还有一个用Differential Dataflow增量维护部分MulVAL规则的开源原型，没有发表论文（[GitHub](https://github.com/stefi19/DynamicAttackGraphs)）。数据库领域早有DRed和Backward/Forward这类精确的增量Datalog物化维护算法（[Motik et al., AAAI 2015](https://doi.org/10.1609/aaai.v29i1.9409)；[Motik et al., AIJ 2019](https://doi.org/10.1016/j.artint.2018.12.004)）。

学习式攻击图生成也已存在，以下几项都不是MulVAL语义：
- IEEE Big Data 2023用GCN加深度Q网络生成混合攻击图（[OpenReview dblp记录](https://openreview.net/forum?id=b2KPXKzuQs)）。
- Computer Networks 2025结合GNN和贝叶斯模型生成工业互联网攻击图，但摘要无法获取，输入表示和是否处理动态均未核实（[DOI](https://doi.org/10.1016/j.comnet.2025.111736)）。
- RAID 2024用深度RL预测攻击路径，并做了泛化研究（[DOI](https://doi.org/10.1145/3678890.3678902)）。

把MulVAL逻辑攻击图和AIT-LDS、LANL、CybORG这三个数据集结合起来的工作一项也没找到。与AIT数据结合的攻击图工作只有AIT-ADS配SAGE（[CSET 2024](https://doi.org/10.1145/3675741.3675748)）。

### 创新空间只在几项要素的组合上

可以安全主张的创新点是：首个学习MulVAL逻辑攻击图语义的模型，从原始事实（vulExists、hacl、networkServiceInfo）预测推导事实（execCode、netAccess），并支持跨时间窗的增量更新，以MulVAL和ThreatWeaver为基准评估忠实度和延迟，评估数据为公开遥测。

应避免的说法如下：
- “首个ML攻击图生成”：已有Koo 2022、IEEE Big Data 2023等。
- “首个攻击路径GNN”：已有SPGNN-API、PIGNN。
- “首个增量逻辑攻击图”：已有Saha 2008、Gao et al. 2026、Yang 2026。
- “首个带在线更新的学习式攻击图”：已有DeepAG。
- “首个由LLM/agent构建MulVAL输入”：已有Binyamini 2021、Stevanovic & Wachter 2026。

还有四块位置在已检索范围内没人占：
- ML会议上没有学习式增量推理器与精确DRed/B-F的对比。
- 没有已接收的agent工作去生成或增量维护MulVAL图。
- 把AIT-LDS、LANL、CybORG状态映射成MulVAL原始事实并生成按时间窗划分的标注，这件事本身可以作为E&D或D&B的基准贡献。
- 超博弈、学习式攻击图生成、增量更新三者的结合，在OpenReview会议和AAAI/AAMAS都找不到；最接近的是Kulkarni & Fu的图上超博弈欺骗防御，仅arXiv（[arXiv](https://arxiv.org/pdf/2008.03210)）。

符号引擎给不了、因而最有说服力的卖点有四个：
- 从日志中抽取的原始事实不完整或有噪声时，仍能推理。
- 能泛化到没见过的拓扑。
- 能预测下一时间窗的推导事实。
- 可微，能与下游超博弈或RL防御者联合优化。

另一条稳妥路线借用ICML 2024 learning-augmented增量算法的框架：让GNN预测哪些推导事实或节点会受影响，再由精确的B/F来验证。这样既有学习带来的加速，又保证结果正确，也就绕开了“为什么要学”的质疑（[PMLR](https://proceedings.mlr.press/v235/mccauley24a.html)）。

### 审稿风险集中在“为什么要学”、表达能力和数据标签三处

**第一个风险是必要性。** 审稿人会直接引用两组数字：ThreatWeaver声称的740倍加速和100%的MulVAL覆盖，以及Yang et al.在100台主机上58 s对1073 s的结果。如果GNN只是近似，就必须按谓词报告对MulVAL推导事实的精确率和召回率，并在延迟上同时对比全量重算和精确增量。ThreatWeaver的许可证禁止修改，只能原样作为基线运行。

**第二个风险是表达能力和忠实度，这些反例都已被顶会或KR论文证明过。**
- KR 2023证明，单调max-sum GNN等价于只应用一次（不做不动点迭代）的Datalog程序，因此**表达不了可达性这类递归性质**（[KR 2023](https://proceedings.kr.org/2023/64/)）。而MulVAL的execCode→netAccess→execCode链恰恰是递归的，模型要么深度不小于最大推导深度，要么采用循环式或不动点式的消息传递（[AAAI 2024 recurrent GNN](https://ojs.aaai.org/index.php/AAAI/article/view/29377)）。
- KR 2024发现，训练好的R-GCN“often obtain high to near-perfect accuracy”，却找不到任何一条对它sound的规则（[KR 2024](https://proceedings.kr.org/2024/84/)）。
- IJCAI 2023的Paradox论文显示，模型可以在训练分布内近乎完美，换一个生成分布就失效（[IJCAI 2023](https://www.ijcai.org/proceedings/2023/375)）。
- ICML 2025证明，softmax注意力在规模增大时必然发散，这支持选用max聚合器（[PMLR](https://proceedings.mlr.press/v267/velickovic25a.html)）。
- MulVAL的部分规则含否定，Saha 2008本身就加入了否定，而MGNN是单调的；KR 2024有把max GNN与带否定的Datalog对接的结果可以借用（[KR 2024 negation](https://proceedings.kr.org/2024/89/)）。

由此可以组织一套稳妥的评估：
- 按谓词计算对MulVAL的精确率和召回率，作为经验上的soundness和completeness。
- 在小网络上训练，在更大、推导链更深的网络上测试。
- 换用不同的拓扑生成器和漏洞生成器做测试。
- 增量模式下报告延迟随变化量Δ的关系，以及多时间窗累积下的漂移。
- 加一个“直接沿用上一窗口推导事实”的平凡基线，吸取EdgeBank记忆基线很强的教训。
- 可选：给出一个可证明sound的单调max子架构。

**第三个风险是数据标签。** LANL中所有带标注的恶意认证都来自同一次模拟入侵，几乎全部来自主机C17693（[arXiv 2607.29390](https://arxiv.org/pdf/2607.29390)）。另有预印本指出，LANL的横向移动标签与NTLM事件重合，会抬高这类实验的结果（[arXiv 2504.13527](https://arxiv.org/pdf/2504.13527)）。

**最后是会议层面的风险。** NeurIPS主track没有安全类主题；AAAI-27在第一阶段引入了AI生成的评审；IDS类论文在ICLR多次被撤稿或desk reject。由于bot拦截，本次没能读到任何被拒稿件的审稿意见，所以无法从文本层面确认审稿人最常质疑哪些点。

## 结论

这块空白在于定位，而不在于技术：每个组件都有已接收的先例，缺的是把它们连起来的那篇论文。由此可以得出一个不太直观的结论。MulVAL的规则是已知、固定、递归的，这和KG补全中“规则未知、要去学”的设定正好相反，所以“学到可解释的规则”这类常见卖点在这里大多不成立。反过来，MulVAL能无限量提供精确标注，使得在真实规则库上做严格的soundness/completeness评估成为可能，这正是MGNN一类理论至今还缺的实证检验场景。把论文写成“在一个有操作语义的真实递归规则库上，检验神经Datalog忠实性和增量推理的极限”，对ICLR和AAAI KRR的审稿人比“又一个安全GNN”更有说服力；安全价值则由“不完整事实下的推理”和“预测下一时间窗”来体现。

时间安排上有一个可行的顺序：先在11月20日把早期版本投到AICS@AAAI-27拿反馈；方法论文冲击预计1月下旬截稿的ICML 2027，或2027年7月前后的AAAI-28；带MulVAL标注的AIT-LDS/LANL/CybORG时间窗基准可以单独投NeurIPS 2027 E&D，为后续方法论文铺路。agent方向目前仍然空着，但CyberClear、AgentCyberRange这类图结构输出的agent已经在ICLR 2027队列里，12月16日ICLR 2027公布决定后应重新核对相关工作。
