# 把学习压到事实层，让MulVAL补全整张攻击图

找不到合适的现成组件、相关工作和预处理方法，**并不能证明这个方向不合适**：所需组件大多挂在NLP证明图生成、n元知识图谱、神经前向链、神经符号学习和网络配置分析等别的社区名下，而经检索确认的真空白（从遥测学习落地MulVAL事实、带一致流量的MulVAL标注生成器、环状推导图的良基性评估）恰恰是可以占的位置。根本性障碍在别处，也与组件缺失无关：原始事实已知时MulVAL是确定、单调、多项式时间的精确函数，学习最多与它打平；用同一条流程抽取的事实再跑MulVAL当标签，模型的上限就是这条流程，流程错误也随之隐形。对研究者自己的AIT图（**406,935个节点、707,759条边**）的实测表明推导深度不是瓶颈（**最多6轮**），真正致命的是规模与硬有效性的叠加、**全部30个execCode事实都落在环状强连通分量里**带来的良基性问题，以及零正例谓词；按字面做“端到端神经生成整张图”，这三项都没有已接收先例，但只要把学习压到不确定的原始事实层，由MulVAL确定性展开占AND节点**98.6%**的R5/R19/R6主体并保证良基，三项就都变成可解或可控。据此，第一篇宜定位为“部分观测下的逻辑攻击图补全”：以动态流量和部分配置/日志为输入，以真实配置F\*下的完整MulVAL图M(F\*)为目标，用学习式概率事实落地加精确或概率MulVAL推导，用多族合成网络训练、AIT八场景留一、CAM-LDS跨拓扑、CybORG真值动态来评估，首投AAAI-28主技术track（CCF-A），期刊走TDSC/TIFS（CCF-A）。这个补全算子正好就是超博弈的感知层（从参与者i的观测补全出的图就是G_i），所以调和后的路线是先共建事实层基础设施，让补全论文成为研究主线的第一篇，超博弈论文的头条实验继续只依赖精确引擎，两者的联合主张留给第三篇或期刊综合。

## “找不到”多半是词汇错位，真正的障碍是精确引擎与循环标签

### 组件都在，只是挂在别的社区名下

按“攻击图”“MulVAL”这套词汇检索，确实很难找到现成组件；但把“完整MulVAL图生成”拆成子问题后，每个子问题在别的社区都有已接收的方法。证明图生成方面，PRover先预测节点、推理时再用ILP选边，约束包括边只连已预测节点、禁止非法边类型、用流守恒保证连通（[PRover, EMNLP 2020](https://aclanthology.org/2020.emnlp-main.9)）；ProofWriter迭代一个单步蕴含生成器，证明“highly reliable”，并能泛化到训练中没见过的证明深度（[ProofWriter, Findings of ACL 2021](https://doi.org/10.18653/v1/2021.findings-acl.317)）；FaiRR把每步拆成规则选择、事实选择与组合三个模块（[FaiRR, ACL 2022](https://aclanthology.org/2022.acl-long.77)）；NLProofS去掉步骤验证器后在RuleTaker上“fails completely”（[NLProofS, EMNLP 2022](https://aclanthology.org/2022.emnlp-main.7)）；EntailmentBank则给出了Leaves/Steps/Intermediates F1加AllCorrect的评估协议（[EntailmentBank, EMNLP 2021](https://aclanthology.org/2021.emnlp-main.585)）。n元事实方面，HypE发现把n元关系转成二元再做链路预测“does not yield satisfactory results”（[HypE, IJCAI 2020](https://www.ijcai.org/Proceedings/2020/303)），StarE和HC-MPNN分别给出带限定词的消息传递和归纳式k元链路预测（[StarE, EMNLP 2020](https://aclanthology.org/2020.emnlp-main.596)；[HC-MPNN, TMLR 2025](https://mlanthology.org/tmlr/2025/huang2025tmlr-link)）。不动点与前向链方面有∂ILP的可微前向链（[JAIR 2018](https://jair.org/index.php/jair/article/view/11172)）、自适应停止的IterGNN（[NeurIPS 2020](https://proceedings.neurips.cc/paper/2020/hash/b64a70760bb75e3ecfd1ad86d8f10c88-Abstract.html)）和不需要真实步数的DEAR（[NeurIPS 2024](https://papers.nips.cc/paper_files/paper/2024/hash/3b1675de6b49cc00084374213f8c38ae-Abstract-Conference.html)）。“感知模型输出原始事实、固定逻辑程序负责推理”的模式本身也有ABL（[NeurIPS 2019](https://proceedings.neurips.cc/paper/2019/hash/9c19a2aa1d84e04b0bd4bc888792bd1e-Abstract.html)）、DeepProbLog（[NeurIPS 2018](https://papers.nips.cc/paper_files/paper/2018/hash/dc5d637ed5e62c36ecb73b654b05ba2a-Abstract.html)）和Scallop（[NeurIPS 2021](https://papers.nips.cc/paper_files/paper/2021/hash/d367eef13f90793bd8121e2f675f0dc2-Abstract.html)）三个现成先例。

预处理同样有现成方法，只是散在网络配置分析和测量文献里。NetSPA把防火墙规则集压成BDD和“reachability groups”，并警告不在每个子网内扫描会让防火墙导致Nessus漏报主机、端口和漏洞（[NetSPA, ACSAC 2006](https://www.acsac.org/2006/papers/70.pdf)）；Batfish接受以`iptables-save`格式描述的Linux主机（[Batfish wiki](https://github.com/batfish/batfish/wiki/Packaging-snapshots-for-analysis)）；IMC 2007指出被动监测能发现临时服务却漏掉空闲服务，主动扫描则漏掉暂时宕机或被防火墙挡住的服务，二者互补（[Bartlett et al., IMC 2007](https://isi.edu/~johnh/PAPERS/Bartlett07d.html)）；VulCPE报告CPE/CVE数据中厂商名不一致的比例**超过50%**（[arXiv 2505.13895](https://arxiv.org/abs/2505.13895)）。可以直接改造成MulVAL标注器的生成器有NASim的场景生成器（[NASim](https://networkattacksimulator.readthedocs.io/en/latest/reference/scenarios/generator.html)）、CyberBattleSim的流量优先随机块模型（[generate_network.py](https://raw.githubusercontent.com/microsoft/CyberBattleSim/main/cyberbattle/simulation/generate_network.py)），以及专为攻击图可扩展性评估设计的脆弱网络生成器（[Palma & Bonomi, Computers & Security 2025](https://doi.org/10.1016/j.cose.2025.104576)）。这些工作从不自称“攻击图组件”，这是没找到它们的主要原因。

### 真正空着的几块，正是可以占的位置

排除词汇错位后，仍有四块经检索确认的空白。没有找到用学习模型从原始SIEM、EDR或流量遥测直接抽取MulVAL输入事实的工作，最接近的是基于扫描器输出的流水线（[Stevanovic & Wachter, arXiv 2609.15523](https://arxiv.org/abs/2609.15523)）；没有找到用NetFlow推断的可达性构建攻击图的工作，标准做法一直是从配置计算可达性（[NetSPA](https://www.acsac.org/2006/papers/70.pdf)）；没有公开生成器能同时输出MulVAL输入事实和与之一致的流量时间序列，MulVAL仓库里`h2v1s5.P`的头部写着“generated through input generator”，仓库里却没有这个生成器（[risksense/mulval testcases](https://github.com/risksense/mulval/tree/master/testcases)）；也没有已接收论文生成带最小模型（良基）有效性保证的环状AND/OR推导图，或定义过相应的良基性指标。这些是空白而不是障碍。开创新设定的已接收论文通常自己建数据、标签和基线，ProGraML（[ICML 2021](https://proceedings.mlr.press/v139/cummins21a.html)）、CLRS（[ICML 2022](https://proceedings.mlr.press/v162/velickovic22a.html)）、D2A（[arXiv 2102.07995](https://arxiv.org/abs/2102.07995)）和MimicNet（[SIGCOMM 2021](https://doi.org/10.1145/3452296.3472926)）都是如此；2026年一篇回顾73项工作的SoK干脆把“缺少统一框架”列为头号空白（[arXiv 2603.08295](https://arxiv.org/abs/2603.08295)）。至于“像拼接”的感觉，Bao在现有查询优化器之上叠加树卷积网络和Thompson采样，照样拿到SIGMOD 2021最佳论文（[Bao PDF](https://people.csail.mit.edu/tatbul/publications/bao_sigmod21.pdf)；[SIGMOD 2021 best papers](https://sigmodconf.hosting.acm.org/2021/sigmod_best_papers.shtml)）：审稿人看的是问题形式化，以及评估能否把增量价值单独剥离出来，而不是组件新不新。

### 根本性障碍有两个，都与组件缺失无关

**第一个障碍是已知事实时精确引擎不可超越。** 本地规则文件`interaction_rules.P`共有34条`interaction_rule`，grep检查`\+`、`not(`、`tnot`均无命中，因此从输入事实到派生事实的映射是单调的最小不动点（[interaction_rules.P（本地）](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/MulVAL/upstream/kb/interaction_rules.P)）。原始事实全部正确时，贝叶斯最优预测器就是MulVAL本身，学习模型的任何误差都纯属逼近误差。精确方法也很快：逻辑攻击图的规模是网络规模的多项式，可以在二次时间内从MulVAL推导轨迹生成，2006年就在一台Pentium 4、1 GB内存的机器上为1,000台全连通主机生成过（[Ou, Boyer & McQueen, CCS 2006](https://cse.usf.edu/~xou/publications/ccs06.pdf)）；精确增量引擎ThreatWeaver声称最高快**740倍**并覆盖MulVAL **100%**的推理结果，实验数据为1,011台主机7天共1.2 TB日志（[Gao et al., Computers & Security 2026](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586)）；一条LLM加MulVAL的流水线端到端中位耗时24.9 s，MulVAL推理只占**2.7 s**，平均噪声路径率却高达**83.9%**（[arXiv 2609.15523](https://arxiv.org/abs/2609.15523)）。瓶颈在事实质量，不在推导。学习式推理器还有已证实的失败模式：在训练分布内近乎完美、换一个生成分布就失效（[Paradox, IJCAI 2023](https://www.ijcai.org/proceedings/2023/375)），R-GCN准确率很高却找不到一条对它sound的规则（[KR 2024](https://proceedings.kr.org/2024/84/)）。

**第二个障碍是循环论证。** 如果标签是M(E(T))，即用研究者自己的抽取器E处理遥测T再跑MulVAL，模型的上限就是这条流程本身，抽取器的错误在评估中根本显现不出来。Arp等人在USENIX Security 2022的Distinguished Paper里把这列为P2“标签不准确”，在所研究的30篇顶会论文中出现率为10%，同时列出的P6“基线不当”为20%、P9“仅在实验室评估”为47%，而且每篇论文至少有三个问题（[Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)）。下表是四种输入/标签组合的取舍，T为遥测，E为抽取器，F\*为特权真值事实，M为MulVAL，“用法”一列是本报告的判断。

| 配置 | 输入 | 标签 | 模型实际学到什么 | 用法 |
|---|---|---|---|---|
| C1 | E(T) | M(E(T)) | 只是Datalog模拟 | 只作ProGraML式能力检验和健全性检验；精确增量引擎完胜，不能当头条 |
| C2 | T | M(E(T)) | 抽取器加MulVAL | 循环：上限就是流程本身，流程错误不可见；不宜作主结果 |
| C3 | T，或降级的部分E(T) | M(F\*) | 从部分证据恢复真实图 | 非循环；F\*来自CybORG真值、AIT测试床规格或合成生成器；**推荐作头条** |
| C4 | 任意 | 实际发生的失陷 | 对真实失陷主机或特权的召回 | 外部有效性：说明派生事实对安全有意义，不只是与MulVAL一致 |

判断设定是否病态，可以做一个“替换检验”：把学习模型换成在同一输入上运行的MulVAL，如果在你自己的评估协议下分数不降反升，设定就是病态的。C1和C2必然通不过；C3和C4能通过，因为MulVAL拿不到F\*。替C1辩护最有力的理由是它有科学价值，在一个有操作语义的真实递归规则库上检验神经Datalog的忠实性，正是ProGraML和CLRS的论证方式，但这只够写成一个小节。所以**这个方向只有两种情况下才不合适**：坚持以C1或C2为主结论，或者只使用拿不到F\*的数据，例如LANL，其带标注的恶意认证全部来自同一次模拟入侵，也没有主机漏洞数据（[arXiv 2607.29390](https://arxiv.org/pdf/2607.29390)）。在这两种情况下，“没有相关工作”是问题病态的症状，而不是机会的信号。

## 研究者的AIT图：推导只有6轮，难点在规模、环和零正例

### 九成节点来自一条确定性规则，攻击语义集中在约一百个环状核心事实上

以下统计来自对研究者导出的russellmitchell时间窗（2022-01-21至01-25）GraphML所做的只读计算（[GraphML（本地）](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml)）。脚本和当时的输出已复制到本目录：[分析脚本/depth_stats.py](分析脚本/depth_stats.py)、[分析脚本/scc_stats.py](分析脚本/scc_stats.py)、[分析脚本/输出/](分析脚本/输出/)。计算方法是流式解析GraphML后按轮做前向链：叶节点阶段为0，AND节点阶段为其前提最大阶段加1，OR节点取产生它的AND节点中的最小阶段；强连通分量用迭代Tarjan算法求得。全图有235,928个AND、85,267个OR、85,740个LEAF节点，按谓词展开如下。

| 谓词 | 类型 | 数量 | 首次推导阶段（阶段:个数） | 位于非平凡SCC内 |
|---|---|---|---|---|
| hacl | LEAF | 74,473 | 0 | — |
| vulExists/3 | LEAF | 10,476 | 0 | — |
| vulProperty | LEAF | 735 | 0 | — |
| networkServiceInfo / hasAccount / localFileProtection / attackerLocated | LEAF | 30 / 21 / 4 / 1 | 0 | — |
| vulExists/5 | OR | 10,839 | 1:10,839 | 0 |
| netAccess | OR | 74,354 | 1:1,773；3:21；**5:72,560** | 13 |
| logInService / canAccessFile | OR | 24 / 4 | 1 | 0 |
| canAccessHost | OR | 9 | 2:4；3:1；4:4 | 7 |
| **execCode** | OR | **30** | 2:4；3:1；4:12；5:8；6:5 | **30（全部）** |
| **principalCompromised** | OR | **7** | 3:2；5:5 | **7（全部）** |
| accessFile / accessMaliciousInput | OR | **0 / 0** | — | — |

**首次推导的最大阶段是6次规则应用**，在事实/AND二部图上即12跳，所有OR节点都能从叶节点到达。按规则统计AND节点，分布极度集中，**34条规则中只有14条被触发过**：

| 规则 | AND节点数 | 占比 |
|---|---|---|
| R5 “multi-hop access” | 220,010 | **93.3%** |
| R19（`vulExists/5 :- vulExists/3, vulProperty`） | 10,839 | 4.6% |
| R1 “local exploit” | 3,158 | 1.3% |
| R6 “direct network access” | 1,768 | 0.75% |
| 其余10条规则合计 | 153 | — |

这张图不是DAG。两个非平凡强连通分量分别有3,425和105个节点，合计3,530个，只占全图0.87%，却装着全部execCode、全部principalCompromised、9个canAccessHost中的7个、13个netAccess和3,473个AND节点；Kahn算法只能为406,935个节点中的109,254个排出拓扑序，其余节点都落在环状核心或其下游。成环来自multi-hop规则`netAccess(H2,Protocol,Port) :- execCode(H1,_Perm), advances(H1,H2), hacl(H1,H2,Protocol,Port)`：H1上的execCode给出到H2的netAccess，后者经利用规则得到H2上的execCode，H2又可能反过来到达H1（[interaction_rules.P（本地）](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/MulVAL/upstream/kb/interaction_rules.P)）。标签极端失衡，netAccess与execCode之比约为**2,478:1**；冗余推导也呈两极，74,354个netAccess中有72,557个恰好由3个AND节点产生，30个execCode中有9个由至少10个AND节点产生。

这些数字最重要的含义有两点。其一，第5轮的72,560个netAccess都挂在约30个execCode之下，**错判一个execCode可能连带翻转成千上万个netAccess**，按全图聚合的F1会被netAccess主导，攻击相关的错误完全看不出来。其二，给定原始事实后，从hacl、execCode和advances到全部22万个R5 AND节点只差一次符号连接（join），R5节点、其netAccess结论和对应hacl叶节点合计约36.9万个，占全图约90.6%；**“完整图”的难点不在节点数量，而在决定这些节点的那个小而有环的核心**，只要核心和原始事实是对的，引擎就能精确、完整地展开其余部分。

### 十一项问题的分级：三项字面致命，四项严重可解，四项可控

下表的“等级”指把目标理解为“端到端神经网络直接生成全部节点和边并保证推导有效”时的严重程度，“出路”一列给出有已接收先例的化解办法。

| # | 问题 | AIT实测证据 | 等级 | 出路与先例 |
|---|---|---|---|---|
| 1 | 输出规模叠加硬有效性 | 406,935节点、707,759边，每个AND节点都要满足规则体与变量绑定 | **致命**（自由生成） | 已接收生成器的规模上限：BiGG约10万节点且无约束（[ICML 2020](https://icml.cc/virtual/2020/poster/6334)），EDGE为数千（[ICML 2023](https://icml.cc/virtual/2023/poster/25116)），LayerDAG约400（[ICLR 2025](https://openreview.net/forum?id=kam84eEmub)）；出路是不生成R5/R19/R6主体（占AND的98.6%），交给引擎展开 |
| 2 | 环状核心上的良基性 | 两个SCC包含全部execCode和principalCompromised；Kahn只能排序109,254个节点 | **致命** | PRover式ILP连通约束和ConStruct式结构投影（[NeurIPS 2024](https://papers.nips.cc/paper_files/paper/2024/hash/f82385b8804009f9a81e1a30f1ff14e3-Abstract-Conference.html)）只保证局部一致，会接受“有支撑但无根据”的自循环；出路是从叶节点前向链认证（即运行引擎），或按首次推导阶段顺序输出 |
| 3 | 零正例谓词与未触发规则 | accessFile、accessMaliciousInput为0，canAccessFile为4，principalCompromised为7；34条规则中20条从未触发 | **致命**（只用AIT时） | logit adjustment只修正先验不平衡，修不了缺失类别（[ICLR 2021](https://iclr.cc/virtual/2021/poster/2675)）；出路是在合成语料中注入相应配置，或把这些规则交给引擎 |
| 4 | 单一拓扑族 | AIT-LDS v2八个场景都是Kyoushi模板的实例，三区、软件版本和被利用的CVE-2020-24186都相同，只变用户主机（9–27台）、邮件服务器（2–4台）、IP和命名（[arXiv 2203.08580](https://arxiv.org/abs/2203.08580)） | 严重可解 | 合成训练、真实测试：RouteNet-Fermi在大一个数量级的拓扑上平均相对时延误差6.24%（[IEEE/ACM ToN 2023](https://dblp.uni-trier.de/rec/journals/ton/GalmesPSRXSCBC23.html)）；用GraIL类实体无关模型（[ICML 2020](https://proceedings.mlr.press/v119/teru20a.html)）；再以CAM-LDS做族外测试 |
| 5 | 推导深度外推 | 当前最深6轮，execCode到第6轮才出现，深度会随横向移动链变长 | 严重可解 | 在DU5上测试时，PRover训练深度越浅证明准确率越低（44.4至79.1，[ar5iv](https://ar5iv.labs.arxiv.org/html/2010.02830)），单步迭代（ProofWriter、FaiRR）外推更好；IterGNN、recall加渐进训练（[Bansal et al., NeurIPS 2022](https://proceedings.neurips.cc/paper_files/paper/2022/hash/7f70331dbe58ad59d83941dfa7d975aa-Abstract.html)）；DEAR需配合单调算子 |
| 6 | 有噪声、封闭世界的输入；动态性只在观测侧 | 流量只能给出hacl的下界；AIT每个场景只有一套静态策略（[Zenodo AIT-LDSv2](https://zenodo.org/records/5789064)） | 严重可解 | 规则单调，漏掉原始事实只会少推、虚假事实只会多推，soundness与completeness可分开归因；对hacl/vulExists做开放世界补全；以M(F\*)而非CWA标签为参照；图本身的真实动态改用CAGE 4的阶段性策略 |
| 7 | 稀有核心的极端不平衡 | netAccess:execCode约2,478:1 | 严重可解 | logit adjustment（[ICLR 2021](https://iclr.cc/virtual/2021/poster/2675)）加逐谓词报告 |
| 8 | n元参数绑定、未解析地址、对称主机 | 派生事实1–3元、原始事实最多5元；导出中有`netAccess(address:39119…, tcp, 80)`类未解析地址实体；R5头部丢弃源主机，形成多对一 | 可控 | 按常量参数拆分谓词（如netAccess[tcp,80](H)），化为一元或二元问题；HC-MPNN/StarE只用于真正n元的原始事实；对称主机用labeling trick（[NeurIPS 2021](https://proceedings.neurips.cc/paper_files/paper/2021/file/4be49c79f233b4f4070794825c323733-Paper.pdf)） |
| 9 | “完整图”要求列出全部替代推导 | 72,557个netAccess各有3个产生者，9个execCode有至少10个 | 可控 | 事实确定后AND节点是规则实例化的确定性结果，由引擎枚举全部替代推导，学习无须逐个预测 |
| 10 | 评估指标 | 节点都是规范化的ground atom或规则实例 | 可控 | 共享实体ID时图比较退化为带类型节点/边的精确集合比较，无需GED；采用EntailmentBank式步骤与叶指标；不要只用MMD（[O'Bray et al., ICLR 2022](https://iclr.cc/virtual/2022/poster/7082)） |
| 11 | 有界深度的表达力 | 6轮，即事实图上6跳 | 可控 | 已有定论（[KR 2023](https://proceedings.kr.org/2023/64/)），用迭代或不动点类架构即可 |

三项致命问题都只在字面理解下才致命。规模问题无解，是因为自由生成需要在约4倍于BiGG的规模上再加规则级有效性，这没有先例；良基性问题无解，是因为在SCC内部，一组execCode、netAccess、principalCompromised及其AND节点可以做到“每个AND的前提都在、每个OR都有生产者”，却没有一条从叶节点出发的根据，这正是逻辑程序中最小模型与支撑模型的经典区别，检查它需要从叶节点做线性时间的Horn传播，也就是运行引擎；零正例问题无解，是因为单个快照里根本没有可学的样本。三者的共同出路有“神经提出、符号裁决”的先例支撑：Logic-LM让神经模型形式化问题、由确定性求解器推理（[Findings of EMNLP 2023](https://aclanthology.org/2023.findings-emnlp.248)），ABL让推理器通过溯因纠正感知模型给出的不一致事实（[NeurIPS 2019](https://proceedings.neurips.cc/paper/2019/hash/9c19a2aa1d84e04b0bd4bc888792bd1e-Abstract.html)）。照此分工，输出图相对于预测输入按构造sound且complete，学习问题被移到噪声真正所在的地方。

第6项直接关系到题目里“真实动态网络流”的含义：AIT的策略hacl在每个场景内是静态的，动态流量改变的只是观测证据而非真实图，所以在AIT上只能声称观测动态；要声称图本身在变，需要CAGE 4，其任务阶段会改变通信策略（如“When mission A is active, Operational Zone A disconnects from all other networks”），蓝方也能看到预期策略与实际防火墙状态（[CAGE 4](https://github.com/cage-challenge/cage-challenge-4)）。第4项还附带两条警告：泛化能力与训练、测试图局部结构分布的差异相关（[Yehudai et al., ICML 2021](https://proceedings.mlr.press/v139/yehudai21a/yehudai21a.pdf)），而SPGNN-API发现合成预训练后在真实网络上测试会“slightly hurts”准确率（[arXiv 2305.19487](https://arxiv.org/html/2305.19487v2)）；因此合成生成器必须复现AIT的局部结构，即VPN网关、防火墙中介的三区星形、大量同构用户主机加少量异构服务器。

## 热门方向里，概率神经符号最能回答“为什么要学”

判断一个热门方向能否作头条，标准不是它有多热，而是它能否让学习做到精确引擎做不到的事。按这个标准，各方向的角色如下。

| 方向 | 与完整MulVAL图的结合点 | 已接收锚点 | 主要风险 | 建议角色 |
|---|---|---|---|---|
| 概率神经符号 | 原始事实带概率，34条规则作为概率Datalog程序运行，同时得到完整AND/OR图与每个派生事实的边缘概率；最小不动点语义天然处理环 | On the Independence Assumption in Neurosymbolic Learning（[ICML 2024](https://icml.cc/virtual/2024/poster/34030)）；Neurosymbolic Diffusion Models（[NeurIPS 2025](https://proceedings.neurips.cc/paper_files/paper/2025/hash/c60bd92a01804b7df0540ed7ca2f7c05-Abstract-Conference.html)）；KLay（[ICLR 2025](https://iclr.cc/virtual/2025/poster/29206)）；DOLPHIN（[ICML 2025](https://proceedings.mlr.press/v267/naik25a.html)） | 精确推理#P难，需要top-k证明；校准需要结局标签；事实先验须有依据；MulVAL与ProbLog/Scallop的结合尚无先例，新颖性未确认 | **头条方法** |
| LLM加求解器 | LLM或小模型从配置、CVE文本、日志抽取原始事实，MulVAL精确推导，引擎把缺失前提回传 | Logic-LM（Findings of EMNLP 2023）；LINC（[EMNLP 2023 Outstanding Paper](https://aclanthology.org/2023.emnlp-main.313)）；CLOVER（[ICLR 2025](https://iclr.cc/virtual/2025/poster/31268)）；IRIS在120个漏洞上找到55个、CodeQL为27个（[ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html)）；LLM-Modulo（[ICML 2024](https://icml.cc/virtual/2024/poster/33965)） | 易被看成LLM流水线；LLM加MulVAL的安全预印本已出现；高速率流量上的成本 | 组件：配置与CVE文本落地 |
| Learning-augmented | 学习预测受影响区域Δ，精确引擎验证，代价随预测误差η平滑退化 | On Dynamic Graph Algorithms with Predictions（[SODA 2024](https://doi.org/10.1137/1.9781611977912.126)）；Incremental Topological Ordering and Cycle Detection with Predictions（[ICML 2024](https://proceedings.mlr.press/v235/mccauley24a.html)） | 确定性MulVAL本来就快；对一般Horn程序难以证明保证 | 增量模式下的正确性安全网 |
| 时序预测 | 预测下一窗口原始事实增量，再经MulVAL闭包，预测图按构造满足规则 | TGB 2.0（[NeurIPS 2024 D&B](https://proceedings.neurips.cc/paper_files/paper/2024/hash/fda026cf2423a01fcbcf1e1e43ee9a50-Abstract.html)）；TGB-Seq（[ICLR 2025](https://iclr.cc/virtual/2025/poster/30756)）；LLM-DA（[NeurIPS 2024](https://neurips.cc/virtual/2024/poster/96116)） | AIT策略静态，沿用上一窗口的持续性基线极强 | CAGE 4上的一节实验 |
| 神经算法推理 | 处理器一步对应一轮半朴素求值，以首次推导轮次作hints | DEAR（NeurIPS 2024）；Looped Transformers for Length Generalization（[ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/25cc3adf8c85f7c70989cb8a97a691a7-Abstract-Conference.html)）；Positional Attention（[ICML 2025](https://proceedings.mlr.press/v267/back-de-luca25a.html)） | 单独成文是“薄主张” | 摊销推理器与健全性检验 |
| 约束图生成 | 按推导层逐层生成，以规则文法作硬约束 | DeFoG（[ICML 2025 oral](https://proceedings.mlr.press/v267/qin25d.html)）；Discrete Flow Matching（[NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/hash/f0d629a734b56a642701bba7bc8bb3ed-Abstract.html)）；G2PT（[ICML 2025](https://icml.cc/virtual/2025/poster/45870)）；Constrained Discrete Diffusion（[NeurIPS 2025](https://proceedings.neurips.cc/paper_files/paper/2025/hash/124c1cc9f7750f512ed81cdbf2fd5bf5-Abstract-Conference.html)） | 候选图本可枚举；绑定约束是join；规模；环 | 只在需要G_A分布的后续论文中使用 |
| 图基础模型 | n元、关系无关的KG基础模型，跨网络与规则变体零样本迁移 | ULTRA（[ICLR 2024](https://openreview.net/forum?id=jVEoydFOl9)）；UltraQuery（[NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/hash/616521c3cf15f9f7018565c427d40e3b-Abstract.html)）；How Expressive are Knowledge Graph Foundation Models?（[ICML 2025](https://icml.cc/virtual/2025/poster/44147)）；RelBench（[NeurIPS 2024 D&B](https://neurips.cc/virtual/2024/poster/97659)） | 需要大量多样的真实网络；n元转二元会破坏表达力保证 | 评估轴：跨网络零样本 |
| 世界模型 | MulVAL程序就是攻击者能力的可执行世界模型，以轨迹预测保真度打分 | WMA（[ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/a00548031e4647b13042c97c922fadf1-Abstract-Conference.html)）；WorldCoder（[NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/hash/820c61a0cd419163ccbd2c33b268816e-Abstract.html)）；GIF-MCTS（[NeurIPS 2024](https://neurips.cc/virtual/2024/poster/96309)） | 与“生成完整图”的联系显得间接；热词风险 | 超博弈后续论文的叙事框架 |
| RLVR | 合成网络提供任务，MulVAL作精确奖励 | DeepSeek-R1（Nature 2025，[arXiv](https://arxiv.org/abs/2501.12948)）；SynLogic（[NeurIPS 2025](https://papers.neurips.cc/paper_files/paper/2025/hash/926ec82c83afe07db613956ae48c6700-Abstract-Conference.html)）；Enigmata（[NeurIPS 2025](https://neurips.cc/virtual/2025/poster/116805)） | 算力开销；Transformer难以学会图搜索（[ICLR 2025](https://openreview.net/forum?id=9cQB1Hwrtw)），只能做单目标推导 | 高风险备选 |
| 测试时适应 | 以规则一致性作无标签自监督信号 | Matcha（[ICLR 2025](https://iclr.cc/virtual/2025/poster/30388)） | 小众，缺安全锚点 | 附加一节 |
| 决策导向学习 | 以加固或诱饵决策的regret训练图模型 | DFL综述（[JAIR 2024](https://jair.org/index.php/jair/article/view/15320)）；End-to-End Game-Focused Learning of Adversary Behavior in Security Games（[AAAI 2020](https://doi.org/10.1609/aaai.v34i02.5494)） | 机制复杂，第一篇放不下 | 第二篇 |

热度与契合度不是一回事。按OpenAlex引用数（下界）看，LLM加求解器一线最热，Logic-LM有432次、LLM-Modulo有248次、IRIS有198次，而概率神经符号的新锚点引用很少，DOLPHIN为8次、KLay为4次，DEAR只有2次（[OpenAlex查询](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.15059)）。但概率神经符号是唯一同时交出三样精确引擎给不了的东西的方向：对噪声和不完整事实的鲁棒性、校准过的派生事实概率，以及对环正确的概率语义。第三点尤其值得强调：MulVAL生成的图“routinely contain cycles”，贝叶斯网络表示不了环，贝叶斯攻击图一线只能先破环（[arXiv 2005.06350](https://arxiv.org/pdf/2005.06350)），而在本报告实测的图上，被破掉的恰好是装着全部execCode的那部分；最小不动点语义不需要破环。

这也划定了新颖性的边界。“概率逻辑攻击图”本身早已有人做过：Ou的确定性标签（[ACSAC 2009 TR](https://www.cs.ksu.edu/~xou/publications/tr_ou_1108.pdf)）、Xie等人的贝叶斯网络（[DSN 2010](https://cse.usf.edu/~xou/publications/dsn10.pdf)）、NIST IR 7788（[NIST CSRC](https://csrc.nist.gov/pubs/ir/7788/final)）、Almohri等人在TDSC上处理的不确定连通性（[PDF](https://yaogroup.cs.vt.edu/papers/TDSC-Attack-Graph-Probabilistic-Yao.pdf)）、用流量证据更新贝叶斯攻击图条件概率表的CSR 2026论文（[arXiv 2604.18080](https://arxiv.org/abs/2604.18080)），以及把Datalog推导图转成贝叶斯网络的Bingo（[PLDI 2018](https://www.cis.upenn.edu/~mhnaik/papers/pldi18a.pdf)）。所以新颖性只能落在从遥测学习事实概率，以及大规模上的摊销推理。LLM加求解器热度最高，但Stevanovic & Wachter已经在做LLM加MulVAL（[arXiv 2609.15523](https://arxiv.org/abs/2609.15523)），它更适合作配置和CVE文本的落地前端。时序预测只宜作CAGE 4上的一节实验（理由见冲突裁定）；图基础模型、世界模型和测试时适应更适合作评估轴或后续论文的框架；单独的神经算法推理与自由形式约束生成都不宜作第一篇的头条。

## 推荐定位：在事实层学习、由MulVAL补全的逻辑攻击图补全

### 定位：把“生成”落实为部分观测下的补全与后验采样

任务定义为：给定时间窗t的观测O_t（按窗口聚合的flowSeen，认证、VPN、Web日志，告警，以及部分主机的配置或扫描结果），预测真实配置下的完整图G\*_t = M(F\*_t)。输出仍是完整的MulVAL AND/OR推导图，而不是攻击边：叶节点是带参数绑定的原始事实，OR节点是带参数绑定的派生事实，AND节点是带规则编号的规则实例，另附每个派生事实的边缘概率。“生成”被保留为一个严格的概率概念：从事实后验P(F|O_t)中采样F，每个样本经M展开都是一张有效、良基、绑定精确的完整图，于是模型输出的是**完整逻辑攻击图上的分布**，有效性由构造保证。这比逐节点生成更强，也正面回应了“不只是攻击边预测”的要求。论文标题可取“Learning to Complete Logical Attack Graphs from Partial Telemetry”。

形式上可以给出一个包络（本报告的推断）：由于34条规则不含否定，若下界事实集L与上界事实集U满足L ⊆ F\* ⊆ U，则M(L) ⊆ M(F\*) ⊆ M(U)。下界由观测到的流（observed ⊆ allowed）和精确版本匹配的CPE构成，上界由策略hacl或宽松分区默认值和版本范围匹配的CPE构成。这个包络把两条精确基线变成可证明的界，M(观测)只会少推，M(宽松)只会多推，学习模型的价值就在于严格落在两者之间并更接近M(F\*)。前提是L必须由高精度证据构成：CPE匹配存在误报（[VulCPE](https://arxiv.org/abs/2505.13895)），一旦有误报，L ⊆ F\*就不成立，所以下界只能用精确版本匹配。

由此得到三个创新点。第一是任务形式化：部分观测下以M(F\*)为目标的补全任务，配上单调包络和面向环状程序的良基性评估协议。第二是方法：只在事实层学习，通过固定的递归n元MulVAL程序，用派生层或结局层的弱监督训练事实落地模型，输出按构造完整、良基、校准。第三是数据：首个把遥测、特权真值F\*、观测事实E(T)、M(F\*)和M(E(T))逐时间窗配对的基准，覆盖合成、真实、仿真三类数据，填补“没有生成器同时输出MulVAL事实与一致流量”的空白。主要工作依次是观测模型与包络、多族合成生成器与AIT/CAM-LDS/CybORG的事实抽取和标注、学习式概率落地加精确或概率推导、带良基性指标的评估套件、一个比较预测图与M(观测)及真值图效用的CybORG蓝方下游实验，以及可选的扫描预算下主动事实获取。新颖性风险为中低：最近邻是Almohri等人的不确定连通性、k-zero-day安全度量（[TDSC 2014](https://csis.gmu.edu/noel/pubs/2013_TDSC.pdf)）、ZePro（[TIFS 2018](https://doi.org/10.1109/TIFS.2018.2821095)）、在攻击图上假设缺失告警的Wang、Liu、Jajodia（[Computer Communications 2006](https://doi.org/10.1016/j.comcom.2006.04.001)）、由NetFlow预测防火墙放行规则（AUC 0.92）的Bargury等人（[arXiv 1712.09795](https://arxiv.org/abs/1712.09795)），以及尚未验证的MAL隐状态GNN（[arXiv 2312.05666](https://arxiv.org/abs/2312.05666)），它们都没有从遥测学习MulVAL级补全，但未被索引的2026年论文无法排除。

### 方法框架：四层，学习只在前两层

第一层是证据图编码器。证据图是异构的，节点包括主机、接口、服务、账户、软件包/CPE和按时间窗聚合的流；编码器采用GraIL、NBFNet、HC-MPNN一族实体无关、查询条件化的架构，这样才有跨网络迁移的可能，逐主机学习的嵌入在构造上就无法迁移；同构主机用labeling trick区分，派生谓词按常量参数拆分，使大部分预测变成主机上的一元分类。第二层是概率事实头，为hacl的开放世界补全、networkServiceInfo、vulExists/vulProperty和hasAccount等候选原始事实输出概率，用logit adjustment处理稀有类，并采用能刻画事实间依赖的目标，避开独立性假设导致的过度自信（[ICML 2024](https://icml.cc/virtual/2024/poster/34030)）。

第三层是推导层，有两种模式。确定模式把MAP或top-k事实集交给MulVAL/XSB，得到良基、绑定精确的完整AND/OR图；概率模式把34条规则作为概率Datalog程序，用Scallop/DOLPHIN式top-k证明求边缘概率，并以派生层或结局层标签（AIT攻击步骤、CybORG红方实际取得的立足点）反传训练第二层，即DeepProbLog/Scallop式的“从查询标签学习”。第四层是可选的摊销推理器：一个单调、max聚合、按首次推导轮次逐轮监督的前向链步骤，用于在大图上近似第三层的概率推理。逐轮标签可以通过在引擎中插桩免费获得，迭代式单步方法在深度外推上也优于一次性证明预测（[FaiRR](https://aclanthology.org/2022.acl-long.77)）。**这是全文唯一合法的速度主张**，比较对象必须是Scallop/ProbLog，而不是确定性MulVAL。同层还可加主动事实获取：按候选事实对目标节点的影响决定先扫描哪些主机，对应NeuroCore“补充而非替代”求解器启发式的引导模式，NeuroCore让MiniSat多解出10%的SAT-COMP 2018问题（[arXiv 1903.04671](https://arxiv.org/abs/1903.04671)）。

### 数据：合成网络训练，AIT留一、CAM-LDS跨族、CybORG给真值动态

每种原始事实都要区分特权真值与部分观测两个来源。下表的来源划分沿用笔记建议，其中“Shorewall编译为iptables”是推断，需要在gather配置中确认是否有`iptables-save`导出。

| 原始事实 | 特权真值F\*来源 | 部分观测O来源 | 已有方法与注意事项 |
|---|---|---|---|
| hacl | Shorewall编译后的iptables规则得到策略hacl，用Batfish主机JSON独立复核 | 单独关系flowSeen(src,dst,proto,port,window)，检查flowSeen ⊆ hacl，违例意味着解析错误或NAT/VPN伪影 | NetSPA的BDD与可达组；Batfish（[NSDI '15](https://www.usenix.org/conference/nsdi15/technical-sessions/presentation/fogel)） |
| networkServiceInfo | facts.json中静态监听的服务 | 流中被动观察到的服务端端口，带置信度 | 被动监测漏掉空闲服务（[IMC 2007](https://isi.edu/~johnh/PAPERS/Bartlett07d.html)） |
| vulExists / vulProperty | facts.json软件包加OVAL/CPE精确版本匹配 | 版本范围匹配作召回上界 | CPE过度匹配有文献记录；NetSPA用人工评估样本训练逻辑回归来分类漏洞（[ACSAC 2006](https://www.acsac.org/2006/papers/70.pdf)） |
| hasAccount | /etc/passwd类facts | auth、VPN、Horde日志 | NetSPA自承没有可自动获取的凭据数据来源 |
| 实体身份 | servers.yml主机清单 | 按VPN租约时间区间把IP解析到用户；未解析地址保留为开放世界实体 | 只有厂商实践文档，没有同行评审的方法 |

各数据源承担不同角色，能检验什么、不能声称什么都要写清楚。

| 数据 | 角色 | 能检验什么 | 不能声称什么 |
|---|---|---|---|
| 合成族A（AIT式三区模板，用户主机5–200台，防火墙随机化，从NVD/OVAL注入漏洞）、族B（NASim式）、族C（CyberBattleSim流量优先SBM），外加Palma & Bonomi生成器；流量按hacl一致生成，活动率拟合AIT-NDS | 训练；留出一族作OOD测试 | 规模与深度外推；覆盖零正例谓词与未触发规则 | 不能替代真实分布 |
| AIT-LDS v2八场景，AIT-NDS约274 MB流量（[Zenodo](https://zenodo.org/records/13168643)）加gather配置，留一场景 | 真实同族测试 | 同族未见实例：从最小的russellmitchell到更大的wheeler、wilson的规模外推；IP与命名不变性；高、低扫描；shaw无DNS可见外泄、wheeler无密码破解 | 不能称“跨网络泛化” |
| CAM-LDS v2（AttackBed，34次运行，含configs、facts.json、netflow，[Zenodo](https://zenodo.org/records/18861762)） | 族外真实拓扑测试 | 对不同区域、主机构成和软件栈的迁移 | 需先确认configs中含防火墙规则集（未核实） |
| CybORG CAGE 4（真值经`get_agent_state`获取，文档注明不应提供给agent，[CAGE 4 docs](https://cage-challenge.github.io/cage-challenge-4/pages/tutorials/02_Looking_Around/5_Debugging_Tools)；任务阶段改变策略）与CAGE 2（诱饵） | 真实图动态与完全可观测真值；分别得到O_D与O_A | hacl随阶段变化；C4失陷召回 | 不是真实流量；CAGE 2真值API未核实 |
| 可选：VAST 2011 MC2（Nessus报告加防火墙日志） | 单网络个案 | 从Nessus到vulExists | hacl只能从日志推断 |

合成族A不必真的部署Kyoushi，在事实层模拟其模板即可：Kyoushi部署至少需要30个vCPU、800 GB磁盘和60 GB内存，公开模板还把各类用户数默认固定为2（[kyoushi-environment](https://github.com/ait-aecid/kyoushi-environment)）。划分协议沿用已接收工作的模板，例如Terranova等人按拓扑60/20/20划分（[RAID 2024](https://raid2024.github.io/papers/raid2024-12.pdf)），或NASimEmu在一、二子网场景上训练、在三子网场景上部署（[arXiv 2305.17246](https://arxiv.org/abs/2305.17246)），在此之上再加留一生成器族、真实留出网络和更晚时间窗的时间划分。

论文中必须明确列出真实数据上标不出的东西：没有发布配置的网络上的真实hacl；真实vulExists（AIT只确认了一个被利用的CVE）；负样本真值，即攻击者没走的路径究竟是否可行；未采集日志主机上的凭据关系；AIT中随时间变化的策略；以及VPN和DHCP地址漂移下超出日志记录的实体身份。AIT上的F\*也不是绝对真值，而是对完整配置的特权抽取，残余的循环风险来自配置解析器的错误。缓解办法有三条：用Batfish交叉核对；在合成数据上让F\*按构造精确；用C4指标核对真实攻击链“VPN入口、webshell、凭据复用、提权到root”（[arXiv 2203.08580](https://arxiv.org/abs/2203.08580)）。

### 必须的基线与最小可信评估

基线既要堵住Arp等人指出的“基线不当”，又要把学习的增量价值单独剥离出来。

| 基线 | 代表什么 | 回答的问题 |
|---|---|---|
| M(观测事实) | 包络下界，只会少推 | 学习是否补回了漏掉的推导 |
| M(宽松默认) | 包络上界，只会多推 | 学习是否剔除了虚假推导 |
| M(启发式补全)：子网级hacl闭包，按服务或CPE先验补漏洞 | 规则化插补 | 学习是否胜过工程启发式 |
| ProbLog/Scallop加手设先验（CVSS式，NIST IR 7788一线） | 概率符号方法 | 学到的事实概率是否胜过手设概率 |
| ThreatWeaver原样运行（许可证禁止修改，[PyPI](https://pypi.org/project/threat-weaver/)） | 精确增量引擎 | 同一份日志上精确引擎能做到什么 |
| 无引擎的直接GNN派生事实预测器 | 不做精确推导的学习 | 精确推导层的价值，并报告其良基有效率 |
| 沿用上一窗口的持续性基线 | 时序记忆基线 | 时序实验中的预测是否有真实增量 |
| C1：在已知事实上模拟MulVAL的GNN，带深度外推曲线 | 健全性检验 | 编码器能否忠实执行规则 |

指标一律按谓词分开报告，尤其要把execCode、principalCompromised、canAccessHost与netAccess分开，以免7万多个netAccess掩盖30个execCode的错误。核心指标包括：各派生谓词相对M(F\*)的精确率与召回率（即经验上的soundness与completeness）；按规则编号的AND节点精确率与召回率，步骤正确当且仅当规则编号与前提集合完全匹配；叶节点精确率与召回率；良基有效率，即预测的派生事实中能从预测叶节点获得良基推导的比例；按首次推导阶段分层的召回率；目标层的execCode与principalCompromised召回率、攻击路径集合F1和每个目标事实的AllCorrect；概率模式下的ECE与Brier；C4失陷召回；扫描预算曲线。运行时间只作工程报告，不作主张。下表是不能再少的最小配置。

| 维度 | 最小配置 |
|---|---|
| 训练 | 三族合成网络，每族覆盖规模、hacl密度、CVE密度与横向移动链长 |
| 真实测试 | AIT八场景留一并对配置做受控降级（隐藏部分主机或分区的配置）；CAM-LDS至少一个族外测试 |
| 动态 | CAGE 4阶段性策略变化，加AIT的观测窗口动态 |
| 基线 | 上表八项至少保留前六项 |
| 指标 | 逐谓词指标、良基有效率、深度分层召回率、C4 |
| 消融 | 去掉遥测；去掉精确推导层；扫描预算扫描；OOD规模 |
| 统计 | 多随机种子加置信区间 |

### 投稿目标：AAAI-28为首选，TDSC/TIFS为期刊主线

等级依据CCF第七版官方PDF（[CCF第七版PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)），且只有Full paper或Regular paper计入，短文、Findings和workshop都不计入（[CCF发布通知](https://www.ccf.org.cn/Academic_Evaluation/By_category/)）。“按惯例”表示官方尚未公布、日期为推测。

| 会议 / 期刊 | CCF第七版 | 截稿（截至2026-11-13） | 适配理由 | 风险 |
|---|---|---|---|---|
| **AAAI-28主技术track** | **A** | 按惯例约2027年7月下旬（[AAAI-27](https://aaai.org/conference/aaai/aaai-27/)） | 关键词同时覆盖APP: Security & Privacy Applications、KRR: Neuro-Symbolic Reasoning、ML: Neuro-Symbolic Learning和KRR: Logic Programming & Description Logics（[AAAI-27 Areas](https://aaai.org/conference/aaai/aaai-27/areas-and-topics/)） | 没有关键词直接点名Datalog或网络安全，需在摘要中把两者显式连起来 |
| **IEEE TDSC / IEEE TIFS** | **A**（期刊） | 滚动投稿 | 攻击图传统深厚：k-zero-day、Poolsappasit（[TDSC 2012](https://doi.org/10.1109/tdsc.2011.34)）、DeepAG（[TDSC 2023](https://doi.org/10.1109/tdsc.2022.3143551)）、ZePro、SPGNN-API | 周期长；适合会议版的实质扩展 |
| NeurIPS 2027主track | A | 按惯例约2027年5月（[NeurIPS 2026 CFP](https://neurips.cc/Conferences/2026/CallForPapers)） | 仅当概率推理或弱监督贡献有一般性时 | 主track没有安全主题 |
| ICLR 2028 | A | 按惯例约2027年9月下旬（[ICLR 2027 Dates](https://iclr.cc/Conferences/2027/Dates)） | 第三篇：Ĝ_A推断加联合主张 | 需要一般性ML主张 |
| CCS / NDSS / USENIX Security | A | USENIX Security '27 cycle 2全文截稿2027-01-26（[CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers)） | 有强真实案例的版本 | 要求Open Science Appendix；ThreatWeaver不可修改 |
| ACSAC / RAID / DSN | B | 未核实 | 较稳妥；Ou ACSAC 2009、Xie DSN 2010同属这一脉络 | — |
| UAI | B | 未核实 | 概率推理贡献 | — |
| NeurIPS E&D Track | 非主研究track，能否按A认定看单位政策 | 按惯例约2027年5月 | 基准作共同贡献 | 单独成文时安全贡献偏薄 |
| AICS @ AAAI-27 | workshop不计入 | **2026-11-20 AoE**（[AICS 2027](https://aics.site/AICS2027/)） | 早期反馈：AIT图解剖加观测模型 | 投前确认是否归档，避免与AAAI-28构成重复发表 |

## 补全算子就是感知层：衔接超博弈与调和后的路线

### G_i 就是从参与者 i 的观测补全出的图

上一轮的超博弈框架用同一个精确增量引擎处理三路数据：仿真器真值得到G\*，蓝方遥测得到G_D(t)，红方自身观测得到G_A(t)。它确立了两点：由遥测生成的MulVAL图按构造是防守方的感知G_D而非真值；只要“global context”是攻击者用自己的观测拼出的全局图，超博弈就不会退化，因为图上的超博弈允许双方共享状态与转移、只在标注函数上不同（[Kulkarni & Fu, arXiv 2008.03210](https://arxiv.org/pdf/2008.03210)），而主张超博弈必须建立在“无知”而非共同知识先验上，否则就是贝叶斯博弈（[Sasaki & Kijima](https://doi.org/10.1007/s11424-012-1074-5)）。

补全算子C把这个框架从“各方观测到什么就推出什么”推进到“各方会相信什么”。C(O_D)是防守方对G\*的最佳估计，它与M(F\*)的差距正是上一轮设定(d)“防守方误感知”的量化。C(O_A)是模拟攻击者从自身部分观测补全出的全局攻击图，也就是上一轮命名的attacker-perceived global attack graph，可以合法地作为模拟攻击者的global context而不泄露G\*。level-2防守方需要的Ĝ_A = C(Ô_A)，其中Ô_A是防守方从检测到的扫描和诱饵触发痕迹中反推出的攻击者观测集，这一步是第三篇的学习目标。概率输出还直接提供信念：G_D上每个派生事实的边缘概率就是防守方的主观信念，对低置信度事实采样即得候选G_A。

有一个细节必须写进协议：攻击者侧的补全模型如果用含诱饵标签的F\*训练，就会学会识别诱饵，攻击者的无知在训练中被侵蚀，超博弈退化为贝叶斯博弈。因此攻击者侧补全必须在无诱饵或不同诱饵分布上训练，这与上一轮对学习型红方“训练时不放诱饵、评估时放入”的协议一致（这是基于超博弈形式化的推断）。所有攻击者agent都只在CybORG或隔离靶场中作为评估防御用的模拟对手运行。

### 调和路线：按依赖关系排序，而不是按“谁是第一篇”

上一轮建议先发精确引擎上的超博弈，理由是它的头条结果不依赖学习模型的准确率、落地最快，学习式感知算子放到第二篇，用超博弈的下游效用回答“为什么要学”。研究者希望第一篇就做攻击图生成/预测，这个张力是真实的，但可以化解，因为本轮证据表明补全论文**不依赖超博弈管线也能回答“为什么要学”**：在部分观测下恢复M(F\*)胜过M(观测)、M(宽松)和概率符号基线，加上C4失陷召回和一个简单的CybORG蓝方下游实验，就足以立住。超博弈论文的头条实验本来就只用精确引擎。两篇唯一真正的耦合，是联合主张“感知误差如何传导到防守效用”，它需要两篇都完成。所以路线按依赖关系排：先共建两篇都要用的事实层，再并行推进各自的头条，最后合流。

| 阶段 | 时间 | 内容 | 投稿 | 依赖 |
|---|---|---|---|---|
| 0. 共享事实层 | 2026-11至2027-02 | AIT八场景与CAM-LDS事实抽取；合成生成器v1；CybORG三路观测到F\*、O_D、O_A再到MulVAL的桥接；实测MulVAL在AIT图和放大10倍的合成网络上的耗时；C1健全性检验 | 可选AICS@AAAI-27（11-20） | 无 |
| A. 补全论文（研究主线第一篇） | 2027-03至07 | 学习式概率落地、包络、良基性评估、AIT留一、CAM-LDS、CAGE 4、下游蓝方实验 | **AAAI-28**；概率层结果有一般性时冲刺NeurIPS 2027；期刊走TDSC/TIFS | 阶段0 |
| B. 精确引擎上的超博弈 | 与A并行 | 用精确引擎得到的G\*、G_D、G_A做level-2欺骗并实测欺骗价值；A的补全算子只作“感知来源”消融 | 桥接与红方信息条件实验在12月中旬前跑通则投IJCAI 2027（全文2027-01-11，CCF-B，[IJCAI 2027](https://2027.ijcai.org/)），否则投AAMAS 2028（按惯例约2027年10月，CCF-B，[AAMAS 2027 call](https://warwick.ac.uk/fac/sci/dcs/aamas2027/calls/call-for-main-track/)） | 只依赖阶段0的桥接 |
| C. 联合主张 | 2027-07至09 | 推断Ĝ_A；精确、学习、陈旧三种感知来源的误差如何传导到欺骗价值 | ICLR 2028，或TIFS/TDSC期刊综合 | A与B |

路线中设一个可证伪的检查点：2027年4月底，看学习补全在AIT留一场景和合成留出族上对M(F\*)的execCode与principalCompromised召回率，是否显著高于M(观测)和ProbLog手设先验基线。若是，按上表推进；若否，退回上一轮的顺序，B改投AAAI-28，A改写成以基准和AIT图解剖为主的论文，投NeurIPS 2027 E&D或Computers & Security（CCF-B）。另有两个时间点需要盯住：ICLR 2027将在**2026-12-16**公布决定（[ICLR 2027 Dates](https://iclr.cc/Conferences/2027/Dates)），CyberClear、AgentCyberRange、Trident等相关在审稿件都在这一批，届时应重新核对相关工作；B若需要学习型红方，MiniCAGE比原版CAGE 2快约950倍，但原版诱饵实现有已知缺陷，必须修复或在论文中写明（[arXiv 2410.16324](https://arxiv.org/abs/2410.16324)）。

### 笔记冲突的裁定

| 冲突点 | 一方 | 另一方 | 裁定与依据 |
|---|---|---|---|
| 学习带来的加速是否站得住 | 方向扫描和上一轮报告：learning-augmented增量既能加速又保证正确 | 价值笔记：确定性推导的速度主张站不住 | **确定性MulVAL的速度不能作头条**：CCS 2006的多项式规模与二次时间、ThreatWeaver的740倍、MulVAL只占2.7 s，以及learned cardinality estimation在频繁更新下“return large errors”（[PVLDB 2021](https://arxiv.org/abs/2012.06743)）都指向这一点。反例是一篇供应链逻辑攻击图论文在1.5万台主机、1亿条谓词上耗时4小时46分（[arXiv 2511.11171](https://arxiv.org/pdf/2511.11171)），说明速度只在远超AIT的规模下才可能成为问题，比较对象仍应是精确增量引擎。保留learning-augmented作正确性安全网，速度主张只用于概率推理的摊销；阶段0先实测MulVAL耗时 |
| 环如何处理 | 方向扫描D4：按推导层逐层生成（LayerDAG/ConStruct式无环约束）；贝叶斯攻击图一线先破环 | 障碍笔记：实测不是DAG，局部约束会接受无根据的环 | **以实测为准**：DAG生成器只能产出“首次推导骨架”，良基性必须靠前向链认证；概率语义采用最小不动点（ProbLog/Scallop）而非破环后的贝叶斯网络，并注明MulVAL与ProbLog的结合尚无先例 |
| 时序预测的地位 | 方向扫描：排第二的头条 | 价值笔记：有条件成立，单独成文风险中高 | **采纳价值笔记**：AIT每个场景只有一套静态策略，持续性基线很难被打败（[TGB-Seq, ICLR 2025](https://iclr.cc/virtual/2025/poster/30756)）；只在CAGE 4阶段性策略或攻击者行为驱动的变化上做一节实验 |
| MulVAL规则是否含否定 | 上一轮报告：部分规则含否定 | 本轮笔记：规则库不含否定 | **以本地文件为准**：34条`interaction_rule`中grep不到`\+`、`not(`、`tnot`，单调包络成立；若改用Saha 2008（[CCS 2008](https://doi.org/10.1145/1455770.1455780)）那样加入否定的扩展，包络失效 |
| 图比较是否需要GED | 价值笔记F1：列出了GED | 障碍笔记：规范化原子可精确集合比较 | **精确集合比较**；只有实体ID不共享时（如在未见网络上重新识别未解析地址）才改用EntailmentBank式祖先叶集合Jaccard对齐 |
| 用CAGE 2还是CAGE 4 | 上一轮超博弈：CAGE 2（有诱饵） | 数据笔记：CAGE 4（真值API有文档、有阶段性策略） | **两者分工**：A用CAGE 4，B用CAGE 2，并核实CAGE 2是否暴露同样的真值API |
| 逐轮Δ预测能否作创新点 | 障碍笔记：可作新颖性之一 | 方向扫描：神经算法推理单独成文是薄主张 | **只作组件**，即摊销推理器与健全性检验，不作头条 |
| AIT八场景能否支撑“跨网络泛化” | 早期设想：八个网络 | 数据笔记与价值笔记：同一模板的八个实例 | **只能称“同族未见实例”**，跨拓扑泛化交给CAM-LDS和合成留出族；八场景的MulVAL图差异需实际运行后量化 |

## 结论

这一轮最重要的认识转变是：完整MulVAL图的信息量不在40万个节点里，而在约100个环状核心事实和决定它们的不确定叶节点里；MulVAL本身就是一个完美的“生成器”，学习真正该做的是“感知”。因此“生成完整逻辑攻击图”的正确数学形态是**部分观测下完整图的后验分布**，每个样本由引擎展开、有效性与良基性由构造保证，难度全部落在引擎拿不到的输入上。研究者测得的这张图本身就是论文的一部分：它是公开文献中少见的真实MulVAL图解剖，其中“攻击关键事实全部落在环里”这一发现，同时否定了DAG式图生成器和破环式贝叶斯攻击图的隐含假设，并为良基性评估提供了具体、可检验的理论抓手。

第二个转变是，第一篇论文与超博弈并不争夺“谁先”：两者用的是同一个补全算子，只是参照物不同，补全论文以M(F\*)衡量它，超博弈论文以欺骗价值衡量它。仍不确定的是，所有数字都来自单一快照，其余七个AIT场景的图差异、MulVAL的实际耗时、CAM-LDS是否附带防火墙规则、CAGE 2的真值接口都尚未核实，2026年的OpenReview队列也没有系统扫描；这些都应在阶段0结束前补齐，再由4月检查点用数据决定最终顺序。
