# 调研笔记：论文 A 的生成部分该不该用 agent

> 日期：2026-11-14。
> 问题：论文 A 的生成部分关心"网络在变、防守方数据不全不准时，攻击图生成的可靠性与泛化性"。这一部分是否该用一个 agent 完成，对论文有没有帮助。
> 前置阅读：`reports/README.md`（当前方案）、同目录 `B_reliable_generation.md`（分层可靠性 R0–R6）、`A_decision_layer.md` §2.2（信息价值）。
> 范围：只写防御侧的数据采集、事实抽取、可靠性评估与工具，不涉及攻击步骤，也不讨论攻击方 agent。引用的个别工作出自渗透测试语境，这里只取其中关于事实或规则构建的可靠性数字。
> 标注：【已接收】【预印本】【推断】【未核实】，沿用 B 笔记补充【本地核实】（只读检查项目文件）和【官方文档】（机构官方页面）。
> 检索限制：dblp 返回 Anubis 人机验证页，Federal Register 跳转到 unblock 页，两处都没有绕过。OpenAlex 的返回里附带"提交邮箱申请 API key"的提示，已忽略，没有提供任何邮箱或个人信息。项目文件只读，没有修改。

## 0. BLUF

1. **生成本身不该交给 agent。** A 的可靠性论证依赖三件事：MulVAL 的确定性推导（R0、R1）、观测假设下的包络（R2）、在冻结打分函数上做的 conformal（R3）。端到端 agent 这三条都破坏（§2.3）。已有 LLM 构建攻击图的工作报告的数字也不支持它：
   - GARAGE：76.9% 的图至少含一个幻觉元素；
   - Stevanovic & Wachter：推导交给 MulVAL、只让 LLM 写规则，噪声路径率仍有 83.9%。
2. **LLM 有一个值得用的窄位置：角色 (b) 里的"证据规范化器"。** 它满足"单调安全接口"（§2.1）时，R0、R1、R2 原样成立，R3 和 R5 在同等条件下成立：
   - 只向 U\L 加候选、只为候选提供打分特征；
   - 不写 L、不删 U；
   - 版本冻结，校准与测试走同一流水线；
   - 只能读观测，不能读真值。
   这个位置的需求是真实的，本地数据里就有（§1.6）：
   - 282,603 条版本匹配的"包–CVE"行里，260,130 条没能编码成 MulVAL 事实；
   - 1,708 行（254 个 CVE）在等发行版回移核对；
   - NVD 自 2026-04-15 起把 2026-03-01 前发布的积压 CVE 标为 Not Scheduled，这些条目没有 CPE。
3. **默认用单次调用加约束解码，不用多步 agent。** 多步工具循环只用在需要多源核对的条目上，例如发行版回移。并且要在同一底座模型下证明它比单次调用好，且多花的成本值得（Kapoor 等；Dhakal 等）。
4. **角色 (c)（让 LLM 决定下一步补哪块数据）不用。**
   - A 已有 EVSI 贪心加 HEC/EC²，带自适应次模的近似保证。LLM 策略丢掉这些保证。
   - 在线自适应时，LLM 策略给不出倾向分数，反馈协变量偏移下的加权 conformal 做不了（§2.5）。
   - 可以保留的变体：仍由 EVSI 选择"核实哪条事实"，LLM 只把它翻译成对具体数据源的查询。这其实是 (b) 的执行器。
5. **角色 (d)（只作对照）推荐做。** 加两条基线："LLM 端到端"和"LLM 写事实 + MulVAL 推导、无概率层"。它们回答审稿人"为什么不直接用 LLM"的问题，也不触碰保证。但 LLM 不能作标签来源：README 要求标签来自独立真值，NDSS 2026 的 *Chasing Shadows* 也把未经验证的 LLM 标签列为 P2 陷阱。
6. **审稿影响。**
   - 顶会接收 LLM 安全论文的共同模式是"LLM 出规约或落地，sound 引擎做推理"：IRIS（ICLR 2025）、LLMDFA（NeurIPS 2024）、PropertyGPT（NDSS 2025）、LLMxCPG（USENIX Security 2025）、OCR-APT（CCS 2025）。
   - "LLM 直接生成攻击图或知识图谱"的工作大多停在中档期刊、workshop 或预印本。
   - TDSC/TIFS 接收 LLM 组件论文很常见。
   - 判断【推断】：
     - 只把 (b) 做成"保证与抽取器无关"的一组最小实验：TDSC/TIFS 小幅加分；
     - 把 agent 做成主贡献之一：减分；
     - AAAI-28：中性偏减分，因为它的投稿条件是形式化结果，agent 帮不上。
7. **放置建议。**
   - 论文 A 里只放 §4 的最小版 E-ext（大约 3–4 周工作量【推断】），并且只在 2027-04-30 的 A 检查点通过后再做。
   - 完整的"异构防守方数据 → MulVAL 事实"agent，加上基于 NVD 缺口的新基准，拆成单独的论文 C。

## 1. 现状

### 1.1 LLM/agent 构建攻击图或其输入事实

| 工作 | 会刊与状态 | LLM 做什么 | 推导是否交给符号引擎 | 报告的可靠性问题 | 出处 |
|---|---|---|---|---|---|
| Stevanovic & Wachter, *Automating Attack Graph Construction for Agentic Pentesting. Towards Neuro-Symbolic Vulnerability Hunting* | arXiv 2609.15523（2026-09）；作者在 arXiv 注释里自述收录于 ESORICS 2026 workshops【预印本；workshop 接收未独立核实】 | 扫描器输出由解析器转成 MulVAL 谓词，论文没写 LLM 参与抽取。LLM（Claude Opus 4.5、GPT-4o）离线辅助编写 Datalog 规则 | 是，MulVAL/XSB | 54 个 CyBench web 任务：<br>• 漏洞覆盖均值 53.7%，24 个任务覆盖为 0；<br>• 噪声路径率均值 83.9%，定义为"不匹配任何所需类别签名的路径比例"；<br>• 规则正确性只做了人工检查，没有逐规则的误差归因；<br>• 没报告温度、种子和成本；<br>• 端到端中位 24.9 s，MulVAL 推理只占 2.7 s | [arXiv abs](https://arxiv.org/abs/2609.15523)；[HTML](https://arxiv.org/html/2609.15523) |
| Pi et al., *GARAGE: Characterizing the Automation Boundary in LLM-based Attack Graph Generation* | arXiv 2607.18108（2026-07）【预印本】 | 基于 RAG，从 CTI 和 CVE 知识库直接生成车辆攻击图 | 否 | 320 次留一实验：<br>• 76.9% 的图至少含一个幻觉元素，按模型从 52.5%（GPT-5.2）到 95.0%（Qwen3-Coder）；<br>• 逻辑完整率 55.6%；<br>• 闭源模型 PF 均值 59.0，开源权重模型 39.2；<br>• 评分用 LLM 裁判（Claude 4.5 Sonnet），跨裁判 Spearman ρ 为 0.74–0.84；<br>• 每次运行约 $0.001–$0.093 | [arXiv](https://arxiv.org/abs/2607.18108)；[HTML](https://arxiv.org/html/2607.18108) |
| Prapty et al., *CrystalBall*；全文 arXiv 2408.05855 | IEEE ICDCS 2024 poster【已接收，poster】 | LLM 按 CVE 的前置条件和效果串成攻击图 | 否 | 未见系统误差分析【未核实全文】 | [DOI](https://doi.org/10.1109/icdcs60910.2024.00146)；[arXiv](https://arxiv.org/abs/2408.05855) |
| Wimbauer et al., *ThreatCompute* | ACM CCSW 2025（CCS 附属 workshop）【已接收】 | LLM 生成威胁假设，与 Kubernetes 攻击图结合 | 部分 | 只看到摘要 | [DOI](https://doi.org/10.1145/3733812.3765533) |
| Binyamini et al., *A Framework for Modeling Cyber Attack Techniques from Security Vulnerability Descriptions* | KDD 2021【已接收】 | 前 LLM 时代：从 CVE 描述抽取实体，生成 MulVAL 交互规则 | 是 | — | [DOI](https://doi.org/10.1145/3447548.3467159) |
| Tayouri et al., *Extending the ATT&CK coverage of logical attack graphs* | Computers & Security 2026【已接收】 | 半自动规则开发框架，统一 351 条规则；摘要没说是否用 LLM | 是 | 原有 MulVAL 规则只覆盖约 20% 的 ATT&CK 技术 | [DOI](https://doi.org/10.1016/j.cose.2026.105040) |
| Hou et al., *An Automated Framework for Extracting Reachable Attack Chains from Cyber Threat Intelligence Reports* | arXiv 2607.19742【预印本】 | 从 CTI 抽取"前置条件—行为—后置条件"单元，生成 Datalog 规则 | 是，Datalog | 20 份报告、334 个人工标注步骤；19/20 份报告的推理能到达指定目标 | [arXiv](https://arxiv.org/abs/2607.19742) |

要点【推断】：
- 已有工作里，LLM 不是写规则就是直接画图。**没有一篇让 LLM 只为原始事实打分，再交给带保证的概率层和 MulVAL。**
- 唯一与 MulVAL 直接对接的 2609.15523，主要误差来源是"谓词覆盖、规则覆盖、路径精确率"，而不是推导。这和 03 报告的判断一致：瓶颈在事实质量。

### 1.2 LLM 构建知识图谱：安全领域与通用

| 工作 | 会刊与状态 | 报告的可靠性情况 | 出处 |
|---|---|---|---|
| Cheng et al., *CTINexus* | IEEE EuroS&P 2025【已接收】 | 上下文学习抽取 CTI 三元组：<br>• P 93.69 / R 82.34 / F1 87.65，EXTRACTOR 为 62.29；<br>• 多数步骤每份报告只调用一次 LLM；<br>• 已发布 pip 包 | [arXiv 2410.21060](https://arxiv.org/abs/2410.21060)；[项目页](https://ctinexus.github.io) |
| Huang & Xiao, *CTIKG* | COLM 2024【已接收】 | 多个 LLM agent 加双重记忆，从 CTI 构建安全知识图谱 | [OpenReview](https://openreview.net/forum?id=DOMP5AgwQz) |
| Zhang et al., *AttacKG+* | Computers & Security 2025【已接收】 | 从 CTI 构建技术级知识图谱。这里的"攻击图"与 MulVAL 不是同一对象 | [DOI](https://doi.org/10.1016/j.cose.2024.104220) |
| Cheng et al., *CRUcialG* | IEEE TDSC 22(6) 2025【已接收】 | NLP 抽取加四阶段合理性验证，重建相似度 84.54%。是否用 LLM 未核实 | [arXiv 2410.11209](https://arxiv.org/abs/2410.11209)；[DOI](https://doi.org/10.1109/tdsc.2025.3584826) |
| Mezzi, Massacci, Tuma, *Large Language Models Are Unreliable for Cyber Threat Intelligence* | ARES 2025（LNCS）【已接收】 | 3 个 LLM、350 份报告：<br>• 在真实长度的报告上不能保证性能；<br>• 输出不一致，而且过度自信；<br>• few-shot 和微调都只部分改善 | [arXiv 2503.23175](https://arxiv.org/abs/2503.23175)；[DOI](https://doi.org/10.1007/978-3-032-00627-1_17) |
| Hakim & Song, *Ranked by the Matcher: A Reproducibility Audit of Knowledge Graph Extraction from Threat Reports* | arXiv 2609.01671【预印本】 | 抽检 12 个系统：<br>• 只有 5 个的匹配规则能按论文描述复现；<br>• 8 种评测协议下，45 对系统排序有 11 对反转；<br>• 同一组预测的 F1 在 0.16 到 0.70 之间；<br>• 词汇、嵌入、蕴含三类匹配器与人工裁决的一致率都不超过 70% | [arXiv](https://arxiv.org/abs/2609.01671) |
| *KGGen: Extracting Knowledge Graphs from Plain Text with Language Models* | NeurIPS 2025【已接收】 | 通用"文本 → 知识图谱"，LLM 抽取后做聚类去重。评测（MINE）用语言模型判定语义相似，评测本身依赖 LLM | [NeurIPS](https://neurips.cc/virtual/2025/poster/117386)；[arXiv 2502.09956](https://arxiv.org/abs/2502.09956) |

对 A 的含义【推断】：
- "Ranked by the Matcher"说明，自由文本三元组的 P/R 高度依赖匹配协议。
- MulVAL 原子是带类型的规范元组，经确定性规范化（主机 ID、程序名、CVE 号）后可以**精确匹配**。这在评测上比 CTI 知识图谱干净得多，应写成 E-ext 的设计优势。
- 规范化规则本身要固定，并做敏感性分析。

### 1.3 防守方元数据缺口与已有的 LLM/ML 补全尝试

**NVD 缺口**【官方文档】（[NIST NVD 页面](https://www.nist.gov/itl/nvd)）：
- 2025-04-02：2018-01-01 前发布、仍待富化的 CVE 标为 Deferred。
- 2026-04-15：2026-03-01 前发布的积压 CVE 移入 Not Scheduled。KEV 收录的 CVE 目标是一个工作日内富化。
- NIST 自述：2025 年富化了近 42,000 个 CVE；2020–2025 年 CVE 提交量增长 263%。
- 二手报道称 Not Scheduled 约 2.9 万到 4.2 万条，各来源不一致（[CSA 研究笔记](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-nvd-enrichment-overhaul-20260429-csa/)）【未核实】。
- 报道称 NIST 于 2026-08-12 在 Federal Register 发布 RFI，征求"AI 如何重塑 NVD"的意见，并提到一个未发布的工具 V-etalon（[socket.dev](https://socket.dev/blog/nist-nvd-ai-automation)）。Federal Register 页面有人机验证，没读到一手文件【未核实】。

**CPE 与版本数据的质量**：
- VulCPE：CPE 与 CVE Details 数据中厂商名不一致超过 50%；检索精确率 0.766、覆盖 0.926（[arXiv 2505.13895](https://arxiv.org/abs/2505.13895)【预印本】）。
- VERCATION：静态分析加 LLM 识别受影响版本，F1 93.1%，在 NVD 报告中发现 202 个错误的受影响版本（[arXiv 2408.07321](https://arxiv.org/abs/2408.07321)【预印本】）。
- VulnScopper：用链接预测补 CVE→CPE，Hits@10 约 60%（[arXiv 2403.02014](https://arxiv.org/abs/2403.02014)【预印本；数字来自检索摘要，未读全文】）。

**配置与日志**：
- Mondal et al.（HotNets 2023）【已接收，2023 年】：GPT-4 单独生成路由配置有"严重的拓扑、语法和语义错误"。要接 Batfish 语法校验和语义校验器形成回路，自动提示与人工提示之比才能达到 10×（翻译任务）和 6×（no-transit 策略）（[arXiv 2307.04945](https://arxiv.org/abs/2307.04945)）。
- Batfish 支持主机 iptables（[GitHub](https://github.com/batfish/batfish)），所以 hacl 应优先由确定性解析得到。
- LILAC（FSE 2024）【已接收】：LLM 日志解析配自适应解析缓存，LLM 查询次数降低数个数量级，缓存更新还能缓解 LLM 输出不一致（[arXiv 2310.01796](https://arxiv.org/abs/2310.01796)）。缓存对成本和复现都有用。

**资产清单 / CMDB 规范化**：
- 没找到专门评测 LLM 做 CMDB 名称规范化的工作【检索有限】。
- SBOM 方面：大规模实证研究发现，SBOM 工具与标准之间存在遵循差距，并按包级和字段级度量工具间的一致性（[arXiv 2601.05622](https://arxiv.org/abs/2601.05622)【预印本】）。
- Dependency-Track 的工程讨论认为，导入前先规范化标识符，比宽松的模糊匹配安全；通配或近似 CPE 匹配会让无关组件命中同一条漏洞数据（[GitHub issue](https://github.com/uselagoon/insights-remote/issues/155)）【非同行评审】。
- "生成 CPE 时须按 CPE Dictionary 规范化厂商名和产品名"这一说法见于检索摘要，具体出处【未核实】。

### 1.4 "LLM 出规约或落地，sound 引擎推理"的已接收先例

| 工作 | 会刊 | LLM 的位置 | 可核查部分由谁承担 | 报告的数字 |
|---|---|---|---|---|
| IRIS（Li, Dutta, Naik） | ICLR 2025【已接收】 | 推断 CWE 相关的污点规约；对告警路径做上下文判断 | CodeQL | 120 个真实漏洞中，CodeQL 检出 27 个，IRIS + GPT-4 检出 55 个；平均误报发现率 84.82%，只比 CodeQL 低约 5 个百分点（[ICLR](https://proceedings.iclr.cc/paper_files/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html)） |
| LLMDFA | NeurIPS 2024【已接收】 | 写代码调用解析库和定理证明器；分解成三个子问题以抑制幻觉 | 解析器、SMT | P 87.10%，R 80.77%（[NeurIPS](https://neurips.cc/virtual/2024/poster/95227)） |
| PropertyGPT | NDSS 2025【已接收】 | 检索已有属性，生成新属性；用编译器和静态分析反馈迭代 | 专用证明器 | 对真值召回约 80%（二手摘要，未核实原文）（[NDSS](https://www.ndss-symposium.org/ndss-paper/propertygpt-llm-driven-formal-verification-of-smart-contracts-through-retrieval-augmented-property-generation)） |
| LLMxCPG | USENIX Security 2025【已接收】 | LLM 生成代码属性图查询，取切片，再分类 | CPG 切片 | 切片缩减代码 67.84–90.93%，F1 提升 15–40%；**用开源权重模型微调**（Qwen2.5-Coder-32B、QwQ-32B）（[USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/lekssays)） |
| OCR-APT | ACM CCS 2025【已接收】 | 在 GNN 检出的异常子图上生成调查叙述；按子任务拆分提示，并与检出结果核对 | GNN 检测器 | 消融里，单提示基线编造了溯源图中不存在的实体（[arXiv 2510.15188](https://arxiv.org/abs/2510.15188)） |

共同点【推断】：
1. LLM 只负责"规约或落地"这一步。
2. 有一个 sound 组件，或至少是确定性组件，对 LLM 输出做核查。
3. 专门针对 LLM 的缺陷做设计：分解、验证回路、与源数据核对。

A 的 (b) 角色可以完全套用这个模式。

### 1.5 横向的可靠性问题

**幻觉与伪造实体**：
- GARAGE：76.9% 的图含幻觉元素；
- OCR-APT：单提示基线编造实体；
- 2609.15523：噪声路径率 83.9%（来源是规则，不是事实）。

**置信度不可直接用**：
- Mezzi et al.（ARES 2025）：CTI 任务上过度自信。
- 口头报出的置信度普遍偏高，提示策略只能部分改善（Xiong et al., *Can LLMs Express Their Uncertainty?*, ICLR 2024【已接收】，[arXiv 2306.13063](https://arxiv.org/abs/2306.13063)；Tian et al., *Just Ask for Calibration*, EMNLP 2023【已接收】，[arXiv 2305.14975](https://arxiv.org/abs/2305.14975)）。
- 所以 LLM 输出只能作为特征，进入 A 自己校准的事实模型，不能直接当 p(f)。

**不确定性与复现**：
- Atil et al.：5 个"确定性设置"下的 LLM、8 个任务、各跑 10 次，准确率波动最高 15%，最好与最差可能相差 70%（[arXiv 2408.04667](https://arxiv.org/abs/2408.04667)【预印本】）。
- Yuan et al.（NeurIPS 2025 oral）【已接收】：bf16 贪心解码下，只改 GPU 数量、型号或 batch 大小，DeepSeek-R1-Distill-Qwen-7B 的准确率最多差 9%，回答长度最多差 9,000 token；提出 LayerCast，权重 16 位、计算 FP32（[arXiv 2506.09501](https://arxiv.org/abs/2506.09501)；[NeurIPS](https://neurips.cc/virtual/2025/oral/118170)）。
- Thinking Machines 博客（2025-09-10）：同一提示跑 1,000 次，默认 vLLM 出 80 种补全，批不变内核下只有 1 种（[博客](https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference)）【非同行评审】。
- vLLM 已提供 `VLLM_BATCH_INVARIANT=1`，仍是 beta，硬件要求随版本变化（[文档](https://docs.vllm.ai/en/latest/features/batch_invariance/)）【官方文档】。
- 闭源 API 的行为会随时间漂移（Chen, Zaharia, Zou, *How Is ChatGPT's Behavior Changing over Time?*, Harvard Data Science Review 2024【已接收】，[arXiv 2307.09009](https://arxiv.org/abs/2307.09009)）。

**评测协议本身不稳**：
- Ranked by the Matcher：同一组预测的 F1 在 0.16 到 0.70 之间；
- KGGen 和 GARAGE 都用 LLM 打分；
- TIFS 2026 有一篇专门评估 LLM 裁判稳健性：*LLMs Cannot Reliably Judge (Yet?)*（[DOI](https://doi.org/10.1109/tifs.2026.3737714)）【已接收，只核实了标题和 DOI】。

**成本**：
- 2609.15523 没报告成本；
- GARAGE 每次运行 $0.001–$0.093；
- HAL 的 21,730 次 agent rollout 花了约 $40,000（§3.2）。

**提示注入**：厂商公告和 CTI 都是不可信文本。间接提示注入能操纵集成了 LLM 的应用（Greshake et al., *Not what you've signed up for*, AISec@CCS 2023【已接收】，[arXiv 2302.12173](https://arxiv.org/abs/2302.12173)）。

### 1.6 本地核实：项目里 LLM 能接手的缺口

数据源：`/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/`，只读。

**规则式映射已经存在**【本地核实】。`/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data_preprocessing/vulnerabilities.py`：
- `effects()` 用正则从 CVE 描述映射出 MulVAL 的 (range, impact)，只允许三种组合。
- 描述中带"非默认配置 / 仅当 …"等条件时，标为 `pending_configuration_review`，不自动生成事实。
- 另有人工审核 CSV 的覆盖机制：启用某条必须填写 evidence。

这就是 E-ext 的规则式对照组 E1，也是已有的"人工审核队列"。

**匹配统计**【本地核实】（`data/ait/vulnerabilities/candidates/matching_summary.json`）：

| 字段 | 值 |
|---|---|
| matched_package_cve_rows | 282,603 |
| matched_but_not_encoded | 260,130（约 92%） |
| unresolved_definitions | 1,064 |
| vulnerability_facts | 10,839 |
| scope | Ubuntu 18.04 包用 OVAL，USN 独立核对；声明应用用本地 NVD；其他发行版未覆盖 |

"未编码"多半是因为效果不在规则词表里，例如信息泄露，或者带配置条件，不全是漏判【推断】。但它是 LLM 补候选（b2）最大的候选池。

**候选事实文件**【本地核实】（`data/ait/vulnerabilities/candidates/vulnerability_facts.jsonl`）：
- 10,839 行，涉及 19 台主机、709 个 CVE、363 个软件包、431 个"包+版本"组合；
- mapping_level 全部是 `automatic_model_assumption`；
- range：remoteExploit 8,615、localExploit 2,224；
- impact：denialOfService 5,442、privEscalation 5,397。

**待审队列**【本地核实】（`data/ait/inventory/cve_review_candidates.csv`）：
- 1,708 行、254 个 CVE，`enabled` 全为 false；
- 1,699 行是 `needs_distribution_security_check`（上游版本落在 NVD 范围内，但发行版可能已回移修复），9 行是 `configured_version_candidate`；
- 程序分布：samba 372、apache 336、openssh 289、openssl 266、dnsmasq 171。

这是多源核对类条目，正好是"需要多步工具调用"的少数场景。

**两条限制**：
- AIT 的 vulExists 真值是对候选单元做 Bernoulli(0.1) 合成抽样得到的（B 笔记 §2.2）。所以 LLM 抽取的效果**不能**拿 AIT 的 F\* 评，只能评"包适用性和效果类型"。
- 本地有 `data/GroundTruth/`（graphml、svg）。任何带文件工具的 agent 都必须用白名单隔离这个目录（§2.1 C5）。

**规模粗估**【推断，未实测】：
- AIT 规模的单张网络大约有 10³ 个需要语义判断的条目（CVE×包、待审行）。
- 单次调用每条约 2k 输入 token，一张网络约 2–3M token。本地 20B 级开源模型在单卡上是分钟级。
- 多步 agent 是它的 5–10 倍。
- 有缓存时，增量更新只处理新增或变化的条目。

## 2. agent 可以扮演的四种角色，与分层保证

### 2.1 保证保持的条件："单调安全接口"

记号沿用 B 笔记：L ⊆ F\* ⊆ U，嵌套族 Ŝ_λ = L ∪ {f ∈ U\L : p(f) ≥ λ}，R0–R6 见 B 笔记 §1.1。

LLM 组件（不论单次调用还是 agent）满足下面六条时，称为"单调安全"：

- **C1 不写 L**：L 只来自确定性证据，例如 OVAL 测试通过、观测到的流、日志里的登录。LLM 的输出不能把任何事实放进 L。
- **C2 不删 U**：LLM 只能向 U\L 添加候选（加来源标记 `llm_proposed`），不能把候选移出 U。
- **C3 只影响打分，且打分在校准前冻结**：p(f) = g(确定性特征, LLM 特征)。g 和 LLM 的配置在校准前冻结，配置包括模型权重哈希、提示模板、JSON schema、工具、语料快照规则和解码参数。LLM 特征从缓存读取。
- **C4 校准与测试同流程**：两者经过同一条 LLM 流水线，每个单元独立处理，不看其他单元的输出。任何配置变更都视为换了打分函数，必须重新校准。
- **C5 只读观测**：工具只能读观测 O 的白名单快照，不能读 F\*（本地 `data/GroundTruth/`、CybORG 的 true-state 接口）。快照按单元时间点截断，不能看到"未来"信息。
- **C6 采集策略固定或倾向可算**：只对 (c) 有意义。

在 C1–C5 下【推断，需在文中证明】：
- R0、R1 不变：推导仍由 MulVAL 或在 M(U) 图上的传播完成。
- R2 不变：C1 保证 L ⊆ F\*；C2 只会让 U 变大，F\* ⊆ U 只会更容易成立，代价是包络变宽。
- R3 成立：split conformal、CRC、LTT 对事先冻结的任何打分函数都成立。LLM 特征只是打分函数的一部分，影响 |V|，不影响有效性。这与 B 笔记的"有效性与推理精度无关"是同一个论点。
- LLM 的随机性：只要每个单元的随机性独立同分布、与其他单元无关，随机化打分仍然可交换，保证照样成立。批次组成会影响输出（Thinking Machines、Yuan et al.），所以实际做法是逐单元调用、开批不变模式、缓存输出，让打分在事实上确定。
- R5 成立：它由事实层覆盖推出（B 笔记命题"决策穿透"）。

先例：conformal 对黑盒 LM 输出给出正确性保证，在 FActScore 等任务上可以给出 80–90% 的正确率保证（Mohri & Hashimoto, ICML 2024【已接收】，[PMLR](https://proceedings.mlr.press/v235/mohri24a.html)）。

各条违反的后果：
- 违反 C1：R2 从确定性降为统计性。
- 违反 C4：例如 API 模型在校准和测试之间静默更新，可交换性失效。
- 违反 C5：覆盖仍能"测出来"，但已经没有意义，属于泄漏。
- 违反 C6：变成反馈协变量偏移（§2.5）。

### 2.2 角色 × 保证矩阵

✓ 成立；✗ 被破坏；◐ 有条件成立。

| 层 | (a) 端到端生成 | (b1) 只打分 | (b2) 扩充 U | (b3) 写 L / 删 U | (c) LLM 决定采集 | (c′) EVSI 选事实 + LLM 执行查询 | (d) 只作对照 |
|---|---|---|---|---|---|---|---|
| R0 结构有效 | ✗（事后过 MulVAL 校验，就退化成 b） | ✓ | ✓ | ✓ | ✓ | ✓ | 不涉及 |
| R1 良基 | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | 不涉及 |
| R2 包络 | ✗（没有 L/U 语义） | ✓ | ✓（变宽） | ✗（变成统计性，需下侧校准） | ✓（对实际 O 成立） | ✓ | 不涉及 |
| R3 覆盖 | ◐（只能对单个输出集做，没有嵌套族、没有穿透） | ✓（C3–C5） | ✓（候选生成同流程） | ◐（两侧校准，α+α′） | ◐（固定策略且校准单元按同一策略模拟时成立；在线自适应时 ✗） | ✓（倾向可算，可做 FCS 校正） | 不涉及 |
| R4 校准 | ✗（口头置信偏高） | 需重测 | 需重测 | 需重测 | — | — | — |
| R5 决策有效 | ✗ | ✓ | ✓ | ◐ | ◐ | ✓ | 不涉及 |
| R6 时效 | 每次全量调用 | 缓存后增量；确定性路径先更新 M(L) | 同左 | 同左 | 多轮调用延迟 | 同 b | — |
| 复现性 | 低 | 中（缓存加开源权重后较高） | 中 | 低 | 低 | 中 | 中 |

### 2.3 (a) 端到端生成整张图

**利**：
- 一次处理异构文本，不需要事实模型；
- 对规则库没覆盖的新情形有弹性（Tayouri：原规则只覆盖约 20% 的 ATT&CK 技术）。

**弊**：
- 破坏 R0、R1、R2。B 笔记的四个命题（覆盖穿透、区间最紧、与推理精度无关、决策穿透）都以"事实层 → 单调推导"为前提，端到端输出没有这个结构。
- 数字上：GARAGE 的幻觉率 76.9%；即使推导交给 MulVAL、只让 LLM 写规则，2609.15523 的噪声路径率仍有 83.9%。
- README 已把"神经网络端到端生成整张图"列为不做，LLM 端到端是同一类问题。
- 成本随网络规模增长；复现性最差。

**结论**：不做方法，只作对照，见 (d)。

### 2.4 (b) 从异构、非结构化的防守方数据源抽取或规范化原始事实

数据源包括：资产清单 / CMDB 导出（命名不一致）、厂商公告、发行版安全通告（USN、OVAL）、NVD 缺 CPE 的条目（Deferred / Not Scheduled）、主机配置里的自由文本注释。

**利**：
- 需求真实且有时效：NVD 自 2026-04 起不再例行富化积压条目；CPE 厂商名不一致超过 50%；本地有 260,130 条未编码行和 1,708 条待审行。
- 契合"数据不全不准"这个主题：LLM 补的是 U 的上侧缺口（降低 U 漏包率）和打分信息（缩小 |V|），保证由 A 自己的层承担。
- 能给 A 加一个干净的卖点："保证与抽取器无关：规则、分类器、LLM 都能接进来，覆盖照样成立，抽取器越好 |V| 越小"。这直接回应"LLM 时代为什么还需要你"。

**弊**：
- 需要新的金标准，因为 AIT 的漏洞真值是合成的（§4.2）。
- 泄漏：LLM 可能记住了 NVD 与 USN 内容，这本身就是知识；但评测要按"CVE 发布日期是否晚于模型训练截止"分层。AIT 的文档和 CybORG 代码都公开。
- 成本、版本漂移、提示注入。
- 单次调用可能已经够用。多步 agent 必须在同一底座模型下证明增益超过成本（§3.2）。

**三种子模式**：

| 子模式 | 例子 | 对保证 | 建议 |
|---|---|---|---|
| b1 只打分 | 对已由确定性匹配进入 U 的"包–CVE"候选，LLM 判断描述里的利用前提和效果，作为 p(f) 的特征 | 不破坏 | 做 |
| b2 扩充 U | 对 NVD 缺 CPE 的 CVE，LLM 从公告文本提出"可能影响包 X 的版本区间"，进入 U\L | 不破坏，只增宽包络 | 做，并单独报告"LLM 新增候选的命中率" |
| b3 写 L 或删 U | LLM 判定"已回移修复"，就把候选删掉；或判定"确认存在"，就放进 L | 破坏 R2 的确定性 | 不做。如果一定要删，就把删后的 Û 当成下侧统计层：在校准单元上控制 P(F\* ⊄ Û) ≤ α′，总风险按 α+α′ 计（对应 B 笔记 §1.3 第 4 条"两侧都校准"） |

**实现要点**：
1. **证据指针加确定性落地检查。** 每个 LLM 提出的原子都必须引用源文件的 sha256 和片段偏移；引用片段里必须真的出现对应的包名、版本串和 CVE 号，否则丢弃。这直接针对 OCR-APT 观察到的"编造实体"现象。项目已经给每条证据记录了 `asset_sha256`，可以沿用。
2. **版本比较交给代码。** LLM 只抽取版本区间，比较用 dpkg 或 semver 语义的确定性实现。
3. **两速更新。** 确定性路径即时更新 M(L)；LLM 特征异步到达，只改 V 的排序和大小。这样增量部分的"更新延迟"指标不被 LLM 拖慢。
4. **约束解码。** 输出限定为 34 条规则所用的原始谓词，并按 JSON schema 做约束解码，保证语法合法；再做类型检查，参数必须落在资产清单的取值域里。
5. **称呼。** 默认称为"LLM 证据规范化器"。只有用到多步工具时才说"tool-augmented"，标题里不放"agent"。

### 2.5 (c) 信息采集规划：按信息价值决定下一步向哪个数据源补数据

**与 A 已有设计重叠**：`A_decision_layer.md` §2.2 和 §3.3 已经用 EVSI 贪心加 HEC/EC² 选"下一步验证或补采哪条事实"，理论基础是自适应次模（Golovin & Krause, JAIR 2011；Golovin, Krause, Ray, NIPS 2010；Javdani et al., AISTATS 2014，均为【已接收】，出处见 A 笔记 [32]–[34]）。换成 LLM 策略，会丢掉"与最优策略竞争"的近似保证。

**外部证据**：BED-LLM（ICLR 2026【已接收】）把 LLM 提问建模为序贯贝叶斯实验设计。结论是要显式估计期望信息增益，才能明显好于"让 LLM 直接提问"，而预测熵是信息增益的差代理（[ICLR](https://proceedings.iclr.cc/paper_files/paper/2026/hash/87eb265e8898a7e245d61f01cea4d906-Abstract-Conference.html)；[arXiv 2508.21184](https://arxiv.org/abs/2508.21184)）。这支持"信息价值要显式计算，不交给 LLM 拍板"。

**对保证的影响**【推断】：
- 采集之后，观测 O 的分布依赖策略 π。校准单元必须用同一个 π 模拟采集（合成族和 CybORG 里由 oracle 回答查询），覆盖才是"在 π 下"成立的。EVSI 是 O 的确定性函数，模拟代价可控；LLM 策略要在每个校准单元上跑多轮调用，成本是"单元数 × 步数"，还带随机性。
- 如果策略在部署时根据反馈调整，测试输入由依赖校准数据的模型选出，属于反馈协变量偏移。Fannjiang et al.（PNAS 2022【已接收】）给出了有限样本有效的推广，但需要已知的似然比（[PNAS](https://pmc.ncbi.nlm.nih.gov/articles/PMC9618043)；[arXiv 2202.03613](https://arxiv.org/abs/2202.03613)）。LLM 策略算不出自己选择每个动作的概率，加权校正做不了。
- B 笔记 §3 指出，部署期标签只来自验证结果，属于 semi-bandit 反馈。纠偏同样需要选择概率。

**可接受的变体 (c′)**：
- "核实哪条事实"仍由 EVSI 或 HEC 决定；
- LLM 只把"核实 f"翻译成对具体数据源的查询，例如查哪份 USN、哪个 CMDB 字段，再把结果规范化成观测；
- 这就是 (b) 的执行器，满足 C6。

**结论**：(c) 不用 LLM 做策略。(c′) 可以作为 (b) 的一部分，但不单列为贡献。

### 2.6 (d) 只作评估对照

**利**：
- 回答审稿人最可能问的"为什么不直接用 LLM"；
- 不触碰任何保证；
- 实现成本低。

**弊与要求**：
- 必须同信息量：基线拿到同样的 O（README）。
- 必须报告成本，并做同一模型的普通 agent 基线（§3.2）。
- 不能用 LLM 生成标签或作裁判：README 要求标签来自独立真值；*Chasing Shadows* 的 P2；TIFS 2026 的 LLM 裁判稳健性研究。

**设计**：
- d1 **LLM 端到端**：输入同样的观测，直接输出 execCode 集和攻击路径。报告 R0 违规率、良基违规率、目标召回与精确率、成本。
- d2 **LLM 写事实 + MulVAL 推导，无概率层、无 conformal**：最接近 2609.15523 的强基线。它说明"有了 MulVAL 还要概率层和覆盖保证"的必要性。

### 2.7 威胁与对策

- **提示注入**【推断】：C1 和 C2 把最坏影响限制在"U\L 的候选和打分"。但测试时被操纵的分数不再与校准分数可交换，覆盖可能失效。对策：
  - 证据落地检查；
  - 在公告文本里插入与任务无关的指令样文本，测输出变化率，作为稳健性测试；
  - 用 B 笔记 §4.2 第 5 条的越界检测，触发时把待验证层回退到整个 M(U)\M(L)。
- **版本漂移**：首选本地开源权重，固定提交哈希。API 模型只作对照，记录快照 ID 和访问日期。
- **泄漏**：
  - 按 CVE 发布日期相对模型训练截止分层；
  - NVD 掩码实验里，检索要屏蔽目标 CVE 自身的 NVD/CVE 记录及其镜像；
  - 用训练数据公开的模型（OLMo 2）做污染对照。
- **数据治理**【推断】：CMDB 和配置是敏感数据，发给外部 API 有治理问题。这也是首选本地开源权重模型的实际理由，可以写进论文的部署讨论。

## 3. 审稿接受度

### 3.1 2024–2026 年的接收情况

| 档次 | 例子 | 状态与出处 |
|---|---|---|
| 安全四大 / EuroS&P | PropertyGPT（NDSS 2025）；LLMxCPG（USENIX Security 2025）；OCR-APT（CCS 2025）；CTINexus（EuroS&P 2025）；方法学：*Chasing Shadows*（NDSS 2026） | 【已接收】，出处见 §1.2、§1.4、§3.2 |
| ML 主会 | IRIS（ICLR 2025）；LLMDFA（NeurIPS 2024）；KGGen（NeurIPS 2025）；Conformal Factuality（ICML 2024）；AutoElicit（ICML 2025，LLM 引出先验）；BED-LLM（ICLR 2026）；方法学：HAL（ICLR 2026）、ABC（NeurIPS 2025 D&B）、Yuan et al.（NeurIPS 2025） | 【已接收】；AutoElicit 见 [PMLR](https://proceedings.mlr.press/v267/capstick25a.html) |
| TDSC/TIFS | 在 OpenAlex 里以"large language model"检索 2025–2026 年：TDSC 190 条命中，TIFS 228 条命中（相关度检索，只能当量级参考）。与本题接近的例子：<br>• TDSC：*BELMA: Integrating Formal Verification and LLMs*（2026）、*LIVA: A Multi-Agent LLM-Assisted System for IoT Vulnerability Analysis*（2026）、*LLMGraph: … via LLM and GCN*（2025）、CRUcialG（2025）；<br>• TIFS：*AV-Agent*（2025）、*MalPacDetector*（2025）、*LLMBA*（2026）、*LLMs Cannot Reliably Judge (Yet?)*（2026）、*Robustness Over Time … Longitudinal Versions of LLMs*（2026） | 【已接收，只核实了标题和 DOI】：[BELMA](https://doi.org/10.1109/tdsc.2026.3725656)；[LIVA](https://doi.org/10.1109/tdsc.2026.3665343)；[LLMGraph](https://doi.org/10.1109/tdsc.2025.3596092)；[AV-Agent](https://doi.org/10.1109/tifs.2025.3597221)；[LLM-as-judge](https://doi.org/10.1109/tifs.2026.3737714)；[Robustness Over Time](https://doi.org/10.1109/tifs.2026.3672386)；[OpenAlex 检索](https://api.openalex.org/works?search=large%20language%20model&filter=primary_location.source.issn:1545-5971,publication_year:2025-2026) |
| TDSC/TIFS 上的攻击图（2024–2026） | *Large-Scale Intranet Security Assessment Based on Bayesian Attack Graphs Using System Audit Logs*（TDSC 2025）；MIRAGE（TDSC 2025）；*Auto-Sec*（TDSC 2025，攻击图上的元学习）；*Attack Path Discovery for ICS Based on Knowledge-Enhanced Attack Graphs and Causal-Aware RL*（TIFS 2026）。标题里都没有 LLM 或 MulVAL | 【已接收，只核实了标题和 DOI】：[TDSC 2025 贝叶斯攻击图](https://doi.org/10.1109/tdsc.2025.3642153)；[TIFS 2026](https://doi.org/10.1109/tifs.2026.3734734)。**第一篇"用审计日志做贝叶斯攻击图评估"与 A 很近，A 的相关工作必须读全文并区分** |
| 中档期刊 / workshop / 预印本 | 2609.15523（ESORICS workshop，自述）；ThreatCompute（CCSW）；CrystalBall（ICDCS poster）；AttacKG+（C&S）；Mezzi et al.（ARES）；GARAGE、Ranked by the Matcher（预印本） | 见 §1.1、§1.2 |
| AAAI 主会 | 本轮没找到 2025–2026 年 AAAI 主会的"LLM + 攻击图 / 安全知识图谱"论文 | 【未核实，检索有限】 |

接收模式【推断】：
- 顶会接收的 LLM 安全论文，几乎都把 LLM 放在"规约、落地或解释"的位置，由可核查的组件兜底。
- "LLM 直接生成攻击图或知识图谱"停在中档。
- A 如果用 LLM，只有放在 (b) 的位置，才和顶会接收模式一致。

### 3.2 方法学批评对这类论文的要求

| 来源 | 要求 | 对 A 的具体含义 |
|---|---|---|
| Kapoor et al., *AI Agents That Matter*，TMLR 2025【已接收】（[MLAnthology](https://mlanthology.org/tmlr/2025/kapoor2025tmlr-ai/)；[arXiv 2407.01502](https://arxiv.org/abs/2407.01502)） | 精度和成本联合优化；只看精度会造出"不必要地复杂又昂贵"的 agent；留出集不足会过拟合；可复现性普遍缺失 | 报告精度—成本帕累托图；留出合成族；E3 必须和 E2 同成本比较 |
| Kapoor et al., *Holistic Agent Leaderboard*，ICLR 2026【已接收】（[ICLR](https://proceedings.iclr.cc/paper_files/paper/2026/hash/a0928f924a344aaebbb7f6cd8d56e34c-Abstract-Conference.html)） | 9 个模型、9 个基准、21,730 次 rollout，约 $40,000；日志分析发现 agent 会去 HuggingFace 上搜基准答案，而不是解题 | 工具白名单（C5）；保存并抽查全部调用日志 |
| Zhu et al., *Establishing Best Practices in Building Rigorous Agentic Benchmarks*（ABC），NeurIPS 2025 D&B【已接收】（[NeurIPS](https://proceedings.neurips.cc/paper_files/paper/2025/hash/f316275b44ee2de533102913828a8107-Abstract-Datasets_and_Benchmarks_Track.html)） | 任务设置和奖励缺陷可把分数相对扭曲到 100%；审查的 10 个基准里 7 个有结果有效性问题，7 个有任务有效性问题，全部存在报告不足 | 金标准的任务有效性（能否被捷径得分）和结果有效性（精确匹配规则）要写清 |
| Evertz et al., *Chasing Shadows: Pitfalls in LLM Security Research*，arXiv 注释称将在 NDSS 2026 发表【已接收，按 arXiv 注释】（[arXiv 2512.09549](https://arxiv.org/abs/2512.09549)；[llmpitfalls.org](https://llmpitfalls.org)） | 评估 2023–2024 年安全和软件工程顶会的 72 篇 LLM 论文：每篇至少一个陷阱，只有 15.7% 的陷阱被明确讨论。九个陷阱里与 A 直接相关的：<br>• P2 LLM 标签未验证；<br>• P3 数据泄漏；<br>• P6 上下文截断；<br>• P7 提示敏感；<br>• P8 以少数模型代表一类模型；<br>• P9 模型标识不清 | P2：金标准不用 LLM 生成。P3：按训练截止分层，加完成式探针。P6：报告截断率。P7：3 种改写提示。P8：至少两个模型家族。P9：写明模型 ID、提交哈希、访问日期，并说明哪些部分不可复现 |
| Dhakal et al., *Baselines Before Architecture*，arXiv 2607.13085【预印本】 | 同时换框架和底座模型的论文无法把收益归因于架构，应先报告"同模型的普通 agent 基线" | E2（单次调用）与 E3（agent）用同一模型、同一预算 |
| Sallou et al., *Breaking the Silence*，ICSE-NIER 2024【已接收】（[arXiv 2312.08055](https://arxiv.org/abs/2312.08055)） | 闭源模型、训练数据泄漏、结论随时间的可复现性 | 主结果用开源权重模型 |
| Arp et al., *Dos and Don'ts of Machine Learning in Computer Security*，USENIX Security 2022【已接收】（[USENIX](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)） | 抽样偏差、数据窥探、不恰当的基线、只在实验室里评估 | 与 README 的"跨数据源划分、同信息量基线"一致 |
| USENIX Security '26 / '27 投稿要求【官方文档】（[Sec '26 CfA](https://www.usenix.org/node/315295)；[Sec '27 CfP](https://www.usenix.org/node/321195)） | '26：工件可用性是接收条件，第一阶段工件评估对所有接收论文强制；'27：必须有 Open Science 附录 | A 投期刊不受约束，但闭源 API 结果天然难以满足这类要求；按这个标准准备工件，期刊审稿也会更顺 |
| Hakim & Song（§1.2）【预印本】 | 评测协议决定排名 | 固定 MulVAL 原子的规范化与精确匹配规则，报告敏感性 |

### 3.3 对论文 A 是加分还是减分

| 方案 | TDSC/TIFS | AAAI-28（有条件） | 理由【推断】 |
|---|---|---|---|
| 不用 LLM（当前方案） | 基准 | 基准 | — |
| 加 (d) 两条 LLM 基线 | 小幅加分 | 小幅加分 | 回应"为什么不直接用 LLM"；成本低；不触碰保证 |
| 加 (b) 最小版 E-ext（保证与抽取器无关） | 小幅加分，条件：<br>① 各组覆盖都成立；<br>② 至少一个 LLM 组在报告的成本下缩小 \|V\| 或改善决策量，且场景级 bootstrap 下界 > 0 | 中性 | 回应"现实里事实从哪来"和"LLM 时代的必要性"；接收模式与 IRIS、LLMxCPG 一致 |
| 把完整 agent 作为主贡献之一 | 减分 | 减分 | 贡献分散；新增成本、复现、泄漏、同模型基线等审查面；A 的数据集里没有天然的非结构化防守方数据，要新造金标准，挤占 Stage 0 和决策层的时间 |
| 加 (c) LLM 采集策略 | 减分 | 减分 | 替换掉 A 自己带近似保证的 EVSI/HEC，并让在线校正失去倾向分数 |
| (a) 取代生成 | 强减分 | 强减分 | 与论文核心论点冲突 |

**AAAI-28**：按 README，投 AAAI 的条件是 2027-06 底前稳健修复集有形式化结果，且跨数据源结果过检查点。LLM 不帮助达成任何一条。如果投 AAAI，E-ext 放附录或删去。

## 4. 如果用：最小可信实验设计（E-ext）

### 4.1 研究问题与假设

- **H1 有效性与抽取器无关**：每个对照组的经验覆盖都 ≥ 1−α（在有限样本容差内），CRC 的实际 FNR ≤ α。
- **H2 效率随抽取质量提高**：抽取越好，|V| / |M(U)\M(L)| 越小，稳健修复集 Jaccard 越高，漏切率越低。E3 相对 E2 的增益要在帕累托图上占优。
- **H3 契约有效**：所有 LLM 组的 L 违例率等于 E0（C1 下应为 0 增量）；E2 和 E3 的 U 漏包率低于 E1。
- **H4 稳健性**：按"训练截止前/后"分层、做提示改写和注入式扰动之后，H1 仍然成立，事实级 F1 的下降幅度要报告。

### 4.2 数据与金标准

| 编号 | 数据 | 金标准 | 能检验 | 注意 |
|---|---|---|---|---|
| G1 | NVD 掩码集：选 NVD 分析员已给出 CPE 配置的 CVE，掩去 CPE、CVSS、CWE，只给描述和公告文本快照 | NVD 的 CPE 和版本区间。另取约 200 条/层做双人标注，得到 (range, impact)，报告 Cohen's κ | 事实级 P/R（vulExists 候选、vulProperty） | NVD 本身有错（VERCATION 找出 202 处错误），所以人工裁决子集是主结果；检索屏蔽目标 CVE 的 NVD/CVE 记录及镜像；按发布日期相对训练截止分层。估计精确率 ±5%（95%）每层约需 385 条，±7% 约需 196 条。可用 PPI（Angelopoulos et al., *Science* 2023【已接收】，[arXiv 2301.09633](https://arxiv.org/abs/2301.09633)）结合少量金标准和大量 LLM 预测估计总体精确率 |
| G2 | AIT 待审集：本地 1,708 行 / 254 个 CVE，加上一部分"未编码"行 | 能由 Ubuntu OVAL/USN 确定判定的，用确定性结果；其余人工裁决 | 发行版回移类多源核对（E3 的主场） | 测的是"包适用性"，不是 AIT 的 F\*，因为 AIT 漏洞真值是合成的 |
| G3 | 合成族的异构证据渲染：由合成网络的 F\* 用模板渲染出 CMDB 导出（别名、版本格式变体、缺字段、矛盾条目）、公告文本和配置注释，噪声按 B 笔记 §2.1 的缺失机制控制 | F\*，按构造精确 | 端到端的 H1、H2：覆盖、\|V\|、决策量。单元可交换，是唯一能检验保证的数据 | 用模板渲染，不用 LLM 生成，避免 P4 和 P5；可另做一组 LLM 改写的文本作稳健性检查 |

CybORG 没有非结构化防守方数据，不进 E-ext。

### 4.3 对照组（同输入；所有 LLM 组都过同一个接口契约）

| 组 | 内容 |
|---|---|
| E0 无抽取 | 只用确定性的 L/U，忽略非结构化源（B 笔记现方案） |
| E1 规则式 | 项目已有的 `effects()` 正则 + OVAL/USN 匹配 + cpe-guesser 关键词转 CPE + Batfish 解析配置 |
| E2 单次 LLM 抽取 | 每个条目调用一次，JSON schema 约束解码，无工具 |
| E3 agent | 与 E2 同一模型。工具只有四个：冻结语料快照的检索、确定性版本比较、schema/类型校验、资产清单查询。最多 6 步，同一 token 预算上限 |
| E4 换模型 | 用另一家族的开源权重模型重跑 E2 和 E3，检验 P8；可选加一个 API 模型，记录快照 ID 和访问日期，只放附录 |
| E5 oracle 抽取 | 直接给金标准事实，作为 \|V\| 和决策量的上界，量化"抽取质量还剩多少空间" |

LLM 输出全部按 b1 或 b2 接入，即作为特征或新增候选，再进入同一个事实模型、MulVAL 和 conformal 流程。

### 4.4 指标

| 层面 | 指标 |
|---|---|
| 事实级 | 分谓词 P/R/F1（规范化后精确匹配）；按数据源类型、训练截止前后分层；LLM 新增候选的命中率；L 违例率；U 漏包率 |
| 保证 | 名义减经验覆盖；CRC 实际 FNR 对比 α；按缺失模式和分层（Mondrian）的条件覆盖；越界回退触发率 |
| 效率与决策 | \|V\|、\|V\| / 包络宽度；稳健 choke point recall@k；修复集 Jaccard；真值漏切率 |
| 成本与延迟 | 每条和每张网络的输入/输出 token；API 费用或 GPU 小时；p50/p95 延迟；增量更新延迟和缓存命中率 |
| 运行间一致性 | 5 次重复运行：原子集完全相同的比例、Fleiss κ、pass^k（k 次全对的比例；Yao et al., τ-bench，[arXiv 2406.12045](https://arxiv.org/abs/2406.12045)【预印本，会议归属未核实】）；覆盖和 \|V\| 的运行间方差 |
| 稳健性 | 3 种提示改写下的 F1 变化；注入式扰动下的输出变化率；上下文截断率 |

统计：场景级或网络快照级 bootstrap；各组之间做配对比较；E3 对 E2 的结论以帕累托图为准。

### 4.5 可复现性协议

1. **模型**：
   - 主结果用本地开源权重模型，记录 HF 仓库和提交哈希、dtype、GPU 型号和数量。
   - vLLM 固定版本，开 `VLLM_BATCH_INVARIANT=1`（beta），temperature=0，固定 seed。
   - 批不变模式在所用硬件上不可用时，逐条单独调用，并评估 LayerCast 式 FP32 计算（Yuan et al.）。
2. **内容寻址缓存**：
   - 键为 (模型 ID, 权重哈希, 提示模板哈希, schema 哈希, 解码参数, 输入证据 sha256)，值为原始输出，存 SQLite。项目已有 `cns.sqlite` 和 sha256 证据习惯。
   - 校准和全部表格都从缓存生成，并随工件发布缓存，审稿人不调用模型也能重现所有数字。
   - LILAC 的缓存思路在这里同时服务成本和复现。
3. **语料快照**：
   - 公告、USN、OVAL、NVD JSON 冻结成快照，附 sha256 清单；
   - 每个单元只能检索不晚于其时间点的版本（C5）；
   - G1 屏蔽目标记录。
4. **版本变更规则**：模型、提示、schema、工具任何一项变化都视为新的打分函数，必须重新校准，并在论文里报告每次重校准。
5. **泄漏探针**：
   - 按训练截止分层；
   - 对 G1 做完成式记忆探针（给 CVE 号，看能否背出 CPE）；
   - 用训练数据公开的 OLMo 2 做污染对照。
6. **报告**：按 USENIX 的 Open Science 附录格式写工件说明；提示、schema、调用日志全部公开；明确列出不可复现的部分（P9）。

### 4.6 工具与许可证

| 用途 | 工具 | 许可证 | 备注 |
|---|---|---|---|
| 推理服务 | vLLM | Apache-2.0（[GitHub](https://github.com/vllm-project/vllm)）【已核实】 | 结构化输出后端为 xgrammar 和 guidance（llguidance）；lm-format-enforcer 从 v0.33.0 起弃用；输出类型支持 choice、regex、JSON schema、EBNF 文法（[文档](https://docs.vllm.ai/en/latest/features/structured_outputs.html)）【官方文档】 |
| 推理服务 | SGLang | Apache-2.0（[GitHub](https://github.com/sgl-project/sglang)）【已核实】 | 可用 `--grammar-backend llguidance` |
| 约束解码 | XGrammar | Apache-2.0（[GitHub](https://github.com/mlc-ai/xgrammar)）【已核实】 | vLLM、SGLang、TensorRT-LLM、MLC-LLM 的默认后端 |
| 约束解码 | llguidance | MIT（[GitHub](https://github.com/guidance-ai/llguidance)）【已核实】 | 支持 JSON Schema 的大部分子集、regex、Lark 式 CFG；已集成到 vLLM、SGLang、llama.cpp |
| 约束解码 | Outlines | Apache-2.0（[GitHub](https://github.com/dottxt-ai/outlines)）【已核实】 | 支持 JSON/Pydantic、regex、CFG；可接 vLLM、transformers、llama.cpp |
| 校验与重试 | Instructor | MIT（[GitHub](https://github.com/567-labs/instructor)）【已核实】 | 基于 Pydantic 的类型校验 |
| 选择约束解码框架的依据 | JSONSchemaBench | 代码许可证【未核实】 | 约 1 万个真实 schema，对比 6 个框架：框架间 schema 覆盖相差约 2 倍，约束解码最多带来 4% 的下游提升（[arXiv 2501.10868](https://arxiv.org/abs/2501.10868)【预印本】） |
| 开源权重模型 | Qwen3（例如 Qwen3-8B） | Apache-2.0（[HF](https://huggingface.co/Qwen/Qwen3-8B)）【已核实】 | 有 thinking 开关，抽取任务建议关闭；原生上下文 32K |
| 开源权重模型 | gpt-oss-20b | Apache-2.0（[HF](https://huggingface.co/openai/gpt-oss-20b)）【已核实】 | 16 GB 内存可运行；支持结构化输出；vLLM 批不变模式已验证 GPT-OSS 家族 |
| 开源权重模型 | Mistral-Small-3.2-24B-Instruct-2506 | Apache-2.0（[HF](https://huggingface.co/mistralai/Mistral-Small-3.2-24B-Instruct-2506)）【已核实】 | 用作 E4 的第二家族 |
| 开源权重模型 | OLMo-2-1124-13B-Instruct | Apache-2.0；部分后训练数据受 Gemma 条款约束（[HF](https://huggingface.co/allenai/OLMo-2-1124-13B-Instruct)）【已核实】 | 训练数据（Dolma）公开，可做泄漏对照 |
| 安全领域模型 | Foundation-Sec-8B（Cisco） | 页面标 Apache-2.0（[HF](https://huggingface.co/fdtn-ai/Foundation-Sec-8B)）【已核实】；基于 Llama-3.1-8B 继续预训练，上游许可是否传递【未核实】 | 页面只列 base 模型；可作"领域继续预训练是否有用"的消融 |
| 其他开源权重 | Llama 3.x、Gemma 3 | 自定义许可（Llama Community License、Gemma Terms of Use），不是 OSI 许可，有附加条款【本轮未核实】 | 不作主模型 |
| 确定性基线 | cpe-guesser（CIRCL） | BSD-2-Clause（[GitHub](https://github.com/cve-search/cpe-guesser)）【已核实】 | 关键词转 CPE |
| 确定性基线 | Batfish | Apache-2.0（[GitHub](https://github.com/batfish/batfish)）【已核实】 | 支持主机 iptables |
| 确定性基线 | 项目内 `effects()`、OVAL/USN 匹配 | 本地代码 | `/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data_preprocessing/vulnerabilities.py` |
| 风险控制 | MAPIE | BSD-3-Clause（[GitHub](https://github.com/scikit-learn-contrib/MAPIE)）【已核实】 | CRC、RCPS、LTT；与 B 笔记一致 |
| 版本比较 | 按 dpkg 或 semver 语义的现成实现 | 许可证【未核实】 | 只用代码比较，不让 LLM 比较 |

agent 循环建议自写，约 200 行，工具白名单固定，不引入大型 agent 框架。这样依赖面小，日志格式可控，也便于审查 C5【推断】。

### 4.7 工作量与排期【推断】

- **最小版**：G2 加 G3，E0–E3 和 E5，一个主模型。在 Stage 0 事实层和合成族生成器就绪的前提下，约 3–4 周。G1 的人工标注另需约 1–2 周。
- **排期**：不进 Stage 0（2026-11 至 2027-02），也不挤 A 检查点（2027-04-30）前的决策层工作。检查点通过后再做，或者留到期刊返修时补。
- **纳入 A 的判据**：H1 对所有组成立，且 E2 或 E3 相对 E1 在 |V| 或决策量上的场景级 bootstrap 改进下界 > 0。否则只保留一段文字："保证与抽取器无关，E1 对比 E5 的差距说明抽取质量决定 |V|"。

## 5. 结论

1. **不用 agent 完成生成部分。** 生成由"事实层概率模型 + MulVAL 推导 + conformal"承担，这是 A 可靠性论证的根基。端到端 agent (a) 与它冲突，只当基线。
2. **只在 (b) 层用 LLM，而且是窄用。**
   - 形态是单调安全接口下的证据规范化器：只打分（b1）、只扩 U（b2），不写 L、不删 U（禁 b3）；
   - 默认单次调用加约束解码，多步工具循环只用于多源核对，且要在同模型同预算下证明值得；
   - 这样 R0、R1、R2 原样成立，R3 和 R5 在 C3–C5 下成立。
3. **(c) 不用 LLM 做策略。** 信息价值继续由 A 自己的 EVSI 和 HEC 计算；LLM 至多把"核实 f"翻译成具体查询（c′）。
4. **(d) 推荐加。** 两条 LLM 基线（端到端；LLM 写事实 + MulVAL），不作标签来源。
5. **放置。**
   - 论文 A：(d) 两条基线，加最小版 E-ext（G2 + G3），定位为"保证与抽取器无关"的一组实验，不写进标题和主贡献，2027-04-30 检查点通过后再做。
   - 拆出的单独工作 C：完整的"异构防守方数据 → MulVAL 事实"规范化，包括 NVD 掩码基准 G1、多模型、多源核对 agent 和成本分析。动机是 NVD 2026-04 起的 Not Scheduled 缺口。可投安全会议或 TDSC，也可以先投 workshop【推断，截稿日未核实】。它和 A 共用 Stage 0 事实层，A 的保证层是它的卖点。
6. **AAAI-28**：不加 agent。E-ext 放附录或不放。

## 6. 未核实与风险

- "单调安全接口下 R3 成立"是按 conformal 的一般有效性条件推出的，需要在文中写成命题并证明，尤其是随机化打分和批次效应两点。
- TDSC/TIFS 的 LLM 论文只核实了标题和 DOI，没读摘要和全文。OpenAlex 的命中数是相关度检索，不等于 LLM 论文的数量。
- 以下几点没有核实：PropertyGPT 的 80% 召回（二手摘要）；VulnScopper 的 60% Hits@10（检索摘要）；τ-bench 的会议归属；JSONSchemaBench、版本比较库、Llama 与 Gemma 的许可证细节；Foundation-Sec-8B 的上游许可是否传递。
- NIST 关于 AI 与 NVD 的 RFI 只见二手报道；Federal Register 页面有人机验证，没有绕过。Not Scheduled 的条目数各来源不一致。
- 规模和成本估计是推断，没有实测。
- *Large-Scale Intranet Security Assessment Based on Bayesian Attack Graphs Using System Audit Logs*（TDSC 2025）与 A 很近，本轮只核实了标题，需要单独读全文，确认与 A 的差异。
- 本轮没有逐条排查 AAAI-25/26 的接收列表，"AAAI 主会没有 LLM + 攻击图论文"可能有遗漏。
