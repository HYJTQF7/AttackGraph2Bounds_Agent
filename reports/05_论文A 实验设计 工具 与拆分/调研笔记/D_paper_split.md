# 调研笔记：论文 A 的拆分方案、投稿政策与排期

> 日期：2026-11-14。范围：论文 A 放进需求 1（修复优先级）、需求 4（跨拓扑泛化、只用防守方可得观测）、需求 7（数据不全不准下的估计）后，如果一篇装不下，怎样拆成"1+1"或更多篇；各出版方关于重复投稿、先前发表、会议扩展为期刊的规定；同类研究线的拆分先例；2027 年截稿日与每种拆法的排期。需求 2、3 只说明以后接在哪里。
> 只涉及出版规划、研究设计与政策。检索中没有向任何外部服务提供邮箱或个人信息；DBLP 的 API 返回人机验证页（Anubis），没有绕过，改用出版方页面和其他书目来源。没有使用 OpenReview。
> 标注：
> - 【官方】出版方、会议或机构的官方页面（含出版方的论文页）；
> - 【书目】由 DBLP 记录页、arXiv 的 journal-ref、机构仓库或作者主页确认，没有打开出版方页面；
> - 【推测】按往年惯例推算的日期；
> - 【推断】本笔记自己的分析判断；
> - 【未核实】只见二手来源，或没读到原页。
>
> 与同目录笔记的关系：`B_reliable_generation.md`（下称 B 笔记）提供生成部分的分层可靠性、conformal 覆盖、缺失机制和泛化阶梯（需求 4、7）；`A_decision_layer.md`（下称 A 笔记）提供决策层的命题 1–4、复杂度二分、SAA/CVaR 和实验 E1–E6（需求 1、2）。本笔记只回答"这些内容怎样分到几篇论文里"。

## 0. BLUF

1. **"装不下"只在 AAAI 路线上发生。**
   - AAAI-27 正文只有 7 页（第 8–9 页只能放参考文献）【官方】。
   - TDSC 常规论文 12 页，付超页费可到 18 页，补充材料不限页数【官方】。
   - 所以走默认的 TDSC/TIFS 路线时，方法、决策和需求 4、7 可以合成一篇；需要拆分的主要是两类东西：AAAI 7 页放不下的部分，以及 Stage 0 的共享基础设施。【推断】

2. **三种拆法**（§2）：
   - Ⅰ：方法论文 + 决策论文。两篇独立贡献，切香肠风险中等。
   - Ⅱ：合一主文 + 基准配套。贡献类型不同，切香肠风险低，而且基准可以同时服务论文 B。
   - Ⅲ：会议主文 + 期刊扩展。不算两项独立贡献，政策上最安全。

3. **政策上的硬约束**（§3）：
   - AAAI 不收截稿时仍在别处审稿的论文。所以 A 在 AAAI-28 出结果前不能投 TDSC/TIFS。
   - AAAI 和 NeurIPS 都写明：同一批作者同期的两篇论文，如果"发表一篇会让另一篇不够新"，可以一并拒掉。NeurIPS 还点名禁止 thin slicing。
   - 期刊扩展版要说明并引用会议版：
     - IEEE CS 要求说明"实质性新贡献"；
     - TDSC 一则特刊征稿写的是约 30% 新材料，并且说明只扩充动机、相关工作或增量实验不够；
     - ACM 的一般准则是至少 25% 新材料；
     - IEEE SPS（TIFS 所属学会）的页面只明确允许"6 页以内"的会议论文作为期刊版基础。AAAI 正文 7 页，投 TIFS 扩展版前要先问主编。
   - 预印本在 IEEE、ACM、USENIX、AAAI、NeurIPS、DSN 都不算先前发表。DSN 要求预印本换一个标题。

4. **先例**（§4）：成功的拆分都是"一问一篇"，共享的是引擎、平台或数据。
   - MulVAL 线：USENIX Security 2005 → CCS 2006 → JSAC 2009 → ACSAC 2011 → JCS 2013。
   - Hammar & Stadler 线：CNSM 2021 → TNSM 2022 是会议到期刊的扩展；DSN 2024 与 GameSec 2024 分别用控制和博弈两种框架写入侵容忍。
   - 2002 年 Sheyner 等（S&P）与 Jha 等（CSFW）同年分投"生成"与"形式化分析"，是方案 Ⅰ 的先例。按作者技术报告的说法，两篇共享材料。
   - 会议到期刊的扩展：k-zero-day 从 ESORICS 2010 扩展到 TDSC 2014，DeepProbLog 从 NeurIPS 2018 扩展到 AIJ 2021，都是方案 Ⅲ 的先例。
   - AIT 测试床与数据集分别发在 QRS 2020、IEEE Trans. Reliability 2021 和 TDSC，是方案 Ⅱ 在安全期刊上的先例。

5. **推荐**（§6）：以方案 Ⅱ 为主，主文走 AAAI 时接方案 Ⅲ。
   - **主文 A**（方法 + 决策，需求 1、4、7）：2027-06 底过 AAAI 门槛就投 AAAI-28（约 2027-07 下旬至 08 初【推测】）；不过门槛就在 2027-07 至 08 投 TDSC/TIFS。
   - **配套 A-Bench**（Stage 0 共享事实层的评测基准，A 和 B 共用）：投 NeurIPS 2027 E&D Track（约 2027-05 上中旬【推测】）。备选 ACSAC 2027（约 2027-05 下旬【推测】），或作为 TDSC 数据集论文。
   - **需求 2**：A 在 AAAI-28 被接收时，作为 TDSC/TIFS 期刊扩展版的主要新增内容（2028 上半年）；A 直接投期刊时，单独成文，投 USENIX Security 2028 第二轮（约 2028-01 下旬【推测】）或 DSN 2028（约 2027-12 初【推测】）。
   - **需求 3**：主要放在论文 B。A 线以后可以把决策层扩展成"攻击者对修复做最优反应"的 Stackelberg 修复。
   - **方案 Ⅰ 只在 2027-06 底满足 §6.3 的触发条件时启用。**

## 1. 先决条件：内容清单与版面

### 1.1 要装进去的内容

| 模块 | 内容 | 对应需求 | 主要出处 |
|---|---|---|---|
| M 估计方法 | 事实层概率学习 + MulVAL 推导 + 单调包络 M(L) ⊆ M(F\*) ⊆ M(U)；"已证明 / 待验证"两层；位向量传播 | 7 | B 笔记 §1.1–1.2 |
| G 保证 | CRC/LTT 的待验证层覆盖；四个命题（覆盖穿透、区间最紧、有效性与推理精度无关、决策穿透） | 7、1 | B 笔记 §1.3 |
| X 泛化 | 四级阶梯（同族 → 留出合成族 → 跨源真实 → 仿真真值动态）；鲁棒 conformal；越界回退 | 4 | B 笔记 §4 |
| Q 缺失机制 | hacl 是 SAR 型 PU，服务是双通道观测，漏洞是 NVD Not Scheduled 造成的 MNAR，账户受 EDR 缺口影响；覆盖按缺失模式分层报告 | 7 | B 笔记 §2 |
| D 决策理论 | 命题 1–3（代价与残余包络；L 认证必修项、U 认证 choke point；鲁棒最优 = OPT(U)）；命题 4（动作粒度决定复杂度：单事实 → 最小割，成组 → label cut NP-hard，FPT 参数 k = 规则 0 的 AND 节点数） | 1 | A 笔记 §1.2 |
| S 随机修复 | SAA、机会约束、CVaR；EVPI、VSS | 1 | A 笔记 §1.3 |
| E 实验 | E1 稳健修复（主实验）、E2 复杂度与规模、E3 信息价值、E6 消融 | 1（E3 兼 2） | A 笔记 §3 |
| I 基础设施 | 合成多族生成器（含 F\*）；CybORG → MulVAL 事实桥接与封装层审计；三种真实缺失机制的遮盖器；跨数据源划分协议；同信息量基线；决策指标与统计脚手架；数据卡（含"AIT 漏洞真值是合成抽样"） | 4、7，并服务需求 5 | README 路线图 Stage 0 |
| 以后再做 | E4 检测覆盖（blind() 影子规则、传感器放置）、E5 修复确认延迟、验证闭环与在线重校准 | 2 | A 笔记 §2.3–2.4、§3.4–3.5；B 笔记 §3 |
| 以后再做 | 自适应对手 | 3 | 论文 B |

### 1.2 版面（决定"装不下"发生在哪）

| 会刊 | 正文上限 | 出处 |
|---|---|---|
| AAAI-27 | 正文 7 页；PDF 最多 9 页，第 8–9 页只能放参考文献；伦理声明计入 7 页 | 【官方】AAAI-27 Submission Instructions, 2026, https://aaai.org/conference/aaai/aaai-27/submission-instructions/ |
| IEEE TDSC | 常规论文 12 页，付 MOPC（超页费）可到 18 页，含参考文献和作者简介；补充材料不限页数；短文 8 页 | 【官方】TDSC Author Information, https://www.computer.org/csdl/journal/tq/write-for-us/15068（浏览器渲染后读取） |
| IEEE SPS 期刊（含 TIFS） | 常规论文初投 ≤ 13 页、修改稿 ≤ 16 页（双栏 10 号字） | 【官方】IEEE SPS Information for Authors, https://signalprocessingsociety.org/publications-resources/information-authors（SPS 通用页，TIFS 是否另有规定【未核实】） |
| DSN 2027 | Regular 11 页（不含参考文献）；Practical Experience 和 Tool 7 页 | 【官方】DSN 2027 Research Track CFP, https://dsn2027-berlin.github.io/call-for-contributions/ |
| ESORICS 2026 | LNCS 16 页（不含参考文献和附录），总计 ≤ 20 页 | 【官方】https://sites.google.com/di.uniroma1.it/esorics2026/call-for/papers |
| RAID 2026 | LNCS 正文 20 页（不含参考文献） | 【官方】https://raid2026.org/call.html |

**推断**：
- TDSC 18 页加补充材料，能装下 M+G+X+Q+D+S+E 的主体。
- AAAI 7 页只能装"一个清晰的组合问题 + 主定理 + 一组主实验"，M、X、Q 只能压缩成一节。
- 所以 AAAI 路线必须二选一：拆成两篇（方案 Ⅰ），或者把完整版留给期刊扩展（方案 Ⅲ）。

## 2. 三种拆法

### 2.1 方案 Ⅰ：方法论文（A1）+ 决策论文（A2）

**A1 部分观测下带保证的攻击图状态估计**
- 核心贡献：M + G + X + Q。即事实层学习加 MulVAL 推导的两层输出、待验证层的 CRC/LTT 覆盖保证、真实缺失机制、四级泛化阶梯与越界回退、同信息量对照。
- 下游决策只作为效用证据：用标准求解器（MAP 或 M(Ŝ) 上的最小割、单点 choke 排序）报告 choke point recall@k 和"与最近最优解的 Jaccard"，不把修复算法当贡献。
- 会刊：TDSC/TIFS，或 USENIX Security 2028 第一轮。

**A2 包络不确定性下的稳健修复**
- 核心贡献：D + S + E1/E2/E3。即命题 1–4、复杂度二分与 FPT、SAA/机会约束/CVaR、EVPI/VSS，以及决策穿透（事实层覆盖 → 漏切 ≤ α，用 LTT 控制）。
- **必须写成对后验来源不可知**：输入是任意包络 [L, U] 加任意后验采样器。实验至少用四种来源：A1 学到的后验、ProbLog 手设先验、扫描器式 L/U、合成后验。
- 会刊：AAAI-28，与"AI 主会接收攻击图论文的方式"一致（Guo 等 AAAI 2022/2023、Durkota 等 IJCAI 2015，见 §4）。

**彼此依赖**
- A2 的实验用 A1 的后验作为其中一个实例；A1 的下游评估不依赖 A2 的算法。
- 两篇共用 Stage 0 数据、记号和 MulVAL 背景。

**能否独立被接收**【推断】
- A1：能。前提是过 A 检查点的跨数据源判据，并且覆盖保证在留出合成族上成立（B 笔记 §6 建议的两条新增判据）。
- A2：只有形式化结果站得住才能。至少要有命题 4 的严格证明，以及在成组动作上可扩展的算法；而且主结论不能依赖"后验来自 A1"。

**会不会被看成切香肠**【推断】：中等风险。
- 风险来源：
  - 如果 A2 的主实验就是 A1 的 E1 换个写法，审稿人会认为是同一项研究拆成两半。
  - AAAI 写明会把同作者的同期投稿放在一起评估新颖性，"发表一篇会让另一篇不够新"即可直接拒（§3.4）。
  - USENIX 要求说明与同期投稿的重叠，否则构成拒稿理由（§3.3）。
- 降险做法：
  - A1 的标题、摘要和贡献列表里不出现"修复算法"；
  - A2 的贡献列表里不出现"学习模型"；
  - 两篇互相匿名引用，并按各会刊要求向主编或程序委员会主席披露；
  - 文字复用压到最低（SPS 把"语言或技术贡献大量重叠的两篇稿件"列为自我抄袭，§3.1）。

### 2.2 方案 Ⅱ：合一主文（A）+ 基准配套（A-Bench）

**A 主文**
- 核心贡献：M + G + D 的核心（命题 1–3、复杂度二分的陈述与证明梗概）+ S + 精简的 X 与 Q + E1–E3。
- 投 TDSC/TIFS 时这些都能放进正文；投 AAAI 时要压成"决策为中心"的 7 页，完整的 X、Q 交给期刊扩展（与方案 Ⅲ 衔接）。

**A-Bench：部分观测下攻击图状态估计的评测基准**
- 基础设施（模块 I）：
  - 合成多族生成器，按构造给出 F\*；
  - CybORG CAGE 2/4 的真值状态到 MulVAL 事实的桥接，以及封装层审计；
  - AIT、CAM-LDS 的数据卡，写明 AIT 漏洞层是 Bernoulli(0.1) 合成抽样（README 跨轮修正）；
  - 三种真实缺失机制的遮盖器；
  - 预注册的跨数据源划分协议；
  - 同信息量基线组；
  - 决策层指标和统计脚手架。
- **必须带评估性结论，不能只发布数据。** NeurIPS E&D 的审稿指南写明"datasets should not be treated merely as endpoints"【官方】。可以给出的结论【推断】：
  1. 随机遮盖与真实缺失机制下，方法排名是否翻转；
  2. AIT 留一场景与跨源测试的差距；
  3. 节点、边 F1 与决策指标不一致的程度；
  4. 两项泄漏审计：AIT 漏洞真值是合成的，CAGE 4 的"忙碌"标志未在文档中暴露。
- 会刊：
  - 首选 NeurIPS 2027 E&D Track。2026 届的范围明确包括 new datasets、data generators、RL environments 和 reproductions and audits of prior evaluations，并写明 "Submissions need not introduce a new model or outperform prior work"【官方】。
  - 备选：
    - ACSAC 2027。ACSAC 2026 CFP 没有专门的数据集类别【官方】，基准要按常规论文写。
    - TDSC 数据集论文，有 AIT-LDS v2 的先例（§4）。
    - RAID 2026 CFP "particularly encourage" 公开工具和数据集【官方】，但 2027 届截稿约在 04 月中旬【推测】，早于 A 检查点，不适合。
  - CSET 2027 也可以，但它是有 IEEE CS 论文集的存档 workshop，发表后会成为先前发表【官方，CSET'26 页面经检索摘要】。

**彼此依赖**
- A 用 A-Bench 的协议和数据，A-Bench 不包含 A 的方法。
- 论文 B 也用 A-Bench：G_D 只读遥测、封装层审计（README 论文 B 部分）。
- 先投 A-Bench，A 和 B 都可以匿名引用它。

**能否独立被接收**【推断】
- A-Bench：能，前提是有上面的评估性结论。风险在于 NeurIPS 社区可能认为它太偏安全领域。安全基准进 NeurIPS 数据集 track 有先例（NYU CTF Bench，NeurIPS 2024 D&B【官方】），但那是进攻向基准，属于本项目"不做清单"的类型，只能证明 track 接受安全数据，不能当作模仿对象。
- A：能，与单篇方案相同。

**会不会被看成切香肠**【推断】：低风险。
- 理由：贡献类型不同（方法与理论 vs 评测协议与数据）；E&D 本来就面向"不提出新模型"的工作。
- 要避免的情形：A-Bench 里放进 A 的方法作为"参考方法"并报告其优势。那样 A 的主实验会被 A-Bench 提前发表，A 就变成增量。
- AAAI 和 NeurIPS 的同期投稿规则只针对"不构成独立贡献"的论文，见 §3.4、§3.5。

### 2.3 方案 Ⅲ：会议主文（AAAI-28）+ 期刊扩展（TDSC/TIFS）

**AAAI-28 版**
- 以决策为中心：D + S 的主定理、G 的覆盖与决策穿透、压缩的 M，以及一组跨源结果（E1、E2）。

**期刊版**
- 在 AAAI 版之外加入：
  - 完整的 X（四级阶梯、鲁棒 conformal、越界回退）；
  - 完整的 Q（按缺失模式分层的覆盖）；
  - 需求 2（E4 检测覆盖、E5 修复确认延迟、"待验证 → 验证 → 回传 → 重校准"闭环和 semi-bandit 下的在线校准，见 B 笔记 §3）。
- 按 TDSC 特刊口径（约 30% 新材料，扩充动机、相关工作或增量实验都不算），这些新增内容足够【推断】。

**彼此依赖**：期刊版是会议版的扩展，必须引用会议版、随稿附上会议版，并说明差异（IEEE CS，§3.1）。

**能否独立被接收**：会议版能否接收取决于 AAAI 门槛。期刊版按扩展评审，通常被视为同一项工作的完整版【推断】。

**会不会被看成切香肠**：只要按规定披露就不会，这是标准做法。代价是两篇合起来通常只算一项贡献，期刊版的新颖性会被按增量审视【推断】。

**TIFS 的特殊之处**：SPS 页面只说"short, up to six (double-column) pages"的会议论文可以作为期刊版基础【官方】，没有说更长的会议论文怎么处理。AAAI 正文 7 页加参考文献，**投 TIFS 扩展版前要书面询问主编**【推断】。TDSC 没有这一限制（IEEE CS 页面只要求实质性新贡献并披露）。

### 2.4 对比

| 维度 | Ⅰ 方法 + 决策 | Ⅱ 合一主文 + 基准 | Ⅲ 会议 + 期刊扩展 |
|---|---|---|---|
| 独立贡献数 | 2 | 2（类型不同） | 1（加扩展） |
| 切香肠风险 | 中：A2 与 A1 的实验容易重叠 | 低：只要 A-Bench 不含 A 的方法 | 无：按规定披露即可 |
| 并行投稿约束 | A1、A2 同期在审时必须互相披露，并能各自成立 | A-Bench（5 月）与 A（7–8 月）同期在审，要能各自成立 | 串行：AAAI 出结果前不能投期刊 |
| 与路线图契合 | 合：A2 正是 AAAI 门槛要求的"复杂度刻画 + 可扩展算法" | 合：Stage 0 在 2027-02 完成，正好在 E&D 截稿前 | 合：README 原本就是"AAAI 条件投稿，默认期刊" |
| 工作量峰值 | 2027-06 至 08：两篇同时成稿 | 2027-03 至 05：基准稿与 A 检查点叠加 | 2027-07 前后：一篇 7 页 |
| 对论文 B 的帮助 | 无 | 有：B 可以引用基准，正文少写基础设施 | 无 |
| 主要风险 | A2 的形式化结果不够硬，被认为是 A1 的一节 | NeurIPS 认为与 ML 社区相关性不足 | TIFS 对 7 页会议论文能否扩展未确认；期刊版新颖性被打折 |

### 2.5 "切香肠"判别清单（据 §3 的政策原文整理）

在投稿前逐项自查【推断】：

1. 每篇有没有自己的问题陈述、主定理或主实验，并且不依赖另一篇才能成立？（AAAI："distinct scientific contribution that stands on its own"）
2. 假如另一篇先发表，这一篇还够不够新？（AAAI、NeurIPS 的"too incremental"条款）
3. 两篇的主实验是不是同一组数据上同一个比较的两种读法？（NeurIPS 点名的 thin slicing）
4. 正文里有没有大段相同的文字或图表？（SPS 把"语言或技术贡献大量重叠"列为自我抄袭）
5. 有没有按会刊要求匿名引用同期稿件，并单独向主席或主编披露？（USENIX 要求把非匿名版本发邮件给 PC chairs；IEEE CS 要求说明差异、附上副本）

## 3. 政策约束（只引官方页面）

### 3.1 IEEE：通用规定、Computer Society（TDSC）、Signal Processing Society（TIFS）

**IEEE 通用**（IEEE Author Center, Submission and Peer Review Policies, https://journals.ieeeauthorcenter.ieee.org/become-an-ieee-journal-author/publishing-ethics/guidelines-and-policies/submission-and-peer-review-policies/）【官方】
- 只能投"既没有在别处发表、也没有在别处审稿"的原创工作。"multiple submissions"定义为同一篇文章同时在两个及以上出版物处于审稿中，作者必须告知编辑。
- 必须披露此前的相关发表（例如会议论文），清楚说明新稿件与之有何不同，并在新稿件中引用。
- 允许"研讨会 → 会议 → 期刊"逐级演进，但 IEEE 要求这一演进过程被完整引用。

**预印本**（IEEE Editor Portal, https://editor-portal.ieee.org/publishing-workflow/after-article-acceptance/）【官方】
- 投稿前可以在 arXiv、TechRxiv 等任何地方张贴。原文："Posting on a preprint server does not count as prior publication because copyright is not transferred to the preprint server."
- 已张贴的版本首页要加 IEEE 规定的说明；接收后要把在线版本换成接收版（Author Center 同页）。

**IEEE Computer Society（TDSC 所属）**（Author Guidelines, Preliminary/Conference Versions, https://www.computer.org/publications/author-resources/authors，浏览器渲染后读取）【官方】
- 引用 PSPB Operations Manual 8.2.1.B.10：编辑和审稿人要检查是否增加了足够的新材料。
- 不满足以下条件的稿件直接拒：
  - 引用此前的工作，并清楚说明新稿件有哪些 "substantively novel or different contributions"；
  - 随稿附上相关的已发表工作副本；
  - 若有任何部分已经或将要发表在别处（含会议论文集和国际研讨会），投稿时告知、引用并附副本；
  - 简要说明与预备版本或计划中会议投稿的差异；
  - **如果投期刊之后还打算把会议版投到会议，必须在 cover letter 里写明意图，并在投会议时提供会议版副本。**
- 本页没有给出新材料的百分比。

**TDSC 本刊**（Author Information, https://www.computer.org/csdl/journal/tq/write-for-us/15068）【官方】
- 每位作者（含合作者身份）每月最多投两篇。
- 被拒稿件至少在决定日起六个月后才可能重新考虑，并要附修改说明。
- 修改阶段不允许新增合作者。
- 本页没有写扩展比例。

**TDSC 特刊口径**（CFP: Trust, Privacy, and Security in Intelligent and Agentic Systems，截稿 2027-01-15，https://www.computer.org/digital-library/journals/tq/cfp-trust-privacy-security-agentic-systems）【官方】
- 扩展会议论文 "must contain at least approximately 30% new material beyond the conference version"；扩充动机、相关工作或增量实验本身都不够。
- 这是特刊条款，常规投稿是否适用【未核实】。
- 第三方站点转述 TDSC 常规政策为"要求 meaningful technical novelty，扩展不只是篇幅问题"【未核实】。

**IEEE SPS（TIFS 所属）**（Information for Authors, https://signalprocessingsociety.org/publications-resources/information-authors）【官方】
- "Conference to Journal Papers"一节：
  - 允许"short, up to six (double-column) pages"的会议论文作为更完整期刊论文的基础；
  - 两者不能相同；期刊版要有明确可辨识的额外价值，例如更多分析、新的算法改进、新增理论或大量实验验证；
  - 要在引言或脚注引用会议版，额外价值要在摘要或引言里看得出来，或者另附文档说明。
- 稿件不能在别处审稿或已发表。
- 自我抄袭包括：在别处（期刊或会议）重复投稿，以及投两篇在语言或技术贡献上大量重叠的稿件。
- 允许投稿后张贴预印本（含 arXiv）。与投稿相同的预印本要在投稿时列出 URL；不相同的预印本视为先前工作，应当引用。

### 3.2 ACM 与 CCS

**ACM**（Policy on Prior Publication and Simultaneous Submissions, Reviewed April 2018, https://www.acm.org/publications/policies/simultaneous-submissions）【官方】
- 除非某出版物在征稿中明确允许，否则不允许同时在审；未通知各方主编或主席就同时投稿，构成拒稿理由。
- 技术报告、网站张贴、在不出正式论文集的研讨会上报告，都不妨碍以后在 ACM 发表。
- 已在有审稿的出版物上发表的论文，可以修订后再投，条件是：
  - "substantially revised"，一般指至少 25% 是未发表过的材料，由各出版物自行解释；
  - 投稿时通知主编或主席；
  - 相关出版物的政策不禁止。

**CCS 2026**（CFP, https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html）【官方】
- 不得与已发表、已接收的论文，或与期刊、会议、有论文集的研讨会上同期在审的论文实质重叠。
- 双盲，用第三人称引用自己的工作。
- Cycle A 被拒的论文不能投 Cycle B（只有没有审稿意见的行政拒稿例外）。
- 每位作者每轮最多 7 篇。
- 不收 SoK 和综述；提出新基准或数据集的论文必须提交 artifact。
- CFP 没有提到 arXiv，Cipher 镜像页建议就 arXiv 问题联系 PC chairs（https://www.ieee-security.org/Calendar/cfps/cfp-CCS2026.html）【官方】。

### 3.3 USENIX Security

**USENIX Security '27**（CFP, https://www.usenix.org/conference/usenixsecurity27/call-for-papers）【官方】
- 把同一工作同时投给多个有存档论文集的会议，或投已发表的工作，视为不诚实行为。
- 必须说明与自己在投稿件的关系：引用匿名化，但非匿名版本要发邮件给 PC co-chairs；没有指出并解释与已发表、已接收或同期在投论文的重叠，构成拒稿理由。
- 允许在审稿期间张贴预印本、做报告，但要注意宣传时机。
- 每位作者每轮最多 7 篇。
- 第一轮被拒的论文不能投同一届的第二轮。

**USENIX 总政策**（Conference Submissions Policy, https://www.usenix.org/conferences/submissions-policy）【官方】：没有定义 workshop 版本或扩展版，让作者联系 PC chairs。

### 3.4 AAAI

**AAAI-27 Main Technical Track Call 与 Submission Instructions**（https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/ ；https://aaai.org/conference/aaai/aaai-27/submission-instructions/）【官方】
- 不考虑截稿时仍在别处审稿的论文，也不考虑已在其他存档会议或期刊发表的论文。可以先撤回别处的投稿，但撤回要在投 AAAI 之前完成。
- 投稿后、出结果前，不得把相同或实质相似的工作投给其他存档会议或期刊。
- 允许 arXiv 等预印本和非存档研讨会。
- 同一批作者的同期投稿（不论投 AAAI 还是其他存档会议、期刊）都必须是 "distinct scientific contribution"：
  - 相互重叠的论文可能放在一起评估新颖性；
  - 若发表一篇会使另一篇新颖性不足，可以按多重投稿政策直接拒稿；
  - 作者应当把密切相关的想法合并成一篇。
- 每人最多署名 10 篇。必须提交可复现性检查表。

**AAAI-27 Journal Track**（https://aaai.org/conference/aaai/aaai-27/journal-track-call-for-papers/）【官方】
- 合格期刊只有 AIJ、JAIR、JMLR、JAAMAS、MLJ、DMKD、Computational Linguistics、IJCV、IJRR、IEEE T-RO、ACM TEAC、Nature，**不含 TDSC/TIFS**。
- 会议论文的扩展版只有在有实质新贡献时才能投。
- 所以 TDSC/TIFS 论文不能借这个 track 在 AAAI 报告。

### 3.5 NeurIPS（含 Evaluations & Datasets Track）

**Main Track Handbook 2026**（https://neurips.cc/Conferences/2026/MainTrackHandbook）【官方】
- 审稿时把同一批作者的其他存档投稿视为先前工作。
- 在 NeurIPS 审稿期间，禁止再把同一工作投其他存档会刊。
- 允许同时投非存档研讨会。
- "If publishing one would render the other too incremental, both may be rejected."
- 点名 thin slicing（为了中一篇而投两篇以上非常相似的论文）属于违规；同一篇同时投主会和 E&D 也算重复投稿。
- 已有 arXiv 预印本可以匿名投稿，不必引用预印本；公开版本不要写"under review at NeurIPS"。

**E&D Track 2026**（CFP, https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets ；FAQ, https://neurips.cc/Conferences/2026/EvaluationsDatasetsFAQ ；Reviewer Guidelines, https://neurips.cc/Conferences/2026/EvaluationsDatasetsReviewerGuidelines）【官方】
- 日程和一般要求与主会相同。
- 默认双盲；数据集确实无法匿名时可以选单盲。
- 数据集要长期托管，必须提交 Croissant 元数据（含 Responsible AI 字段），审稿时就要能访问，camera-ready 时必须公开。
- 不能同时投多个 track，投稿后也不能换 track。
- 按主要贡献选 track。如果评估只是支撑方法，方法是重点，就投主会。

### 3.6 安全会议（DSN、ESORICS、RAID、ACSAC）

| 会议 | 规定 | 出处 |
|---|---|---|
| DSN 2027 | 非原创、已发表或多处同投的稿件不审直接拒；可以放 arXiv，但"should use a different title than the submission"，也不要写明在投 DSN；要确认 arXiv 上没有同名旧版本；扩展版或同期版本按"[Anonymous 2025] Under submission"匿名引用 | 【官方】https://dsn2027-berlin.github.io/call-for-contributions/ |
| ESORICS 2026 | 不得与已发表论文实质重叠；不得同时投期刊、会议或有论文集的研讨会 | 【官方】https://sites.google.com/di.uniroma1.it/esorics2026/call-for/papers |
| RAID 2026 | 不得实质重复已发表工作，也不得并行投有论文集的会议；审稿期间可以张贴预印本；没有大修、小修轮次；"particularly encourage"公开工具和数据集 | 【官方】https://raid2026.org/call.html |
| ACSAC 2026 | 不得与已发表或在审论文实质重叠；有 Minor Revision 机制（2026-09-08 至 10-08）；没有提到 arXiv | 【官方】https://www.acsac.org/2026/submissions/papers/ |

### 3.7 对 A 拆分的直接含义【推断】

1. **AAAI 与期刊只能串行。** A 走 AAAI-28 时，2027-07 下旬至 08 初投稿前，A 不能在 TDSC/TIFS 审稿中。被拒后再投期刊。
2. **同期两篇必须各自成立。**
   - 方案 Ⅰ 的 A1（期刊或 USENIX）与 A2（AAAI），方案 Ⅱ 的 A-Bench（NeurIPS E&D）与 A（AAAI 或期刊），在 2027 年夏季都会同期在审。
   - AAAI 的"distinct contribution"与"too incremental"条款对两种方案都适用。方案 Ⅱ 风险低，因为贡献类型不同。
3. **期刊扩展的口径按最严格的写**：约 30% 新材料（TDSC 特刊口径）、实质性新贡献（IEEE CS）、ACM 准则 25%；扩充动机、相关工作、增量实验都不算。
4. **TIFS 扩展 7 页 AAAI 论文，要先书面确认。**
5. **预印本不构成障碍**，但 DSN 要求换标题，NeurIPS 不要标"在投"，USENIX 要注意宣传时机。
6. **TDSC 每人每月最多两篇，被拒后要等六个月**：A 和 A-Bench 同时投 TDSC 可行；A 若被 TDSC 拒，短期内应改投 TIFS。

## 4. 先例：同一研究线怎样拆成多篇

| 研究线 | 论文（会刊、年份） | 怎样划分贡献 | 对应方案 | 核实 |
|---|---|---|---|---|
| **MulVAL**（Ou 等） | ① MulVAL：基于 Datalog 的分析框架，HACL 建模，数千台主机秒级分析，USENIX Security 2005 | 引擎与建模语言 | 一问一篇 | 【官方】https://www.usenix.org/conference/14th-usenix-security-symposium/mulval-logic-based-network-security-analyzer |
| | ② 逻辑攻击图生成，二次时间，CCS 2006（pp. 336–345） | 由推导轨迹构图、规模 | | 【书目】https://dblp.uni-trier.de/rec/conf/ccs/OuBM06.html |
| | ③ Homer & Ou，在 MulVAL 图上用 SAT/MinCostSAT 求加固，IEEE JSAC 27(3) 2009 | 决策（加固、可用性约束） | 方法与决策分开 | 【书目】A 笔记 [5] |
| | ④ 入侵分析中的不确定性建模，ACSAC 2009 | 另一个问题（告警推理） | | 【未核实】只见引用文献和技术报告 |
| | ⑤ Huang 等，用 MinCostSAT 迭代提炼关键攻击面，ACSAC 2011（pp. 31–40） | 决策与规模 | | 【官方】https://acsac.org/2011/program-files/s164.html |
| | ⑥ Homer 等，在攻击图上聚合漏洞度量（处理环），J. Computer Security 21(4) 2013, pp. 561–597 | 概率度量 | | 【官方】https://content.iospress.com/articles/journal-of-computer-security/jcs475（DOI 10.3233/JCS-130475） |
| **2002 年 CMU/Wisconsin** | Sheyner 等，基于模型检测的攻击图生成，附两种"最划算攻击"的分析，IEEE S&P 2002 | 生成为主 | **方案 Ⅰ 的先例** | 【官方】https://ieeexplore.ieee.org/document/1004377 |
| | Jha、Sheyner、Wing，最小化问题与最小碰撞集多项式等价、贪心近似；MDP 概率分析，CSFW 2002 | 形式化分析为主 | | 【书目】https://pages.cs.wisc.edu/~jha/jha-papers/security/CSFW_2002_1.html |
| | 同组 2002 技术报告称其中部分内容见于 Oakland 论文、部分见于 CSFW 投稿 | **两篇共享材料，说明这种拆法要靠贡献类型区分** | | 【书目】https://apps.dtic.mil/sti/tr/pdf/ADA474191.pdf |
| **GMU**（Wang、Jajodia、Noel 等） | k-zero day safety，ESORICS 2010（LNCS 6345, pp. 573–587） → TDSC 11(1) 2014, pp. 30–44（加入形式定义、复杂度分析、难解情形的启发式和案例研究；作者增加 1 人；标题改动） | 会议到期刊的扩展，新增的是形式化与复杂度 | **方案 Ⅲ 在 TDSC 的直接先例** | 【书目】NIST CSRC 记录 https://csrc.nist.gov/pubs/journal/2014/01/kzero-day-safety-network-security-metric-for-measu/final ；DOI 10.1109/TDSC.2013.24 |
| | Noel 等 ACSAC 2003 → Wang、Noel、Jajodia，Computer Communications 2006 | 同组后续，算法不同 | | 【书目】A 笔记 [1][2] |
| | Dewri 等 CCS 2007 → IJIS 11 (2012)（加入攻防共同进化） | 会议到期刊的扩展 | 方案 Ⅲ | 【书目】A 笔记 [4] |
| **Durkota 等**（攻击图博弈） | AAMAS 2015 扩展摘要（2 页） | 先占位 | 短文先行 | 【官方】https://aamas.csc.liv.ac.uk/Proceedings/aamas2015/aamas/p1773.pdf（读 PDF 首页：标注"(Extended Abstract)"） |
| | IJCAI 2015（pp. 526–531）：完美信息，攻击图转 MDP，策略搜索加剪枝 | 按信息结构分篇 | 一问一篇 | 【官方】https://ijcai.org/proceedings/2015/80 |
| | GameSec 2015（LNCS 9406, pp. 228–249）：不完美信息，Stackelberg，近似解 | | | 【书目】researchr |
| | IEEE Intelligent Systems 2016 年 9/10 月：案例研究 | 应用 | | 【书目】作者主页 PDF：https://www.cs.utep.edu/kiekintveld/papers/2016/dlkbp_Case_Studies.pdf |
| **Guo 等**（AD 攻击图） | AAAI 2022：Stackelberg 最短路拦截；W[1]-hard；树分解 FPT；GCN 启发式 | 复杂度 + FPT + 学习启发式 | **方案 Ⅰ 中 A2 的写法模板** | 【书目】A 笔记 [17] |
| | AAAI 2023（AAAI 37(5), 5649–5656）：利用 AD 图结构的可扩展 edge blocking | 同一问题族，换结构假设和算法 | | 【官方】https://ojs.aaai.org/index.php/AAAI/article/view/25701 |
| | AAMAS 2023 扩展摘要（Ngo、Guo、Nguyen）：AD 图蜜罐放置 NP-hard | 换防御动作 | | 【书目】https://www.southampton.ac.uk/~eg/AAMAS2023/pdfs/p2517.pdf |
| **Hammar & Stadler**（KTH） | CNSM 2020：自博弈找安全策略 | 起点 | | 【书目】arXiv 2009.08120 journal-ref |
| | CNSM 2021：入侵预防写成最优停止 | 会议版 | | 【书目】arXiv 2106.07160，DOI 10.23919/CNSM52442.2021.9615542 |
| | IEEE TNSM 19(3) 2022, pp. 2333–2348：推广到多重停止；仿真加 emulation；T-SPSA 算法。arXiv 页注明与 2106.07160 "substantial text overlap" | **会议到期刊的扩展；重叠是公开声明的** | **方案 Ⅲ** | 【官方】https://ieeexplore.ieee.org/document/9779345 ；【书目】https://arxiv.org/abs/2111.00289v5 |
| | NOMS 2022 demo：交互式检查学到的安全策略的系统 | 系统与工具单独成篇 | 类似方案 Ⅱ 的"基础设施篇" | 【书目】arXiv 2204.01126，DOI 10.1109/NOMS54207.2022.9789707 |
| | IEEE TNSM 21(1) 2024：停止博弈，T-FP 求近似纳什 | 换问题（对手动态） | 一问一篇 | 【书目】arXiv 2301.06085 journal-ref，DOI 10.1109/TNSM.2023.3293413 |
| | GameSec 2023（LNCS 14167）：递归分解，DFSP | 换解法（规模） | | 【书目】arXiv 2309.03292 |
| | DSN 2024（pp. 338–352）：入侵容忍写成两层反馈控制 | 同一问题，控制框架 | 同一问题按框架分投 | 【官方】DSN 2024 论文集 PDF，DOI 10.1109/DSN58291.2024.00042 |
| | GameSec 2024（LNCS 14908, pp. 3–23）：入侵容忍写成两层博弈 | 同一问题，博弈框架 | | 【未核实】只见 arXiv 2502.02541 的参考文献条目 |
| | IEEE TIFS 20 (2025), pp. 4055–4070：猜想式在线学习，模型错设，Berk-Nash 变体 | 换问题（模型错设） | | 【书目】CityU 机构仓库；arXiv 2402.12499 |
| **神经符号** | DeepProbLog：NeurIPS 2018 → AIJ 298 (2021)（arXiv 页自称 NeurIPS 版的扩展版，加背景与更深入的理论解释） | 会议到期刊的扩展 | 方案 Ⅲ | 【书目】arXiv 1907.08194；DOI 10.1016/j.artint.2021.103504 |
| | Scallop：NeurIPS 2021（可微推理框架）→ PLDI 2023（重新设计为完整语言与编译器）→ Lobster ASPLOS 2026（GPU 编译，B 笔记） | 按社区分篇：ML、PL、系统 | 方案 Ⅰ 的跨社区版本 | 【官方】https://papers.nips.cc/paper/2021/hash/d367eef13f90793bd8121e2f675f0dc2-Abstract.html ；https://pldi23.sigplan.org/details/pldi-2023-pldi/61/Scallop-A-Language-for-Neurosymbolic-Programming |
| **安全中的 conformal** | Transcend，USENIX Security 2017 → TRANSCENDENT，IEEE S&P 2022（新增两种 conformal evaluator，显著降低开销，并重新评估原方法） | 后续工作靠新理论和修正独立成篇 | 一问一篇 | 【官方】https://ieeexplore.ieee.org/document/9833659 ；2017 篇【书目】B 笔记 |
| **数据集与测试床**（AIT） | QRS 2020（测试床生成）→ IEEE Trans. Reliability 70(1) 2021, pp. 402–415（期刊版）→ TDSC（AIT-LDS v2 数据集论文，DOI 10.1109/TDSC.2022.3201582） | 测试床、数据集与检测方法分开发表 | **方案 Ⅱ 在安全期刊的先例** | 【书目】Zenodo 记录 https://zenodo.org/records/5779411 ；AIT 机构仓库 https://publications.ait.ac.at/de/publications/maintainable-log-datasets-for-evaluation-of-intrusion-detection-s/ |
| | NYU CTF Bench，NeurIPS 2024 Datasets and Benchmarks | 安全基准进 NeurIPS 数据集 track | 方案 Ⅱ 的 venue 先例（进攻向，不模仿方向） | 【官方】https://proceedings.neurips.cc/paper_files/paper/2024/hash/69d97a6493fbf016fff0a751f253ad18-Abstract.html |

**从先例得到的规律**【推断】

1. **一问一篇。**
   - MulVAL、Durkota、Guo、Hammar 各线的每篇都有自己的问题陈述，例如生成与规模、加固决策、度量、信息结构、动作类型、对手动态、模型错设。
   - 共享的是引擎、平台、数据或记号，没有"同一个结果拆成两篇"。
   - 对 A 的含义：方案 Ⅰ 能否成立，取决于 A2 有没有不依赖 A1 的问题陈述，即"包络不确定性下的修复"本身是一个组合优化问题。
2. **AI 主会的攻击图论文按"复杂度 + 算法"切分。**
   - Guo 等两篇 AAAI 靠不同的结构假设和算法区分；Durkota 等靠不同的博弈信息结构区分。
   - A2 投 AAAI 时，应当以命题 4 的复杂度二分和成组动作上的算法为主线。
3. **期刊扩展加的是"形式化与新环境"，不是"更多同类实验"。**
   - k-zero-day 加了复杂度分析和启发式；Hammar 加了多重停止、emulation 和新算法；DeepProbLog 加了理论解释。
   - 对应 TDSC 特刊"增量实验本身不够"的口径。A 的期刊版应当以需求 2 和完整的需求 4、7 作为新增内容。
4. **同年两会可以，但要靠贡献类型区分，并公开共享关系。** 2002 年两篇的技术报告就写明了共享。
5. **基础设施单独成篇有先例**：AIT 的测试床与数据集，Hammar 的 NOMS demo。这类论文的贡献必须是可复用的平台或评测结论。

## 5. 时间线

### 5.1 2027 年各候选会刊截稿日

今天是 2026-11-14。"推测"一律按最近两届的官方日期外推，正式征稿发布后要重新核对。

| 会刊 | 2027 年相关截稿 | 状态 | 依据 |
|---|---|---|---|
| **AAAI-28** | 摘要约 2027-07 下旬，全文约 2027-07 底至 08 初；Phase 1 拒稿约 09 中下旬；终审约 11 月；会期 2028 年 1–2 月 | 【推测】 | AAAI-26：摘要 2025-07-25、全文 08-01、Phase 1 09-15、终审 11-08，会期 2026-01-20–27 新加坡【官方】https://aaai.org/conference/aaai/aaai-26/main-technical-track-call/ 。AAAI-27：摘要 2026-07-21、全文 07-28、补充材料 07-31、Phase 1 09-24、作者反馈 10 月下旬、终审 11-30、camera-ready 12-14，会期 2027-02-16–23 蒙特利尔【官方】https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/ 。AAAI-28 尚未公布（第三方站点均标 TBA）【未核实】 |
| **NeurIPS 2027 E&D Track** | 摘要和全文约 2027-05 上中旬；通知约 09 下旬 | 【推测】 | 2026 届 E&D：摘要 05-04、全文 05-06、通知 09-24，与主会同日【官方】https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets 。2025 届：摘要 05-11、全文 05-15、通知 09-18，D&B 与主会同日【官方】https://neurips.cc/Conferences/2025/CallForPapers 。第三方站点给的 2027 截稿有 05-15、05-20、05-21 三种，会址"欧洲"【未核实】 |
| **CCS 2027** | 会期 2027-10-11–15，亚特兰大，征稿"Coming Soon"【官方】。Cycle A 约 2027-01 中旬，Cycle B 约 2027-04 下旬【推测】。会期比 2026 届早约一个月，Cycle B 可能提前【推断】 | 会期官方，截稿推测 | https://www.sigsac.org/ccs/CCS2027/ 。CCS 2026：Cycle A 摘要 01-07、全文 01-14；Cycle B 摘要 04-22、全文 04-29；会期 2026-11-15–19 海牙【官方】https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html |
| USENIX Security 2027 第二轮 | 注册 2027-01-19，投稿 2027-01-26；early reject 03-09；通知 05-06 | 【官方】 | https://www.usenix.org/conference/usenixsecurity27/call-for-papers （第一轮投稿 2026-08-25 已过） |
| **USENIX Security 2028** | 第一轮约 2027-08 下旬；第二轮约 2028-01 下旬至 02 初 | 【推测】 | '26：2025-08-26、2026-02-05（官方 CFP PDF https://www.usenix.org/sites/default/files/sec26_cfp_072825.pdf ，日期取自检索摘要）；'27：2026-08-25、2027-01-26【官方】 |
| **ACSAC 2027** | 约 2027-05 下旬；会期 2027-12 上旬，加州 | 截稿【推测】；会期【未核实】 | ACSAC 2026：05-26（firm），early reject 07-13，录用 09-08，会期 12-07–11 洛杉矶【官方】https://www.acsac.org/2026/submissions/papers/ 。2027 会期据 IEEE CS 列表（经检索摘要）为 2027-12-06 加州 |
| **RAID 2027** | 约 2027-04 中旬 | 【推测】 | RAID 2026：04-16，通知 07-10，会期 10-11–14 兰卡斯特【官方】https://raid2026.org/call.html |
| **ESORICS 2027** | Winter 约 2027-01 上旬，Spring 约 2027-04 下旬 | 【推测】 | ESORICS 2026：Winter 01-09（通知 03-10），Spring 04-21（通知 06-12）【官方】https://sites.google.com/di.uniroma1.it/esorics2026/call-for/papers |
| DSN 2027 | 摘要 2026-11-25，全文 2026-12-02；通知 2027-03-18；会期 2027-06-22–25 柏林 | 【官方】 | https://dsn2027-berlin.github.io/call-for-contributions/ （Stage 0 未完成，赶不上） |
| **DSN 2028** | 约 2027-11 下旬至 12 初 | 【推测】 | 按 DSN 2027 外推 |
| CSET 2027（ACSAC 同期研讨会，IEEE CS 论文集，存档） | 约 2027-09 | 【推测】 | CSET'26：2026-09-17（已延期），长文 8 页【官方，经检索摘要】https://cset26.isi.edu/cfp.html |
| **TDSC** | 滚动投稿；每人每月最多 2 篇；被拒后至少 6 个月才能重投 | 【官方】 | https://www.computer.org/csdl/journal/tq/write-for-us/15068 |
| **TIFS** | 滚动投稿 | 【官方】 | https://signalprocessingsociety.org/publications-resources/information-authors |
| TDSC 特刊（智能与 agent 系统的信任、隐私与安全） | 2027-01-15 | 【官方】 | 主题不对口，Stage 0 也来不及，不建议投 |

**对 A 不可行或不划算的截稿**【推断】：
- CCS 2027 两轮（约 01 月、04 月）都在 A 检查点（2027-04-30）之前。
- USENIX Security 2027 第二轮（01-26）、ESORICS 2027 Winter（约 01 月）、DSN 2027（2026-12-02）都在 Stage 0 完成之前。
- RAID 2027（约 04 月中）也在检查点之前。
- 2027 年对 A 线实际可用的窗口有四个：NeurIPS E&D（5 月）、ACSAC（5 月下旬）、AAAI-28（7 月下旬至 8 月初）、USENIX Security 2028 第一轮（8 月下旬），另加期刊滚动投稿。

### 5.2 各方案的排期

**共同前提**（README 路线图）：
- Stage 0 在 2027-02-28 前完成；
- A 检查点 2027-04-30；
- B 检查点 2027-05-31；
- AAAI-28 取舍在 2027-06 底；
- AAAI-28 只投一篇（A 与 B 二选一）；
- B 主投 AAMAS 2028。

**方案 Ⅰ：A1 + A2**

| 时间 | A1（方法） | A2（决策） |
|---|---|---|
| 2027-03 至 04 | 检查点实验（跨源、覆盖） | 写命题 1–4 的证明；在合成后验上跑 E2 |
| 2027-04-30 | A 检查点 | — |
| 2027-05 至 06 | 成稿；2027-06 投 TDSC/TIFS，或留到 USENIX Security 2028 第一轮（约 08 下旬【推测】） | 用 A1 后验和另外三种后验跑 E1、E3 |
| 2027-06 底 | — | AAAI 门槛：形式化结果加跨源结果 |
| 2027-07 下旬至 08 初【推测】 | 在审，匿名引用 A2 | 过门槛就投 AAAI-28，匿名引用 A1，并披露 |
| 2027-09 至 11【推测】 | — | Phase 1 被拒或终审被拒：并回 A1 的修改稿（TDSC 大修时作为新增一节），或单独投 TDSC/TIFS |
| 2028 | 期刊修改 | AAAI-28 接收后，A2 的期刊版可以把需求 2 的信息价值与验证闭环作为新增内容 |

不过门槛时，A2 不独立成文，并进 A1，退化为单篇。

**方案 Ⅱ：A + A-Bench**

| 时间 | A-Bench | A 主文 |
|---|---|---|
| 2026-11 至 2027-02 | Stage 0；同时起草数据卡、Croissant 和许可证清单（MulVAL GPL-3.0，CybORG MIT，ThreatWeaver 禁止修改与衍生，只能原样运行，见 A 笔记 §4） | Stage 0 |
| 2027-03 至 04 | 跑基线，得出评估性结论（§2.2）；4 月成稿 | 检查点实验；2027-04-30 检查点 |
| 2027-05 上中旬【推测】 | 投 NeurIPS 2027 E&D；备选 ACSAC 2027（约 05 下旬【推测】） | — |
| 2027-06 底 | — | AAAI 门槛 |
| 2027-07 下旬至 08 初【推测】 | 在审 | 过门槛：投 AAAI-28（决策为中心的 7 页），匿名引用 A-Bench |
| 2027-07 至 08 | — | 不过门槛：全文投 TDSC/TIFS |
| 2027-09 下旬【推测】 | E&D 通知。被拒：作为 TDSC 数据集论文投稿，或等 ACSAC 2028 / NeurIPS 2028 E&D | AAAI Phase 1 |
| 2027-11【推测】 | — | AAAI 终审。被拒：12 月投 TDSC/TIFS，或 USENIX Security 2028 第二轮（约 2028-01 下旬【推测】） |

**方案 Ⅲ：AAAI-28 → 期刊扩展**

| 时间 | 动作 |
|---|---|
| 2027-06 底 | AAAI 门槛。不过就直接投 TDSC/TIFS 全文（即 README 默认路线），不存在扩展版 |
| 2027-07 下旬至 08 初【推测】 | 投 AAAI-28 |
| 2027-09 中下旬【推测】 | Phase 1 被拒：10 至 11 月投 TDSC/TIFS 全文（不算扩展） |
| 2027-11【推测】 | 终审。接收：12 月交 camera-ready。被拒：投 TDSC/TIFS 或 USENIX Security 2028 第二轮 |
| 2028-Q1 至 Q2 | 接收后写期刊扩展版：完整的需求 4、7，加需求 2（E4、E5、验证闭环）；引用并附上 AAAI 版，写差异说明。投 TDSC；投 TIFS 前先问主编 |

## 6. 结论与推荐

### 6.1 推荐：方案 Ⅱ 为主，主文走 AAAI 时接方案 Ⅲ

理由【推断】：

1. **切香肠风险最低**：贡献类型不同，E&D 明确接收"不提出新模型"的数据生成器、RL 环境和评估审计。
2. **与路线图严丝合缝**：
   - Stage 0（2027-02）就是基准的主体；
   - E&D 截稿（约 05 上中旬【推测】）紧接 A 检查点（04-30），检查点用的基线结果可以直接进基准论文；
   - AAAI 门槛（06 底）只决定主文去向，不影响基准。
3. **同时服务论文 B**：B 的"G_D 只来自遥测"和 CybORG 封装层审计可以引用基准，B 的正文腾出篇幅给红方梯度和 2×2 设计。
4. **主文不必拆**：TDSC 18 页能装下方法加决策。走 AAAI 时，7 页装不下的部分（完整的需求 4、7，以及需求 2）恰好构成期刊扩展所需的 30% 以上新材料。
5. **与 README 的退路一致**：README 规定决策判据不过时，A 收缩为"带保证的状态估计 + 基准"。基准如果已经单独投出，A 收缩后只剩估计部分，引用基准即可。

**具体排期**（日期均为【推测】，正式征稿发布后核对）：

| 论文 | 内容 | 首投 | 退路 |
|---|---|---|---|
| A-Bench | Stage 0 共享事实层的评测基准与评估审计（需求 4、7 的评测面，兼顾需求 5） | NeurIPS 2027 E&D，约 2027-05 上中旬 | ACSAC 2027（约 05 下旬）；TDSC 数据集论文（滚动） |
| A 主文 | 方法 + 决策（需求 1、4、7） | 过门槛：AAAI-28，约 2027-07 下旬至 08 初；不过门槛：TDSC/TIFS，2027-07 至 08 | AAAI 被拒：TDSC/TIFS（2027-10 至 12），或 USENIX Security 2028 第二轮（约 2028-01 下旬） |
| A 期刊扩展（仅 AAAI 接收时） | AAAI 版 + 完整的需求 4、7 + 需求 2 | TDSC，2028-Q1 至 Q2 | TIFS，须先确认 SPS 对 7 页会议论文的处理 |
| B | 超博弈欺骗评估（README） | AAMAS 2028 | IJCAI 2028 |

**写作上的硬规定**【推断，依据 §3】：
- A-Bench 不含 A 的方法，也不报告 A 的方法的优势。
- A 引用 A-Bench 时匿名，并按会刊要求披露（USENIX 要求给 PC chairs 发非匿名版本，IEEE CS 要求附副本）。
- A 走 AAAI 时，出结果前不投任何期刊。
- 期刊扩展版的差异说明按"约 30% 新材料，增量实验不算"来写。

### 6.2 需求 2、3 以后接在哪里

| 需求 | 接入点 | 投向（日期为【推测】） | 依据 |
|---|---|---|---|
| 2 修复后复测与检测覆盖 | **A 被 AAAI-28 接收时**：作为期刊扩展版的主要新增内容，包括 E3 信息价值驱动的验证闭环、E4 检测覆盖（blind() 影子规则，传感器放置化为同一个割问题）、E5 修复确认延迟、semi-bandit 反馈下的在线重校准 | TDSC/TIFS，2028 | A 笔记 §2.3–2.4、§3.4–3.5；B 笔记 §3。A 笔记自己也建议"E4 放在期刊版或作为扩展" |
| 2 | **A 直接投期刊时**：单独成文，题目可以是"已证明 / 待验证两层输出的验证与复测"。用 CAGE 4 BlockTrafficZone 和合成时序流做配置级复测，用 AIT-ADS 做检测侧部分真值 | USENIX Security 2028 第二轮（约 2028-01 下旬），或 DSN 2028（约 2027-12 初，可走 Practical Experience 类），或 CCS 2028 Cycle A（约 2028-01） | DSN 2027 设有 Regular、Practical Experience、Tool 三类【官方】 |
| 2 | 检测侧真值也可以作为 A-Bench 的 v2 增补，例如接入 AIT-ADS 告警 | 随 A-Bench 的期刊版或下一届 E&D | 【推断】 |
| 3 自适应对手 | **主要放在论文 B**：红方梯度 L0–L3，训练用对手与评估用对手分开 | AAMAS 2028 | README 论文 B |
| 3 | A 线以后的扩展：把决策层改成 Stackelberg 或双层拦截修复，即攻击者看到修复后重新选目标和路径；用 B 的 L1、L2 红方评估修复的稳健性。可以写成方案 Ⅰ 中 A2 的后续 | AAMAS 或 IJCAI 2028 之后；GameSec | A 笔记 §1.1 列的 Letchford & Vorobeychik（AAMAS 2013）、Nandi 等（2016）、Bhuiyan 等（IJCIP 2021） |

### 6.3 什么时候改用方案 Ⅰ

2027-06 底同时满足以下三条时，把决策层拆出来单独投 AAAI-28（A2），A1 投 TDSC/TIFS 或 USENIX Security 2028 第一轮【推断】：

1. 决策层有不依赖"后验来自哪里"的结果：命题 4 的严格证明；成组动作上的可扩展精确或近似算法（例如 FPT 加剪枝在 CAGE 4 与 AIT 规模上实测可行）；四种后验来源上都成立的 E1 结论。
2. A1 自己过 A 检查点的跨源判据，并且覆盖保证在留出合成族上成立。
3. 合并后即使用 TDSC 18 页加补充材料也装不下，或者两部分需要的审稿人群体明显不同（组合优化 vs 学习与安全测量）。

只满足第 1 条时，仍按方案 Ⅲ 走：AAAI 版以决策为中心，期刊版补全估计部分。

### 6.4 决策树

```
2027-04-30 A 检查点
├─ 学习判据不过 ──> A 推迟；A-Bench 照常投 E&D（基准不依赖 A 的结果）
└─ 学习判据过
   ├─ 决策判据不过 ──> A = 带保证的状态估计，投 TDSC/TIFS（引用 A-Bench）；需求 2 单独成文
   └─ 决策判据过
      └─ 2027-06 底 AAAI 门槛
         ├─ 不过 ──> A 全文投 TDSC/TIFS（2027-07 至 08）
         ├─ 过，且满足 §6.3 ──> 方案 Ⅰ：A2 投 AAAI-28，A1 投 TDSC/TIFS 或 USENIX Security 2028 第一轮
         └─ 过，不满足 §6.3 ──> 方案 Ⅲ：A 投 AAAI-28 → 接收后期刊扩展（+需求 2）
```

## 7. 未核实与风险

- **所有 2027–2028 截稿日都是推测**：AAAI-28、NeurIPS 2027、CCS 2027、USENIX Security 2028、ACSAC/RAID/ESORICS 2027、DSN 2028。CCS 2027 只公布了会期。
- **TDSC 常规投稿没有写扩展比例**，30% 来自特刊征稿；TIFS 对 7 页会议论文的扩展没有明文，都要直接问主编。
- **NeurIPS E&D 对安全领域基准的接收态度**只有 NYU CTF Bench 一个先例，而且是进攻向；E&D 的录用率没有查。
- 下列先例条目只有书目来源，没有打开出版方页面：
  - Ou 等 ACSAC 2009；
  - Hammar & Stadler GameSec 2024；
  - Durkota 等 GameSec 2015 的页码；
  - AIT TDSC 论文的卷期（机构仓库记为 2022，聚合站记为 2023）。
- AAMAS 2028（论文 B）的重复投稿政策本轮没有查。B 引用 A-Bench 时应当按同样的规则匿名引用并披露。
- USENIX Security '26 的两轮日期取自官方 CFP PDF 的检索摘要，没有直接打开 PDF。
- DBLP 被人机验证拦下，没有绕过；先例的完整发表列表（例如 Hammar 的全部论文）可能有遗漏。
- 本笔记对"切香肠风险"的判断都是依据政策原文的推断，没有审稿意见作为证据。

## 8. 主要出处（按类别）

**政策**
- IEEE Author Center，Submission and Peer Review Policies：https://journals.ieeeauthorcenter.ieee.org/become-an-ieee-journal-author/publishing-ethics/guidelines-and-policies/submission-and-peer-review-policies/
- IEEE Editor Portal（预印本不算先前发表）：https://editor-portal.ieee.org/publishing-workflow/after-article-acceptance/
- IEEE Computer Society，Author Guidelines，Preliminary/Conference Versions：https://www.computer.org/publications/author-resources/authors
- TDSC Author Information：https://www.computer.org/csdl/journal/tq/write-for-us/15068
- TDSC 特刊 CFP（约 30% 新材料）：https://www.computer.org/digital-library/journals/tq/cfp-trust-privacy-security-agentic-systems
- IEEE SPS Information for Authors（TIFS 所属学会）：https://signalprocessingsociety.org/publications-resources/information-authors
- ACM Prior Publication and Simultaneous Submissions（Reviewed April 2018）：https://www.acm.org/publications/policies/simultaneous-submissions
- CCS 2026 CFP：https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html ；CCS 2027 主页：https://www.sigsac.org/ccs/CCS2027/
- USENIX Security '27 CFP：https://www.usenix.org/conference/usenixsecurity27/call-for-papers ；USENIX Conference Submissions Policy：https://www.usenix.org/conferences/submissions-policy
- AAAI-27 Main Technical Track Call：https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/ ；Submission Instructions：https://aaai.org/conference/aaai/aaai-27/submission-instructions/ ；Journal Track：https://aaai.org/conference/aaai/aaai-27/journal-track-call-for-papers/ ；AAAI-26 Call：https://aaai.org/conference/aaai/aaai-26/main-technical-track-call/
- NeurIPS 2026 Main Track Handbook：https://neurips.cc/Conferences/2026/MainTrackHandbook ；E&D CFP：https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets ；E&D FAQ：https://neurips.cc/Conferences/2026/EvaluationsDatasetsFAQ ；E&D Reviewer Guidelines：https://neurips.cc/Conferences/2026/EvaluationsDatasetsReviewerGuidelines ；NeurIPS 2025 CFP：https://neurips.cc/Conferences/2025/CallForPapers
- DSN 2027 CFP：https://dsn2027-berlin.github.io/call-for-contributions/ ；ESORICS 2026 CFP：https://sites.google.com/di.uniroma1.it/esorics2026/call-for/papers ；RAID 2026 CFP：https://raid2026.org/call.html ；ACSAC 2026 CFP：https://www.acsac.org/2026/submissions/papers/ ；CSET'26 CFP：https://cset26.isi.edu/cfp.html

**先例**：见 §4 表中逐条 URL。

**交叉核对用的第三方页面**（只用来对照推测，不作依据）：SSLab Conference Deadlines，https://sslab.skku.edu/deadlines.html（所有 2027 条目都标 expected）。
