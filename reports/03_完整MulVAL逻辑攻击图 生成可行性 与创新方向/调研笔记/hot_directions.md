# Hot (2024–2026) ML directions that can anchor a paper on learning to generate complete MulVAL logical attack graphs from real dynamic network data

Scope note (2026-11-13). This file deliberately does **not** repeat the material already verified in `ML逻辑攻击图 OpenReview 相关工作调研/neurosymbolic_incremental.md` (GNN↔Datalog correspondence, NBFNet/ULTRA/Scallop/DeepProbLog, CLRS/Discrete NAR/Softmax-dispersion, TGB/TILP/EdgeBank, D-VAE/DAGNN/LayerDAG/ConStruct/DiGress, McCauley ICML 2024) or in `Agent攻击图 超博弈 方向建议/direction_scan.md` (security-side directions and crowdedness). Those papers appear below only as one-line cross-references. "Verified" means an official proceedings, conference virtual-site or publisher/DOI page lists the paper. Citation counts are OpenAlex `cited_by_count` values retrieved 2026-11-13. They are **lower bounds**, because OpenAlex sometimes splits arXiv and proceedings versions, and they are only a relative momentum signal. Semantic Scholar returned HTTP 429, so no S2 counts are included. MulVAL vocabulary used in the inferences (primitive facts such as hacl/vulExists/networkServiceInfo; derived predicates such as execCode/netAccess/canAccessHost; AND = rule instance, OR = derived fact, LEAF = primitive fact) follows the researcher's own description and the [MulVAL project page](https://people.cs.ksu.edu/~xou/mulval/).

---

## D1. LLM + symbolic reasoning: LLMs ground raw logs, flows and configs into logic facts or programs, and a solver or Datalog engine executes them

### Takeaway
The pattern "LLM translates, solver executes" is well established: Logic-LM, LINC and SatLM in 2023. In 2024–2025 it moved in two directions. One is **verifying the translation itself** (SymbCoT ACL 2024, CLOVER ICLR 2025). The other is **security and program-analysis settings**, where the LLM infers specifications or facts and a classic engine (CodeQL, a theorem prover) does the exact reasoning (IRIS ICLR 2025, LLMDFA NeurIPS 2024). Every paper names grounding/translation as the bottleneck. For MulVAL this is the most natural way to keep the graph *complete by construction*. The ML contribution must therefore sit in the grounding step and how it is trained or verified, not in the derivation.

### Cited Findings
**What it is / foundational (2023, pre-window background)**
- **"Logic-LM: Empowering Large Language Models with Symbolic Solvers for Faithful Logical Reasoning"**. Findings of EMNLP 2023. An LLM translates the problem into a symbolic formulation and a deterministic solver performs inference. The repo README reports +39.2% over standard prompting and +18.4% over CoT on average. — [ACL Anthology](https://aclanthology.org/2023.findings-emnlp.248); [GitHub](https://www.github.com/teacherpeterpan/Logic-LLM)
- **"LINC: A Neurosymbolic Approach for Logical Reasoning by Combining Language Models with First-Order Logic Provers"**. EMNLP 2023 main, Outstanding Paper. The LLM is a semantic parser into FOL and Prover9 does the deduction. Error analysis shows LINC and CoT fail in complementary ways. — [ACL Anthology](https://aclanthology.org/2023.emnlp-main.313); [arXiv](https://arxiv.org/abs/2310.15164v2)
- **"SatLM: Satisfiability-Aided Language Models Using Declarative Prompting"**. NeurIPS 2023. The LLM writes a declarative specification that an automated theorem prover solves. It reports a 23% gain on a hard GSM subset across 8 datasets. — [NeurIPS virtual](https://neurips.cc/virtual/2023/poster/71537)

**Accepted 2024–2026 anchors**
- **"Faithful Logical Reasoning via Symbolic Chain-of-Thought"** (SymbCoT). ACL 2024 long, pp. 13326–13365. It translates context to symbolic form, plans with symbolic rules, and **uses a verifier to check both the translation and the reasoning chain**. — [ACL Anthology](https://aclanthology.org/2024.acl-long.720)
- **"Divide and Translate: Compositional First-Order Logic Translation and Verification for Complex Logical Reasoning"** (CLOVER). ICLR 2025. The LLM parses sentences into logical dependency structures and translates them compositionally. **SAT-based verification** (logical consistency; disproving by counter-interpretation) picks the most reliable formula among alternative translations. It reports SOTA on 7 benchmarks. — [ICLR virtual](https://iclr.cc/virtual/2025/poster/31268); [ICLR proceedings PDF](https://proceedings.iclr.cc/paper_files/paper/2025/file/3e592c571de69a43d7a870ea89c7e33a-Paper-Conference.pdf)
- **"IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities"**. ICLR 2025. The LLM infers taint specifications and does contextual analysis, and CodeQL performs whole-repository analysis. On CWE-Bench-Java (120 vulnerabilities), CodeQL finds 27 and IRIS+GPT-4 finds 55, with a 5-point better false-discovery rate and 4 previously unknown vulnerabilities. (arXiv v1 reported 69; use the ICLR figure.) — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html); [arXiv](https://arxiv.org/abs/2405.17238v1)
- **"LLMDFA: Analyzing Dataflow in Code with Large Language Models"**. NeurIPS 2024 poster. It decomposes the task. The LLM writes code that delegates exact subtasks to a parsing library and to an automated theorem prover (path feasibility), and few-shot CoT summarizes per-function dataflow facts. Average precision 87.10%, recall 80.77%. — [NeurIPS virtual](https://neurips.cc/virtual/2024/poster/95227); [arXiv](https://arxiv.org/abs/2402.10754v2)
- **"Position: LLMs Can't Plan, But Can Help Planning in LLM-Modulo Frameworks"**. ICML 2024 position paper, PMLR 235:22895–22907. LLMs are approximate knowledge sources and candidate generators, paired with **external model-based verifiers that back-prompt**. LLMs can also "guess … domain models" and translate formats. — [ICML virtual](https://icml.cc/virtual/2024/poster/33965); [mlanthology](https://mlanthology.org/icml/2024/kambhampati2024icml-position)
- Grounding raw logs (SE venue, relevant as a pipeline component): **"LILAC: Log Parsing using LLMs with Adaptive Parsing Cache"**. FSE 2024 (PACMSE vol. 1). In-context learning plus an adaptive template cache cuts LLM queries "by several orders of magnitude" and improves on SOTA by 69.5% on average. — [FSE 2024 program](https://2024.esec-fse.org/details/fse-2024-research-papers/13/LILAC-Log-Parsing-using-LLMs-with-Adaptive-Parsing-Cache); [arXiv](https://arxiv.org/pdf/2310.01796)

**Momentum signals**
- OpenAlex citations: Logic-LM 432, LLM-Modulo 248, SymbCoT 204, IRIS 198, LINC 167, SatLM 45, LLMDFA 30, CLOVER 21 (table in final section).
- Work that turns natural language into Datalog/ASP for a logic engine appears mainly in 2025 logic-programming workshops (CEUR), e.g. an ICLP 2025 workshop paper on LLM semantic parsing into Datalog predicates. This comes from a search summary and I did not open it. — [CEUR Vol-4117](https://ceur-ws.org/Vol-4117/paper_aspocp_4.pdf)
- Prior notes in this project found LLM-assisted MulVAL *rule writing* only as a self-reported ESORICS 2026 workshop preprint (Stevanovic & Wachter). There the LLM writes rules or facts and MulVAL/XSB still derives. — local: `ML逻辑攻击图 OpenReview 相关工作调研/security_venues_prior_work.md`

### Inferences
- **Concrete combination.** Raw evidence (Zeek/NetFlow windows, firewall/ACL configs, scanner output, auth logs) is turned by an LLM or a small fine-tuned extractor into typed MulVAL primitive facts with confidences: hacl from observed flows *and* configs, networkServiceInfo from banners and flows, vulExists/vulProperty from scanner output plus CVE text. MulVAL/XSB (or Soufflé) then derives the **complete** AND/OR graph. The learned part is trained or checked with **derivation-aware verification**:
  - (a) CLOVER-style consistency checks across alternative fact sets. Flow-observed hacl must not contradict a config-derived deny, which is a SAT/Datalog integrity constraint.
  - (b) IRIS-style division of labour: the LLM proposes vulnerability-effect specifications, and the engine does the exact closure.
  - (c) LLM-Modulo back-prompting. When the engine finds an unsupported goal or a dangling precondition, it returns the missing body atoms to the extractor.
- **Innovation claim it enables.** "MulVAL is exact only on exact inputs. We learn the *grounding* from raw dynamic telemetry, keep derivation exact, and show graph-level gains: node/edge F1 vs. a cyber-range ground-truth graph and goal-fact recall. We also show that derivation-aware verification fixes extraction errors that matter downstream." A sharper ML claim is **active fact verification**: choose which uncertain facts to re-check by their influence on goal nodes, which is cheap to compute from the derivation graph.
- **Risks.**
  - (i) Reviewers may see it as an LLM pipeline paper unless there is a learning-theoretic or algorithmic core.
  - (ii) Real ground-truth graphs are scarce, so a cyber range or replayed attack dataset is needed.
  - (iii) Competition from security-venue LLM+MulVAL pipelines has started (2026 workshop).
  - (iv) LLM cost on high-rate flows. LILAC-style caching or templating is needed, and flows are structured anyway, so an LLM is mainly needed for configs and CVE text.

### Gaps
- No accepted ML-venue paper was found where an LLM's extracted facts feed a **Datalog** engine for security reasoning. IRIS uses CodeQL, which is Datalog-based QL, so it is the closest. I did not verify that CodeQL's evaluation is described as Datalog in the IRIS paper itself.
- AnyGraph/OpenGraph-style LLM-graph work and "program-aided reasoning" (PAL) were not re-verified here.

---

## D2. Graph foundation models and zero-shot transfer across graphs (incl. KG foundation models and relational deep learning)

### Takeaway
GFMs are a hot, well-funded direction. There is an ICML 2024 position paper, NeurIPS 2024 and ICML 2025 papers, a TPAMI 2025 survey and a dedicated ICML 2026 workshop. **KG foundation models (ULTRA → UltraQuery → expressivity theory) are the best-founded sub-line**, and they are the one that matters for logical derivations. MulVAL facts are **n-ary**, however (netAccess(H,Proto,Port), execCode(H,User)), while KGFMs are built on binary relations. Relational deep learning (RelBench) offers a second route: raw configuration and log tables can be learned from directly.

### Cited Findings
**Accepted 2024–2026 anchors**
- ULTRA, "Towards Foundation Models for Knowledge Graph Reasoning". ICLR 2024 (see prior notes). — [OpenReview](https://openreview.net/forum?id=jVEoydFOl9)
- **"A Foundation Model for Zero-shot Logical Query Reasoning"** (UltraQuery). NeurIPS 2024. It zero-shot answers complex logical queries on any KG, with projection operators taken from a pretrained inductive KG-completion model. SOTA on 15 of 23 datasets; it adds 11 inductive query datasets. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2024/hash/616521c3cf15f9f7018565c427d40e3b-Abstract.html)
- **"How Expressive are Knowledge Graph Foundation Models?"**. ICML 2025 (PMLR 267). A KGFM's expressive power depends on the **relation motifs** used to learn relation representations. Most models use binary motifs, and richer motifs (e.g., triples of relations) are strictly more expressive and help empirically. — [ICML virtual](https://icml.cc/virtual/2025/poster/44147); [mlanthology](https://mlanthology.org/icml/2025/huang2025icml-expressive)
- **"GFT: Graph Foundation Model with Transferable Tree Vocabulary"**. NeurIPS 2024. Message-passing computation trees, quantized into a discrete vocabulary, are the transferable unit. Node, link and graph tasks become computation-tree classification. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2024/hash/c23ccf9eedf87e4380e92b75b24955bb-Abstract.html)
- **"Position: Graph Foundation Models are Already Here"**. ICML 2024, PMLR 235:34670–34692. It takes a "graph vocabulary" view of transferable units and poses open questions on scaling laws and invariance. — [mlanthology](https://mlanthology.org/icml/2024/mao2024icml-position); [arXiv](https://arxiv.org/html/2402.02216v3)
- **"RelBench: A Benchmark for Deep Learning on Relational Databases"**. NeurIPS 2024 Datasets & Benchmarks. It has 7 databases, 30 tasks and chronological splits. Rows become nodes and primary/foreign-key links become edges, and GNNs cut human work by more than 10× vs. expert feature engineering. A RelBench v2 appeared at the ICLR 2026 DATA-FM workshop, per the project page. — [NeurIPS virtual](https://neurips.cc/virtual/2024/poster/97659); [Stanford STAR page](https://star-project.stanford.edu/relbench)
- Survey: Liu et al., arXiv 2310.11829 ("Towards Graph Foundation Models: A Survey and Beyond"). OpenAlex resolves it to **"Graph Foundation Models: Concepts, Opportunities and Challenges", IEEE TPAMI 2025**, DOI 10.1109/TPAMI.2025.3548729. That status rests on the OpenAlex/DOI record only; I did not open the IEEE page. — [DOI](https://doi.org/10.1109/TPAMI.2025.3548729); [arXiv](https://arxiv.org/abs/2310.11829v3)

**Not accepted / unverified (do not cite as accepted)**
- "GraphAny: A Foundation Model for Node Classification on Any Graph". arXiv 2405.20445, last revised Apr 2025 (v5). No venue found. — [arXiv](https://arxiv.org/abs/2405.20445)
- Security entry point: "Designing a reliable lateral movement detector using a graph foundation model" (Larroche, ANSSI). arXiv 2504.13527. The author claims SOTA with no domain-specific training. Venue not verified. — [arXiv](https://arxiv.org/pdf/2504.13527)

**Momentum signals**
- First GFM workshop at WWW 2024 — [AMiner record](https://aminer.org/pub/66416bfe01d2a3fbfce2c9b7/the-st-international-workshop-on-graph-foundation-models-gfm). ICML 2025 expo talk "Graph Foundation Models: Thoughts and Results" (Perozzi, Galkin) — [ICML](https://icml.cc/virtual/2025/46783). **ICML 2026 workshop "Graph Foundation Models: A New Era for Graph Machine Learning"**, Seoul, Jul 10–11 2026, organizers including Leskovec, Galkin and Zitnik — [workshop site](https://sites.google.com/view/gfmicml-2026); [ICML](https://icml.cc/virtual/2026/workshop/54057).
- OpenAlex: TPAMI survey 217, ULTRA ≥70, RelBench 48, Position 41, GFT 19, UltraQuery 13, KGFM-expressivity 6.

### Inferences
- **Concrete combination.** Pretrain a *relation-agnostic, n-ary* KG foundation model on (network-state facts → MulVAL derived facts) pairs from many synthetic and real networks. Then test zero-shot on (a) unseen networks and (b) **rule-set variants**: new interaction rules, new vulnerability-effect predicates, cloud/container extensions. The engine needs a hand-written rule for each variant; the FM only needs the facts and a few labeled derivations. Two implementation routes:
  - (i) Reify n-ary facts into a hypergraph or star-expansion and use an ULTRA/UltraQuery-style relation graph whose motifs cover the shapes of MulVAL rule bodies. The ICML 2025 expressivity result implies that binary motifs cannot distinguish some rule patterns, which gives a theory hook.
  - (ii) A RelBench-style relational model over raw tables (hosts, interfaces, services, flows, accounts, scanner findings) that predicts derived facts *without* explicit fact extraction.
- **Innovation claim.** "First foundation-style model for logical attack-graph derivation that transfers zero-shot across networks *and* rule extensions, with an expressivity characterization of which MulVAL rule shapes are capturable by which motif sets."
- **Risks.**
  - (i) "Why not just run MulVAL on the new network?" On clean facts the engine wins. The claim only stands with noisy or incomplete inputs, unknown rules, or raw-table inputs.
  - (ii) GFM claims need many diverse real networks, which is hard for a first paper.
  - (iii) The n-ary-to-binary reification can break the motif expressivity guarantees.
  - (iv) GFM hype may make reviewers demand large-scale pretraining.

### Gaps
- AnyGraph and OpenGraph acceptance status was not checked.
- No accepted GFM paper on attack graphs or MulVAL-type derivations was found. The Larroche preprint is the only security GFM item retrieved.
- No count of accepted GFM papers per venue was possible.

---

## D3. Neural algorithmic reasoning and size/depth generalization (learning a fixpoint reasoner that extrapolates)

### Takeaway
The core NAR anchors (CLRS, Discrete NAR ICML 2025, "Softmax is not Enough" ICML 2025, EpiGNN ICLR 2025) are already in the prior notes. **New 2024–2025 additions are fixed-point and looped architectures**: Deep Equilibrium Algorithmic Reasoning (NeurIPS 2024), Looped Transformers for Length Generalization (ICLR 2025) and Positional Attention (ICML 2025). They map directly onto "iterate rule application to a fixpoint for an unknown number of rounds". Momentum is steady but niche: low citation counts except for the looped-Transformer line.

### Cited Findings
- **"Deep Equilibrium Algorithmic Reasoning"** (DEAR). NeurIPS 2024. Algorithm outputs are treated as **fixed points** of a GNN and found by solving an equilibrium equation, so no ground-truth step count is needed at training or test time. Evaluated on CLRS-30. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2024/hash/3b1675de6b49cc00084374213f8c38ae-Abstract.html)
- **"Looped Transformers for Length Generalization"**. ICLR 2025. Looped Transformers with an **adaptive number of steps** significantly improve length generalization on tasks with known iterative solutions (n-RASP-L), without intermediate supervision. — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/25cc3adf8c85f7c70989cb8a97a691a7-Abstract-Conference.html)
- **"Positional Attention: Expressivity and Learnability of Algorithmic Computation"**. ICML 2025, PMLR 267:2335–2390. Positional Transformers simulate the MPC model with only a logarithmic depth overhead and generalize better OOD on position-dependent algorithmic tasks. — [PMLR](https://proceedings.mlr.press/v267/back-de-luca25a.html)
- Cross-reference (prior notes): "Discrete Neural Algorithmic Reasoning", ICML 2025 — [PMLR](https://proceedings.mlr.press/v267/rodionov25a.html); "Softmax is not Enough (for Sharp Size Generalisation)", ICML 2025 — [PMLR](https://proceedings.mlr.press/v267/velickovic25a.html); EpiGNN, ICLR 2025 — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/6590cb829f5ffef50050f3e5845fbb4c-Abstract-Conference.html).
- Unverified venue: "Graph neural networks extrapolate out-of-distribution for shortest paths" (Nerem, Chen, Dasgupta, Wang), arXiv 2503.19173. A sparsity-regularized GNN that minimizes the loss within ε implements Bellman-Ford with O(ε) error, giving provable size extrapolation. — [arXiv](https://arxiv.org/abs/2503.19173v1)
- Momentum: OpenAlex citations are Looped Transformers 77, Positional Attention 6, DEAR 2. I found no dedicated NAR workshop in 2025–2026 in this pass.

### Inferences
- **Concrete combination.** Build the processor to align with **semi-naive Datalog evaluation**. Each processor step is one round of applying the 34 Horn rules to the current fact frontier, with MulVAL's derivation trace (round in which each derived fact first appears) as CLRS-style hints. Run it to equilibrium (DEAR) or with adaptive loop counts (Looped Transformers), using discrete states (Discrete NAR) or max aggregation (Softmax-dispersion result). Test on networks 10–100× larger and on deeper multi-hop chains (execCode → netAccess → execCode). The model can be differentiable, which D6 and D11 need.
- **Innovation claim.** "A learned fixpoint reasoner for a *fixed, recursive, n-ary* Horn program that is provably exact on clean facts (discrete states) and degrades gracefully on noisy facts, with size and depth extrapolation." It is novel relative to NAR because the target is a real 34-rule program with n-ary predicates and AND/OR provenance, not a textbook algorithm.
- **Risks.** This is the "thin claim" flagged earlier: the exact engine is polynomial and fast on clean facts. NAR alone does not answer "why learn?". It should be the *engine inside* D6 or D5, not the headline. The prior notes already list the reviewer counter-evidence (Paradox, R-GCN unsound rules).

### Gaps
- Nerem et al.'s venue is unverified.
- No 2024–2026 NAR paper on Datalog/Horn programs with n-ary predicates was found.

---

## D4. Constrained / structured graph generation (DAG and typed-graph generators with hard constraints; proof-graph generation)

### Takeaway
Discrete diffusion and flow matching for graphs is active: DeFoG was an ICML 2025 oral and builds on Discrete Flow Matching, NeurIPS 2024. Autoregressive sequence generators (G2PT, ICML 2025) add RL and rejection-sampling post-training for goal-directed generation. Constraint satisfaction is the frontier: ConStruct (NeurIPS 2024) for graphs, and Constrained Discrete Diffusion (NeurIPS 2025) for sequences, with zero violations. **No accepted work generates rule-valid derivation/proof DAGs.** Free-form generation of a MulVAL graph is only justified when the output is a *distribution* over graphs, such as plausible graphs under incomplete observation or the attacker's perceived graph.

### Cited Findings
- **"DeFoG: Discrete Flow Matching for Graph Generation"**. ICML 2025 **oral**, PMLR 267. Training is disentangled from sampling. It respects graph symmetries, reaches SOTA on synthetic, molecular and pathology graphs, and beats most diffusion models with 5–10% of their sampling steps. — [PMLR](https://proceedings.mlr.press/v267/qin25d.html); [ICML oral](https://icml.cc/virtual/2025/oral/47238)
- **"Discrete Flow Matching"** (Gat et al.). NeurIPS 2024 main track. A discrete flow paradigm with a broad family of probability paths, scaled to 1.7B-parameter code models. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2024/hash/f0d629a734b56a642701bba7bc8bb3ed-Abstract.html)
- **"Graph Generative Pre-trained Transformer"** (G2PT). ICML 2025. Graphs are represented as **sequences of node sets and edge sets** and generated autoregressively. Goal-oriented generation uses rejection-sampling fine-tuning and RL, and molecular validity is close to 100%. — [ICML virtual](https://icml.cc/virtual/2025/poster/45870); [arXiv](https://arxiv.org/pdf/2501.01073)
- **"Constrained Discrete Diffusion"**. NeurIPS 2025 main track. A differentiable constrained-optimization projection is embedded in discrete-diffusion sampling, with zero constraint violations on toxicity-controlled text, property-constrained molecules and instruction-constrained completion. Sequences only, not graphs. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2025/hash/124c1cc9f7750f512ed81cdbf2fd5bf5-Abstract-Conference.html)
- Cross-reference (prior notes): ConStruct, NeurIPS 2024, keeps hard constraints such as acyclicity throughout diffusion — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2024/hash/f82385b8804009f9a81e1a30f1ff14e3-Abstract-Conference.html). LayerDAG, ICLR 2025 Spotlight, generates layer by layer, "logical dependencies", DAGs up to 400 nodes — [OpenReview](https://openreview.net/forum?id=kam84eEmub).
- Under review only: a constraint-guided discrete-diffusion generator for hierarchical industrial graphs with 7 hard rules (degree limits, acyclic flow, place–transition alternation). It is a CEUR extended abstract stating "submitted to NeurIPS 2025", so it does **not** count as accepted. — [CEUR Vol-4087](https://ceur-ws.org/Vol-4087/paper7.pdf)
- Momentum: OpenAlex citations are Discrete Flow Matching 129, DeFoG 38, CDD 22, G2PT 12.

### Inferences
- **Concrete combination.** Generate the AND/OR graph **layer by layer by derivation depth**. Layer k contains the OR nodes first derivable at round k and the AND nodes (rule instances) that produce them, as in LayerDAG. Hard constraints come from the rule grammar:
  - every AND node's parents must instantiate *exactly* the body atoms of one of the 34 rules, with consistent variable bindings;
  - every OR node needs at least one AND parent unless it is a leaf;
  - leaves are primitive facts.

  The grammar can be enforced with ConStruct-style projection, CDD-style projected sampling, or grammar-constrained G2PT-style sequence decoding. DeFoG/discrete flow matching then samples **posterior distributions over attack graphs** given partial telemetry.
- **Innovation claim.** "A generative model of *rule-valid* logical attack graphs with soundness guaranteed by constrained sampling. It is the first to represent *uncertainty over the whole derivation structure*, e.g., unobserved hacl or vulnerability facts, and it supplies samples of an attacker-perceived graph G_A for the hypergame follow-up."
- **Risks.**
  - (i) The prior notes recommend *classification over a candidate derivation hypergraph* because the candidate graph is enumerable. Generation must justify itself by modelling distributions or missing leaves.
  - (ii) Rule-instance validity involves variable bindings (joins), which is much harder than planarity or acyclicity constraints.
  - (iii) Scale: graph generators are evaluated on hundreds of nodes, while enterprise MulVAL graphs can be far larger.
  - (iv) Evaluation metrics for "distribution over derivation graphs" are not standard.

### Gaps
- No accepted 2024–2026 ML paper on proof-graph / derivation-DAG generation with rule semantics was found; PRover/ProofWriter-style NLP work is pre-2024.
- Maximum graph sizes for DeFoG and G2PT were not retrieved.

---

## D5. Temporal knowledge-graph forecasting and dynamic graph learning (predicting next-window derived facts / attack graphs)

### Takeaway
Benchmarks drive this direction (TGB 2.0, NeurIPS 2024 D&B; TGB-Seq, ICLR 2025), and both deliver the same lesson: **simple heuristics are competitive and memorization inflates results**. LLM-generated temporal rules (LLM-DA, NeurIPS 2024) are the hot neuro-symbolic sub-line. Forecasting next-window attack graphs is a capability an exact engine **cannot** provide without future facts, so it is the cleanest answer to "why learn MulVAL?".

### Cited Findings
- **"TGB 2.0: A Benchmark for Learning on Temporal Knowledge Graphs and Heterogeneous Graphs"**. NeurIPS 2024 D&B. A summary reports 8 new datasets across 5 domains with up to 53M edges. Edge-type information is crucial, **simple heuristic baselines are often competitive**, and most methods fail to run on the largest datasets. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2024/hash/fda026cf2423a01fcbcf1e1e43ee9a50-Abstract.html)
- **"TGB-Seq Benchmark: Challenging Temporal GNNs with Complex Sequential Dynamics"**. ICLR 2025. Existing datasets have excessive repeated edges, so models score by memorizing. With low repeat rates, DyGFormer and CAWN fail, memory-based models (JODIE, DyRep, TGN) do relatively well, and methods generally degrade significantly. — [ICLR virtual](https://iclr.cc/virtual/2025/poster/30756); [mlanthology](https://mlanthology.org/iclr/2025/yi2025iclr-tgbseq/)
- **"Large Language Models-guided Dynamic Adaptation for Temporal Knowledge Graph Reasoning"** (LLM-DA). NeurIPS 2024. LLMs extract temporal logical rules from history, and a dynamic-adaptation step updates the rules with the latest events, with no LLM fine-tuning. — [NeurIPS virtual](https://neurips.cc/virtual/2024/poster/96116); [proceedings PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/0fd17409385ab9304e5019c6a6eb327a-Paper-Conference.pdf)
- Cross-reference (prior notes): TGB, NeurIPS 2023 D&B; TILP, ICLR 2023; Neural Datalog Through Time, ICML 2020, a temporal deductive database with neural fact states — [PMLR](https://proceedings.mlr.press/v119/mei20a.html).
- Unverified track: "Are Large Language Models Good Temporal Graph Learners?" appears on the NeurIPS 2025 virtual site. Main track vs. workshop was not verified. — [NeurIPS virtual](https://nips.cc/virtual/2025/127692)
- Momentum: Temporal Graph Learning Workshop @ NeurIPS 2023 — [NeurIPS virtual](https://neurips.cc/virtual/2023/76421). A secondary blog reports submissions tripled to 35 accepted papers — [blog](https://mirror.xyz/0x06AEf1a2C13729bFc302ABB02bF6f92FeC42f87c/lx3Bsm6T_qZNHXIcShaMiw1SbN0vLjhsBfoMFpTPSgQ). A TGL workshop ran on Aug 4 2025; its host conference was not confirmed in the snippet. — [site](https://sites.google.com/view/tgl-workshop-2025). OpenAlex citations are LLM-DA 70, TGB 2.0 28, TGB-Seq 9.

### Inferences
- **Concrete combination.** Build per-window network states from real dynamic flows (window t: flow-derived hacl, services, accounts, scanner deltas) and run MulVAL per window, giving a sequence of AND/OR graphs G_1…G_T. Then **forecast G_{t+1}**, i.e. which derived facts (execCode(h,u), netAccess(h,p,port)) will become derivable. Two forecasting designs:
  - (a) **Derivation-consistent forecasting.** A temporal model predicts *primitive-fact deltas* (new flows/hacl, newly exposed services, newly disclosed vulnerabilities), possibly via LLM-DA-style temporal rules. These deltas are pushed through MulVAL, exactly or probabilistically (D6). Forecasts are then closed under the 34 rules by construction.
  - (b) A direct temporal-GNN forecast of derived facts, with a rule-consistency regularizer.
- **Innovation claim.** "Forecasting future logical attack graphs from real dynamic network telemetry. Forecasts are guaranteed consistent with MulVAL semantics, and we release a TGB-style dynamic attack-graph benchmark with persistence/EdgeBank-style baselines." The benchmark can be a NeurIPS D&B paper on its own.
- **Risks.**
  - (i) Persistence (carry G_t forward) may be very hard to beat, as TGB 2.0 and TGB-Seq show. Report repeat/novelty-stratified metrics.
  - (ii) Real long-horizon data with ground-truth future compromises is rare. Forecasting *derivability*, rather than actual compromise, avoids label scarcity but must be stated honestly.
  - (iii) Window size and time-split leakage choices are easy to attack.

### Gaps
- No accepted 2024–2026 paper forecasting logical attack graphs or derived Datalog facts over time was found.
- I could not confirm a 2024 or 2026 NeurIPS TGL workshop.

---

## D6. Probabilistic / uncertain neuro-symbolic reasoning (calibrated derived facts from uncertain primitive facts; link to Bayesian attack graphs)

### Takeaway
Probabilistic NeSy is active at ICML, NeurIPS and ICLR 2024–2025 on two fronts. **Scalability**: KLay (ICLR 2025) runs arithmetic circuits on GPUs, and Dolphin (ICML 2025) vectorizes probabilistic Datalog-style programs. **Calibration/dependence**: the independence assumption causes overconfidence (ICML 2024), and NeSy diffusion models fix it (NeurIPS 2025). It has its own PMLR-published conference (NeSy 2025). This is the most natural way to make MulVAL derivations **calibrated under noisy/incomplete facts**. It also resolves a known weakness of Bayesian attack graphs built from MulVAL: **cycles**.

### Cited Findings
- **"On the Independence Assumption in Neurosymbolic Learning"**. ICML 2024, PMLR 235:49078–49097. Assuming conditionally independent symbol probabilities biases networks toward **overconfident** predictions, prevents uncertainty quantification, and produces heavily disconnected minima. — [ICML virtual](https://icml.cc/virtual/2024/poster/34030); [mlanthology](https://mlanthology.org/icml/2024/vankrieken2024icml-independence). A workshop poster rebuttal, "Independence is not the issue", argues the bias comes from independence *plus determinism*. — [poster PDF](https://www.itn.liu.se/~marfa45/wasp/winterconf2025/posters/hakan_karlsson_faronius.pdf)
- **"Neurosymbolic Diffusion Models"** (NeSyDM). NeurIPS 2025 main track. Discrete diffusion models dependencies between symbols while keeping per-step independence for scalability. It reports SOTA accuracy among NeSy predictors and strong calibration, including on rule-based autonomous driving and visual path planning. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2025/hash/c60bd92a01804b7df0540ed7ca2f7c05-Abstract-Conference.html)
- **"KLay: Accelerating Arithmetic Circuits for Neurosymbolic AI"**. ICLR 2025. "Knowledge layers" make irregularly sparse circuits parallelizable on GPUs, with multiple-orders-of-magnitude speedups. It can outperform hand-written CUDA kernels. — [ICLR virtual](https://iclr.cc/virtual/2025/poster/29206); [mlanthology](https://mlanthology.org/iclr/2025/maene2025iclr-klay)
- **"DOLPHIN: A Programmable Framework for Scalable Neurosymbolic Learning"**. ICML 2025, PMLR 267:45461–45483. Symbolic reasoning runs on CPU, while probabilistic computation and gradients are vectorized on GPU. Across 13 benchmarks it is 1.71×–62× faster than baselines, and Scallop, ISED and IndeCateR+ fail to converge on harder tasks. — [PMLR](https://proceedings.mlr.press/v267/naik25a.html)
- Cross-reference (prior notes): Scallop, NeurIPS 2021, a differentiable Datalog with provenance semirings; DeepProbLog, NeurIPS 2018.
- **Bayesian attack graph link (security literature).** MulVAL is the usual generator for Bayesian attack graphs. Graphs from MulVAL "routinely contain cycles", which Bayesian networks cannot represent, so cycle-breaking constructions are proposed (search summary of the cyclic-BAG paper) — [arXiv 2005.06350](https://arxiv.org/pdf/2005.06350); see also [arXiv 1606.09042](https://arxiv.org/pdf/1606.09042). A NIST project document estimates likelihoods with a BN over MulVAL logical evidence graphs — [NIST PDF](https://csrc.nist.gov/CSRC/media/Projects/Measuring-Security-Risk-in-Enterprise-Networks/documents/pnfm_evidence-analysis.pdf). The search found **no ProbLog/Scallop encoding of MulVAL**.
- Momentum: **NeSy 2025**, the 19th International Conference on Neurosymbolic Learning and Reasoning (Santa Cruz, Sep 8–10 2025), published as **PMLR vol. 284**. It had special tracks on neurosymbolic generative models, KGs/ontologies, and trustworthy/interpretable AI. — [PMLR v284](https://proceedings.mlr.press/v284); [UCSC event](https://events.ucsc.edu/event/19th-conference-on-neurosymbolic-learning-and-reasoning-nesy-2025/). OpenAlex citations are modest: Dolphin 8, independence 6, KLay 4.

### Inferences
- **Concrete combination.** Each primitive fact extracted from raw evidence gets a probability, e.g. from a learned extractor, flow-sampling coverage, or scanner false-positive rates. The 34 MulVAL rules run as a **probabilistic Datalog program** (Scallop/Dolphin with top-k-proof provenance, or ProbLog compiled to circuits accelerated by KLay). This yields (a) the full AND/OR graph as the proof structure and (b) **marginal probabilities of every derived fact**. Train the extractor **end-to-end through the rules** using only goal-level supervision, e.g. which hosts were compromised in a cyber-range replay. Use NeSyDM or another dependence-aware model to avoid overconfidence. ProbLog/least-fixpoint semantics handles MulVAL's cyclic derivations soundly, unlike BN-based BAGs that must break cycles.
- **Innovation claim.** "Calibrated, cycle-correct probabilistic logical attack graphs learned from raw dynamic telemetry. The graph is complete by construction w.r.t. MulVAL's rules, the derived-fact probabilities are calibrated (ECE/Brier vs. cyber-range outcomes), and the evidence extractor is trained with only derivation-level weak supervision." This directly answers "what can a learner do that the exact engine cannot": handle noisy and incomplete facts.
- **Risks.**
  - (i) Exact probabilistic inference is #P-hard, and MulVAL graphs for big networks may exceed exact circuits. Needs top-k proofs or approximate provenance, and must report the approximation error.
  - (ii) Calibration needs a ground-truth outcome distribution, i.e. repeated cyber-range runs.
  - (iii) Prior probabilities of facts must be justified, not invented.
  - (iv) NeSy venues are smaller, while NeurIPS/ICLR NeSy papers need strong ML novelty, e.g. dependence-aware grounding or scalable provenance for n-ary recursive programs.

### Gaps
- No accepted paper encoding MulVAL in ProbLog/Scallop was found, so this pairing is a plausible gap but unconfirmed as novel.
- The number of NeSy 2025 accepted papers was not counted from the PMLR v284 page.

---

## D7. Learning-augmented algorithms (predictions + exact verification) and amortized surrogates for expensive solvers

### Takeaway
This is the theory-backed version of "predict, then verify". Dynamic graph algorithms with predictions (SODA 2024) cover **incremental/decremental transitive closure**, the closest algorithmic relative of MulVAL's reachability-heavy derivations. Together with McCauley et al. (ICML 2024, prior notes), it supplies the "consistency/robustness" guarantee language. The LLM-side analogue is the LLM-Modulo framing (ICML 2024). Momentum is solid in TCS and at ICML/NeurIPS, but citation counts are small.

### Cited Findings
- **"On Dynamic Graph Algorithms with Predictions"** (van den Brand, Forster, Nazari, Polak). SODA 2024, pp. 3534–3557. For incremental/decremental **transitive closure** and approximate APSP, given a *predicted* update sequence, it preprocesses in Õ(n^((3+ω)/2)), then updates in Õ(1) and answers queries in Õ(η²) worst case, where η is prediction error. With accurate predictions some algorithms beat OMv-conditional lower bounds. — [DOI](https://doi.org/10.1137/1.9781611977912.126); [arXiv](https://arxiv.org/pdf/2307.09961)
- Cross-reference (prior notes): "Incremental Topological Ordering and Cycle Detection with Predictions", ICML 2024, guarantees consistency, robustness and smoothness — [PMLR](https://proceedings.mlr.press/v235/mccauley24a.html).
- LLM-Modulo (ICML 2024; see D1) is the generate-then-verify framing for LLM generators with model-based verifiers — [ICML virtual](https://icml.cc/virtual/2024/poster/33965).
- IRIS (ICLR 2025; see D1) is an applied instance: the LLM *predicts* specifications and an exact engine executes and verifies — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html).
- Community: a running list of algorithms-with-predictions papers is kept at [algorithms-with-predictions.github.io](https://algorithms-with-predictions.github.io). A 2026 survey preprint (venue unverified) is [arXiv 2609.04787](https://arxiv.org/pdf/2609.04787).
- Amortized-surrogate precedent (prior notes): Beurer-Kellner et al., NeurIPS 2022, a learned network-configuration synthesizer up to 490× faster than SMT.
- OpenAlex citations: SODA 2024 paper 18.

### Inferences
- **Concrete combination.** In the dynamic setting, a learned model predicts the **affected region** Δ of the attack graph after window t → t+1: which derived facts appear or disappear, possibly from forecasted fact deltas (D5). The exact engine then re-derives only inside Δ plus its rule-dependency closure. Every output edge is sound because it is checked against a rule body. Completeness is guaranteed by a fallback (DRed/B-F, or full recomputation) when a verification certificate fails. Complexity is analyzed in terms of prediction error η, as in SODA 2024.
- **Innovation claim.** "Learning-augmented incremental maintenance of logical attack graphs. Output is exact (sound and complete) regardless of prediction quality, cost degrades smoothly with prediction error, and there are measured speedups over DRed/B-F on real dynamic flows." The theory is new because the cited results are for transitive closure or topological order, not n-ary Horn programs.
- **Risks.**
  - (i) If MulVAL/XSB or DRed is already fast at realistic scale, measured speedups may be unimpressive. Need large or high-churn networks.
  - (ii) Proving guarantees for a general Horn program is hard. A restricted fragment, e.g. the reachability core, may be what is provable.
  - (iii) It overlaps with the prior "incremental MulVAL" plan, so novelty must come from the prediction component.

### Gaps
- No accepted 2024–2026 paper on learning-augmented **Datalog** maintenance was found.
- I did not search for amortized-inference surrogates of logic programs specifically, e.g. neural surrogates for ProbLog/Datalog query answering.

---

## D8. World models for agents (learned or code world models used by RL/LLM agents), the attack graph as a world model, and the hypergame connection

### Takeaway
World models are among the hottest 2024–2026 themes. There were dedicated workshops at ICLR 2025 and ICML 2025, and a site for an ICLR 2026 edition. Two sub-lines matter here. **LLM agents with learned world models** (WMA, ICLR 2025) show that abstracting *state transitions* is key. **Code world models** (WorldCoder and GIF-MCTS, both NeurIPS 2024) have an LLM write an executable, editable world model and check it against observed trajectories. A MulVAL program (rules + facts) *is* a symbolic, executable world model of attacker capability. That makes this the natural bridge to the hypergame follow-up (G_D vs. G_A as two world models).

### Cited Findings
- **"Web Agents with World Models: Learning and Leveraging Environment Dynamics in Web Navigation"** (WMA). ICLR 2025. A transition-focused observation abstraction (Hungarian matching of elements across observations, then an LLM description of the differences) trains the world model. It improves policy selection on WebArena/Mind2Web and is 6.8× more cost-efficient and 5.3× more time-efficient than tree search. Ablations show both the world model and the abstraction are critical. — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/a00548031e4647b13042c97c922fadf1-Abstract-Conference.html)
- **"WorldCoder, a Model-Based LLM Agent: Building World Models by Writing Code and Interacting with the Environment"**. NeurIPS 2024. The agent writes a Python program for the transition and reward functions and plans with it. An optimism-under-uncertainty objective drives exploration. It is more sample-efficient than deep RL, more compute-efficient than ReAct, and transfers across environments by editing code. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2024/hash/820c61a0cd419163ccbd2c33b268816e-Abstract.html)
- **"Generating Code World Models with Large Language Models Guided by Monte Carlo Tree Search"** (GIF-MCTS). NeurIPS 2024. Generate/Improve/Fix code search scores candidate world models by how well they predict trajectories. It introduces the Code World Models Benchmark with 18 RL environments. — [NeurIPS virtual](https://neurips.cc/virtual/2024/poster/96309); [proceedings PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/6f479ea488e0908ac8b1b37b27fd134c-Paper-Conference.pdf)
- **Momentum:**
  - ICLR 2025 workshop "World Models: Understanding, Modelling and Scaling" (Apr 28 2025), one of 40 ICLR 2025 workshops — [ICLR blog](https://blog.iclr.cc/?p=861); [workshop site](https://sites.google.com/view/worldmodel-iclr2025).
  - ICML 2025 workshop "Assessing World Models: Methods and Metrics for Evaluating Understanding" (Jul 18 2025) — [ICML virtual](https://icml.cc/virtual/2025/workshop/39967); [site](https://sites.google.com/view/assessingworldmodels/home).
  - An ICLR 2026 world-model workshop submission site exists; I did not open it — [site](https://sites.google.com/view/iclr-2026-workshop-world-model/submit).
  - OpenAlex citations: WMA 69, WorldCoder 64, GIF-MCTS 39.
- **Cyber-specific (not peer-reviewed / preprints):**
  - MITRE "Toward World Models for Network Defense" (FARLAND) generates both cyber actions and their observables as a "network digital twin". It is an abstract on SoS-VO; venue not verified — [SoS-VO](https://sos-vo.org/node/109615).
  - arXiv 2602.13156: an LLM incident-response agent with an internal world model that forecasts alerts and recovery states, runs lookahead tree search, and recalibrates when predictions diverge. Preprint — [arXiv](https://arxiv.org/pdf/2602.13156.pdf).

### Inferences
- **Concrete combination.** Treat the MulVAL program as a **code world model** of the attacker-capability MDP. State = set of derived privilege facts. Action = instantiating an exploit rule (an AND node). Transition = adding the head fact. Learn the *world model* from telemetry WorldCoder/GIF-MCTS-style. An LLM proposes and edits primitive facts, and optionally rule extensions. Candidates are scored by how well the induced graph **predicts observed attack/defense trajectories**, e.g. cyber-range red-team logs or CybORG episodes. The learned graph is then used for planning by RL/LLM blue agents.

  For the hypergame: learn G_D from defender telemetry and *infer* G_A (the attacker's perceived world model) from attacker behaviour, as inverse world-model learning. Deception becomes editing facts in G_A.
- **Innovation claim.** "Logical attack graphs as verifiable, editable world models learned from network telemetry. World-model fidelity is measured by trajectory prediction, following the 'Assessing World Models' agenda, alongside the downstream value of planning with the learned graph." This gives the attack graph a *use*, which defends against the "thin claim" criticism.
- **Risks.**
  - (i) The link to "complete MulVAL graph generation" can look indirect. Keep generation as the core and world-model use as the evaluation.
  - (ii) Needs an agent environment with ground-truth dynamics (CybORG/CAGE, a cyber range).
  - (iii) "World model" is a hype term; reviewers will expect fidelity metrics, not just the label.
  - (iv) LLM code search over large fact bases is costly.

### Gaps
- No accepted 2024–2026 ML-venue paper treating attack graphs as world models was found; cyber items are preprints or abstracts.
- Accepted-paper counts for the world-model workshops were not retrieved.

---

## D9. Test-time adaptation / continual learning under distribution shift in network data

### Takeaway
Graph TTA has accepted anchors, e.g. Matcha (ICLR 2025, structure shift). The security literature knows drift is real (OWAD, NDSS 2023), but **I found no accepted 2025 TTA paper for network intrusion data**; the 2025 items are preprints. This is a weaker stand-alone direction, but MulVAL gives a unique unlabeled signal: **rule consistency**. That makes logic-consistency test-time training a credible add-on.

### Cited Findings
- **"Matcha: Mitigating Graph Structure Shifts with Test-Time Adaptation"**. ICLR 2025. Structure shifts hurt node representations more than attribute shifts. Adapting hop-aggregation parameters improves source models by up to 31.95% alone and by up to 40.61% combined with existing TTA. — [ICLR virtual](https://iclr.cc/virtual/2025/poster/30388); [arXiv](https://arxiv.org/pdf/2410.06976)
- **"Anomaly Detection in the Open World: Normality Shift Detection, Explanation, and Adaptation"** (OWAD). NDSS 2023 (pre-window background). It detects, explains and adapts to normality shift at the distribution level with low labeling cost, including a SCADA deployment. — [NDSS](https://www.ndss-symposium.org/ndss-paper/anomaly-detection-in-the-open-world-normality-shift-detection-explanation-and-adaptation)
- Preprints only: NetGuard (generative active adaptation for drifting/imbalanced NIDS), arXiv 2503.03022, no venue — [arXiv](https://arxiv.org/html/2503.03022v3). FIRCE (conformal drift evaluation), arXiv 2605.01962 — [alphaXiv](https://www.alphaxiv.org/abs/2605.01962.md).
- Cross-reference (prior notes): CGLB, NeurIPS 2022 D&B; topology-aware graph coarsening for continual graph learning, NeurIPS 2024.
- OpenAlex citations: Matcha 11.

### Inferences
- **Concrete combination.** When a learned generator or forecaster is deployed on a new network or a later time period, adapt at test time with a **self-supervised MulVAL-consistency loss**. Predicted derived facts must satisfy all 34 Horn rules given the observed or predicted primitive facts, which requires no labels. This can be combined with Matcha-style structural adaptation.
- **Innovation claim.** "Exact domain rules provide free test-time supervision: logic-consistency TTA for graph models deployed on unseen or drifting networks."
- **Risks.** It is niche, and the gains may be small if the base model already generalizes. It is best as one section of a D5/D6 paper rather than a headline. Showing real shift (topology and flow mix) on real data is essential.

### Gaps
- No accepted 2024–2026 TTA paper on network-flow or provenance graphs was found.
- Temporal-graph TTA papers were not searched separately.

---

## D10 (added). RL with verifiable rewards (RLVR) for LLM reasoning, with MulVAL as the verifier

### Takeaway
RLVR is the most intense 2025–2026 wave. DeepSeek-R1 was published in Nature (2025, about 16.8k OpenAlex citations). NeurIPS 2025 accepted several "synthetic generator + rule-based verifier" logic-reasoning datasets (SynLogic, Enigmata). An attack-graph generator over synthetic networks with MulVAL as an exact verifier fits this template exactly. It is high-momentum but compute-heavy, and it faces known transformer limits on graph search.

### Cited Findings
- **"DeepSeek-R1 incentivizes reasoning in LLMs through reinforcement learning"**. Nature 645:633–638 (2025), DOI 10.1038/s41586-025-09422-z. RL rewards from verifiable tasks (final-answer correctness) induce reasoning without human-labelled traces, and reasoning patterns distil to smaller models. — [arXiv](https://arxiv.org/abs/2501.12948); [Nature Asia press highlight](https://www.natureasia.com/ja-jp/nature/pr-highlights/15345)
- **"SynLogic: Synthesizing Verifiable Reasoning Data at Scale for Learning Logical Reasoning and Beyond"**. NeurIPS 2025 main track. It covers 35 logical task types, each verifiable by simple rules, built for RLVR, and surpasses DeepSeek-R1-Distill-Qwen-32B by 6 points on BBEH. — [NeurIPS proceedings](https://papers.neurips.cc/paper_files/paper/2025/hash/926ec82c83afe07db613956ae48c6700-Abstract-Conference.html)
- **"Enigmata: Scaling Logical Reasoning in Large Language Models with Synthetic Verifiable Puzzles"**. NeurIPS 2025 poster. It has 36 tasks in 7 categories, each with a difficulty-controllable generator and a rule-based verifier, and Qwen2.5-32B-Enigmata surpasses o3-mini-high and o1 on its puzzle benchmarks. — [NeurIPS virtual](https://neurips.cc/virtual/2025/poster/116805); [mlanthology](https://mlanthology.org/neurips/2025/chen2025neurips-enigmata)
- Counter-evidence (prior notes): "Transformers Struggle to Learn to Search", ICLR 2025, on graph-connectivity search — [OpenReview](https://openreview.net/forum?id=9cQB1Hwrtw).
- OpenAlex citations: DeepSeek-R1 16,824; Enigmata 43.

### Inferences
- **Concrete combination.** A synthetic network generator (topologies, services, CVEs, flows) gives unlimited tasks with controllable difficulty: network size, chain depth, noise. The policy LLM reads raw evidence (config snippets, flow summaries, scanner output) and emits (a) primitive facts, (b) a derivation (proof DAG) for each goal, or (c) the full AND/OR graph. **MulVAL computes the reward exactly**: fact-set F1, rule validity of each AND node, coverage of the true derived facts. Train with GRPO-style RLVR and test on unseen real networks. A cheaper variant uses the same verifier at inference time only (LLM-Modulo / best-of-n).
- **Innovation claim.** "Attack-graph derivation as a verifiable-reward reasoning domain: an LLM trained with an exact symbolic verifier generalizes to unseen, real networks and raw evidence formats where hand-written extractors fail." It plugs a security problem into the hottest training paradigm.
- **Risks.**
  - (i) Compute cost of RL on 7B–32B models is heavy for a first paper.
  - (ii) Graphs with thousands of facts exceed comfortable reasoning lengths, and transformers struggle with search (ICLR 2025). Likely only per-goal derivations, not full graphs, are tractable.
  - (iii) The RLVR space is crowded with generic puzzle datasets, so the contribution must be the domain plus generalization evidence.
  - (iv) Reviewers will ask why the LLM should derive at all when MulVAL can. The answer has to be *raw-evidence grounding*, which merges with D1.

### Gaps
- No accepted paper applying RLVR to security reasoning or attack graphs was found; I did not search exhaustively.
- ReSyn (arXiv 2602.20117) and similar generator+verifier preprints have unverified venues.

---

## D11 (added). Decision-focused learning: attack graphs learned for downstream decisions

### Takeaway
Decision-focused learning (DFL) trains predictors by the quality of the decisions they induce, not by prediction accuracy. It has a JAIR 2024 survey and benchmark, about 250 OpenAlex citations. It is the ML framing for "differentiability for downstream decisions" (hardening, decoy placement, hypergame deception). It is best used as an objective inside D6/D3 rather than as a headline.

### Cited Findings
- **"Decision-Focused Learning: Foundations, State of the Art, Benchmark and Future Opportunities"** (Mandi et al.). JAIR 80 (2024) 1623–1701. It reviews gradient-based and gradient-free methods for combining ML with constrained optimization and benchmarks 11 methods on 7 problems; discrete decisions make gradients hard. — [JAIR](https://jair.org/index.php/jair/article/view/15320)
- OpenAlex citations: 250.

### Inferences
- **Concrete combination.** With a differentiable probabilistic attack graph (D6) or a learned fixpoint (D3), train the evidence-to-graph model with a **regret loss for the defender's decision**: choose k patches or firewall changes to minimize P(execCode(goal)), or choose decoy facts in G_A for the hypergame. The loss is backpropagated through the derived-fact probabilities.
- **Innovation claim.** "Decision-focused logical attack graphs: errors that do not change the hardening or deception decision are not penalized, giving better decisions than accuracy-trained graph generators."
- **Risks.** It needs a well-defined downstream optimization and baselines. The DFL machinery adds complexity, and a first paper may not have room for it.

### Gaps
- Only one 2024–2026 anchor (the survey) was collected. No DFL applications to attack graphs or security hardening were searched.

---

## Synthesis: momentum comparison and ranked recommendation of 2–3 combinations

### Takeaway
Rank by (i) whether the direction gives the learner something an exact MulVAL engine **cannot** do, (ii) 2024–2026 momentum, and (iii) feasibility for a first paper. On that basis, the best anchors are:
1. **Probabilistic neuro-symbolic grounding** (D6+D1, with D7 verification): calibrated, complete-by-construction graphs from noisy real telemetry.
2. **Derivation-consistent forecasting of next-window attack graphs** (D5 with a D6/D3 engine, plus a benchmark).
3. **Verifier-in-the-loop LLM derivation** (D10/D1 via LLM-Modulo), as the high-momentum, higher-risk option.

GFMs (D2), world models (D8) and TTA (D9) work best as *evaluation axes* or *follow-up framings* (zero-shot transfer, downstream agent use, logic-consistency adaptation), not as first-paper headlines.

### Cited Findings
**Momentum snapshot.** OpenAlex `cited_by_count`, 2026-11-13, lower bounds. Each row links to the OpenAlex query used.

| Direction | Paper (venue) | OpenAlex cites |
|---|---|---|
| D10 RLVR | DeepSeek-R1 (Nature 2025) | [16,824](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2501.12948) |
| D1 LLM+solver | Logic-LM (Findings EMNLP 2023) | [432](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2305.12295) |
| D11 DFL | DFL survey (JAIR 2024) | [250](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2307.13565) |
| D1/D7 | LLM-Modulo (ICML 2024) | [248](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2402.01817) |
| D2 GFM | GFM survey (TPAMI 2025 per OpenAlex) | [217](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2310.11829) |
| D1 | SymbCoT (ACL 2024) | [204](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2405.18357) |
| D1 | IRIS (ICLR 2025) | [198](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2405.17238) |
| D1 | LINC (EMNLP 2023) | [167](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2310.15164) |
| D4 Graph gen | Discrete Flow Matching (NeurIPS 2024) | [129](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2407.15595) |
| D3 NAR | Looped Transformers (ICLR 2025) | [77](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2409.15647) |
| D5 TKG | LLM-DA (NeurIPS 2024) | [70](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2405.14170) |
| D2 | ULTRA (ICLR 2024) | [70](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2310.04562) |
| D8 World models | WMA (ICLR 2025) | [69](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.13232) |
| D8 | WorldCoder (NeurIPS 2024) | [64](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2402.12275) |
| D2 | RelBench (NeurIPS 2024 D&B) | [48](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2407.20060) |
| D1 | SatLM (NeurIPS 2023) | [45](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2305.09656) |
| D10 | Enigmata (NeurIPS 2025) | [43](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2505.19914) |
| D2 | GFM Position (ICML 2024) | [41](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2402.02216) |
| D8 | GIF-MCTS (NeurIPS 2024) | [39](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2405.15383) |
| D4 | DeFoG (ICML 2025 oral) | [38](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.04263) |
| D1 | LLMDFA (NeurIPS 2024) | [30](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2402.10754) |
| D5 | TGB 2.0 (NeurIPS 2024 D&B) | [28](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2406.09639) |
| D4 | Constrained Discrete Diffusion (NeurIPS 2025) | [22](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2503.09790) |
| D1 | CLOVER (ICLR 2025) | [21](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.08047) |
| D2 | GFT (NeurIPS 2024) | [19](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2411.06070) |
| D7 | Dynamic graph algs w/ predictions (SODA 2024) | [18](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2307.09961) |
| D2 | UltraQuery (NeurIPS 2024) | [13](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2404.07198) |
| D4 | G2PT (ICML 2025) | [12](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2501.01073) |
| D9 TTA | Matcha (ICLR 2025) | [11](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.06976) |
| D5 | TGB-Seq (ICLR 2025) | [9](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2502.02975) |
| D6 Prob. NeSy | Dolphin (ICML 2025) | [8](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.03348) |
| D6 | Independence assumption (ICML 2024) | [6](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2404.08458) |
| D3 | Positional Attention (ICML 2025) | [6](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.01686) |
| D2 | KGFM expressivity (ICML 2025) | [6](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2502.13339) |
| D6 | KLay (ICLR 2025) | [4](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.11415) |
| D3 | DEAR (NeurIPS 2024) | [2](https://api.openalex.org/works?filter=doi:10.48550/arxiv.2410.15059) |

**Workshop and venue signals:**
- GFM workshops at WWW 2024 and ICML 2026 — [ICML 2026 GFM](https://sites.google.com/view/gfmicml-2026)
- World-model workshops at ICLR 2025 and ICML 2025, plus an ICLR 2026 site — [ICLR 2025](https://sites.google.com/view/worldmodel-iclr2025); [ICML 2025](https://icml.cc/virtual/2025/workshop/39967)
- NeSy 2025 in PMLR v284 — [PMLR](https://proceedings.mlr.press/v284)
- TGL @ NeurIPS 2023 — [NeurIPS](https://neurips.cc/virtual/2023/76421)
- RelBench v2 at the ICLR 2026 DATA-FM workshop — [STAR](https://star-project.stanford.edu/relbench)

### Inferences
**Rank 1. "Calibrated neuro-symbolic logical attack graphs from noisy dynamic telemetry" (D6 + D1, with D7-style verification and D9 as an add-on)**

- **Design:**
  - A learned or LLM-assisted extractor turns raw flows, configs and logs into probabilistic MulVAL primitive facts.
  - The 34 rules run unchanged as a probabilistic Datalog program (Scallop/Dolphin; KLay for circuit evaluation). The output is the complete AND/OR graph *and* calibrated marginals for every derived fact.
  - The extractor is trained end-to-end with derivation-level weak supervision (goal facts or compromised hosts from cyber-range replays), using a dependence-aware objective (NeSyDM lesson) to avoid overconfidence.
  - CLOVER/LLM-Modulo-style consistency checks catch contradictory fact sets.
- **Claims that beat "reproducing MulVAL":**
  - (a) robustness to noisy and incomplete facts, which the exact engine lacks;
  - (b) calibrated derived-fact probabilities, measured by ECE/Brier against outcomes;
  - (c) cycle-correct probabilistic semantics, versus BN-based BAGs that must break cycles;
  - (d) generalization to unseen networks for free, because the rules are fixed and only grounding is learned;
  - (e) differentiability for downstream decisions (D11) and for sampling G_A in the hypergame.
- **Evaluation:**
  - graph node/edge F1 and per-predicate soundness/completeness vs. the exact MulVAL graph on ground-truth facts;
  - calibration;
  - robustness curves as noise and missingness vary;
  - unseen-topology splits;
  - scalability vs. exact ProbLog.
- **Venues:** NeurIPS/ICLR (NeSy/probabilistic reasoning), NeSy conference, or AAAI.
- **Main risks:** inference scalability on large graphs (needs top-k proofs or approximate provenance) and the availability of outcome labels.

**Rank 2. "Forecasting next-window logical attack graphs, derivation-consistent by construction" (D5 + Rank-1 engine, or a D3 fixpoint processor)**

- **Design:** a temporal model forecasts primitive-fact deltas from real flow windows (temporal rules à la LLM-DA, or a temporal GNN). The deltas are pushed through exact or probabilistic MulVAL, so forecast graphs always satisfy the rules.
- **Baselines:** persistence/EdgeBank-style carry-over and direct derived-fact forecasting.
- **Second contribution:** release a TGB-style **dynamic attack-graph benchmark** (time-split windows, novelty-stratified metrics).
- **Claim:** something the exact engine cannot do at all. Forecasting needs future facts.
- **Venues:** NeurIPS D&B for the benchmark; KDD/ICLR for the method.
- **Main risks:** strong persistence baselines (TGB 2.0, TGB-Seq) and the question of whether forecasting *derivability* matters operationally. Tie it to the defender's G_D in the hypergame and to proactive hardening.

**Rank 3. "Verifier-in-the-loop LLM attack-graph derivation from raw evidence" (D10 RLVR or the cheaper D1 LLM-Modulo variant, with D2 zero-shot transfer as the evaluation axis)**

- **Design:** a synthetic network generator plus the MulVAL verifier gives unlimited verifiable tasks. An LLM learns to emit facts and derivations from raw evidence, with MulVAL computing rewards, or it is used with best-of-n and back-prompting at inference.
- **Testing:** zero-shot on unseen real networks and evidence formats.
- **Claim:** generalization of grounding and derivation to unseen environments using the hottest training paradigm, with exact verification giving soundness of the accepted outputs.
- **Venues:** ICLR/NeurIPS (LLM reasoning) or a security venue.
- **Main risks:** compute cost; transformer limits on long graph search (so restrict to per-goal derivations); crowded RLVR space; overlap with emerging LLM+MulVAL security work.

**How the ranks fit the hypergame follow-up.** Rank 1's probabilistic graph naturally gives G_D (defender belief from telemetry). Sampling or perturbing low-confidence facts gives candidate G_A, and that is the D8 "attack graph as world model" story for paper 2. Rank 2's forecasts give each player's *anticipated* next game. D4 constrained generation becomes relevant only in paper 2, if distributions over G_A must be generated rather than sampled from fact uncertainty.

**Directions to avoid as first-paper headlines:**
- D3 NAR alone (the thin claim).
- D4 free-form generation (the candidate graph is enumerable; validity involves joins; scale).
- D2 GFM (needs many diverse real networks and large pretraining).
- D9 TTA alone (niche; no security anchor).

### Gaps
- No systematic count of accepted papers per direction at ICLR/ICML/NeurIPS 2025–2026 was possible. Momentum relies on OpenAlex counts (lower bounds, biased toward older papers) and on workshop existence.
- I did not check the ICLR 2026 and ICML 2026 accepted lists systematically for each direction. Some 2026 papers may already occupy parts of Ranks 1–3. An OpenReview keyword sweep ("probabilistic Datalog", "attack graph", "verifiable reward security", "temporal knowledge graph forecasting rules") is the recommended verification step.
- Not verified: AnyGraph, OpenGraph and GraphAny venues; Nerem et al.'s venue; the track of "Are LLMs Good Temporal Graph Learners?"; the host of TGL 2025; the TPAMI status of the GFM survey beyond the OpenAlex/DOI record.
- No public dataset with real dynamic flows *plus* ground-truth MulVAL graphs *plus* attack outcomes was identified in this pass. Feasibility of Ranks 1–2 depends on building one (cyber range or replayed red-team data).
