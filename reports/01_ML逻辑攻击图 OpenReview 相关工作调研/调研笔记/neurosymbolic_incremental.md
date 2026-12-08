# Neuro-symbolic emulation of rule-based (Datalog) inference and incremental/dynamic graph learning: accepted papers at OpenReview-based and adjacent venues

Scope note: verification was done on 2026-11-12, against OpenReview API records, the official NeurIPS/ICLR/PMLR proceedings listings, Crossref DOIs, and proceedings.kr.org / ojs.aaai.org / ijcai.org. "Verified" means one of those official links lists the paper in the stated venue. **Caveat for the writer:** OpenReview also hosts records *imported from dblp* (venueid `dblp.org/...`) and "Public_Article" records. These are bibliographic mirrors, not evidence that OpenReview ran the review. I cite them only where no OpenReview-hosted venue record was retrieved. ★ marks the ~35 core papers. Items without ★ are supporting or baseline references.

---

## Q1. GNN ↔ Datalog/logic correspondence (monotonic / max-sum GNNs, faithful rule extraction, logical expressivity)

### Takeaway
At OpenReview venues the Oxford group (Tena Cucala, Cuenca Grau, Motik, Kostylev, Horrocks) has three accepted papers: ICLR 2022, NeurIPS 2021 and ICLR 2024. The sharpest theory results are at **KR (2022/2023/2024) and AAAI 2024, which are not OpenReview venues**. Together they define "faithfulness" as **soundness/completeness of rules with respect to the model**. They also show that a fixed-depth GNN equals a *bounded* number of rule applications, so it cannot express recursion such as reachability. Recursion needs recurrent or graph-size-dependent GNNs.

### Cited Findings
**OpenReview-hosted, accepted**
- ★ **"The Logical Expressiveness of Graph Neural Networks"** (Barceló, Kostylev, Monet, Pérez, Reutter, Silva). ICLR 2020, accepted (OpenReview record venueid `ICLR.cc/2020/Conference`; presentation type not retrieved). It identified the logics that exactly match constant-depth GNNs relative to first-order-definable properties. It is the foundational logic/GNN correspondence result. — [OpenReview r1lZ7AEKvB](https://openreview.net/forum?id=r1lZ7AEKvB); [ICLR.cc record](https://openreview.net/forum?id=hnd4LgFWsLp); the characterisation is summarised in [Ahvonen et al. NeurIPS 2024 abstract](https://papers.nips.cc/paper_files/paper/2024/hash/bca7a9a0dd85e2a68420e5cae27eccfb-Abstract-Conference.html)
- ★ **"Explainable GNN-Based Models over Knowledge Graphs"** (Tena Cucala, Cuenca Grau, Kostylev, Motik). ICLR 2022 **Poster**. It proposes monotonic GNNs (MGNNs) whose predictions can be explained as Datalog inferences, and extracts a rule set that fully characterises the trained model's transformation. This is the direct template for "a GNN that is provably a Datalog program". — [OpenReview CrCvGNHAIrz](https://openreview.net/forum?id=CrCvGNHAIrz); [ORA summary](https://ora.ox.ac.uk/objects/uuid:5d732bae-b80a-4439-8b4d-918a413a1765)
- ★ **"INDIGO: GNN-Based Inductive Knowledge Graph Completion Using Pair-Wise Encoding"** (Liu, Cuenca Grau, Horrocks, Kostylev). NeurIPS 2021 **Poster**. It encodes the KG "fully into a GNN in a transparent way", so predicted triples are read off the last layer with no scoring function. It targets *inductive* settings with new constants or merged KGs. — [OpenReview m4k66oJFK9P](https://openreview.net/forum?id=m4k66oJFK9P); [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2021/hash/0fd600c953cde8121262e322ef09f70e-Abstract.html)
- ★ **"Faithful Rule Extraction for Differentiable Rule Learning Models"** (Wang, Tena Cucala, Cuenca Grau, Horrocks). ICLR 2024 **poster**. It defines soundness/completeness of extracted rules: the model's outputs on *any* dataset contain, or are contained in, the outputs of the rules. It shows that rules currently extracted from DRUM can be unsound or incomplete, and proposes faithful extraction. It motivates this with "safety-critical contexts" and "compliance with legal requirements". — [OpenReview kBTzlxM2J1](https://openreview.net/forum?id=kBTzlxM2J1); [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2024/hash/40168e00bf87869c5d153e934d8a3602-Abstract-Conference.html)
- ★ **"A Theory of Link Prediction via Relational Weisfeiler-Leman on Knowledge Graphs"** (Huang et al.). NeurIPS 2023 **poster**. It gives relational-WL and logical characterisations of the KG link-prediction GNNs that underlie NBFNet-style models. — [OpenReview 7hLlZNrkt5](https://openreview.net/forum?id=7hLlZNrkt5); [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2023/hash/3eceb70f47690051d6769739fbf6294b-Abstract-Conference.html)
- ★ **"Understanding Expressivity of GNN in Rule Learning"** (Qiu et al.). ICLR 2024, accepted (listed in the official proceedings; presentation type not retrieved). It unifies "GNNs with tail entity scoring", formally describes which rule structures they can learn, and proposes a labeling strategy to learn more rules. — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2024/hash/fc0b0e6ac2da44d5839b13f90625b357-Abstract-Conference.html)
- ★ **"Systematic Relational Reasoning With Epistemic Graph Neural Networks"** (Khalid, Schockaert). ICLR 2025, main conference **poster**. It states that "regular GNNs lack the ability to systematically generalize ... on test graphs requiring longer inference chains" and that rule-learning neuro-symbolic methods have limited scalability or assume single-path answers. EpiGNN reaches SOTA on systematic-reasoning link prediction and introduces multi-path benchmarks. — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/6590cb829f5ffef50050f3e5845fbb4c-Abstract-Conference.html); [ICLR virtual poster](https://iclr.cc/virtual/2025/poster/28252)
- ★ **"Logical characterizations of recurrent graph neural networks with reals and floats"** (Ahvonen et al.). NeurIPS 2024, accepted. Recurrent GNNs with floats match "a rule-based modal logic with counting". With reals they match an infinitary modal logic with counting. Relevant because recursive Datalog (multi-hop derivations) needs recurrence. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2024/hash/bca7a9a0dd85e2a68420e5cae27eccfb-Abstract-Conference.html)

**Not OpenReview venues (KR, AAAI). Accepted and verified by DOI or proceedings page**
- ★ **"On the Correspondence Between Monotonic Max-Sum GNNs and Datalog"** (Tena Cucala, Cuenca Grau, Motik, Kostylev). KR 2023. Each monotonic max-sum GNN equals a Datalog program, possibly with inequalities, applied **once (no fixpoint iteration)**. Monotonic max GNNs correspond to positive Datalog. Because rule application is bounded, these GNNs **cannot express recursive properties such as reachability**. — [KR 2023 proceedings](https://proceedings.kr.org/2023/64/); DOI 10.24963/kr.2023/64 (Crossref); [arXiv 2305.18015](https://arxiv.org/html/2305.18015v3)
- ★ **"Relational Graph Convolutional Networks Do Not Learn Sound Rules"** (Morris, Tena Cucala, Cuenca Grau, Horrocks). KR 2024. Its experiments find no Datalog rule sound for trained R-GCNs, "even though the models often obtain high to near-perfect accuracy". Training variants trade accuracy against the number of sound rules. — [KR 2024 proceedings](https://proceedings.kr.org/2024/84/); [arXiv 2408.10261](https://arxiv.org/pdf/2408.10261)
- **"Bridging Max Graph Neural Networks and Datalog with Negation"** (Tena Cucala, Cuenca Grau). KR 2024, pp. 950–961. It characterises a family of GNN transformations by Datalog with negation-as-failure, reports good KG-completion performance, and extracts programs efficiently to explain predictions. — [KR 2024 proceedings](https://proceedings.kr.org/2024/89/)
- **"Faithful Approaches to Rule Learning"** (Tena Cucala, Cuenca Grau, Motik). KR 2022. It is the earlier soundness/completeness analysis of Neural-LP-style rule extraction. — DOI 10.24963/kr.2022/50 (Crossref); [KR PDF](https://proceedings.kr.org/2022/50/kr2022-0050-tena-cucala-et-al.pdf)
- ★ **"Recurrent Graph Neural Networks and Their Connections to Bisimulation and Logic"** (Pflueger, Tena Cucala, Kostylev). AAAI 2024. It defines recurrent GNNs (iterate until classifications stabilise) and graph-size GNNs, shows a strict expressivity hierarchy, and characterises both in **monadic monotone fixpoint logic**. — [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/29377); DOI 10.1609/aaai.v38i13.29377
- "Weisfeiler and Leman Go Neural: Higher-Order Graph Neural Networks" (Morris et al.). AAAI 2019. WL-expressivity background. — DOI [10.1609/aaai.v33i01.33014602](https://doi.org/10.1609/aaai.v33i01.33014602)

**Not accepted (do not cite as accepted)**
- "Faithful Rule Learning for Tabular Data Cell Completion" (Tena Cucala co-author). **Rejected submission, ICLR 2026** (venueid `ICLR.cc/2026/Conference/Rejected_Submission`). It extends faithful rule extraction to multi-arity relations. — [OpenReview cAL8Gmzb6l](https://openreview.net/forum?id=cAL8Gmzb6l)
- "From Brain Networks to Logical Rules: Monotonic GNNs for Alzheimer's Disease". **NeurIPS 2026 workshop** (Interp4Discovery), not main track. — [OpenReview HiY4iNu0H9](https://openreview.net/forum?id=HiY4iNu0H9)

### Inferences
- MulVAL's interaction rules are recursive: multi-hop compromise chains through execCode → netAccess → execCode. By the KR 2023 result, an L-layer monotonic GNN implements at most a bounded number of rule rounds. A faithful MulVAL emulator therefore needs (a) depth ≥ the maximal derivation depth, or (b) recurrent/fixpoint message passing (AAAI 2024; NeurIPS 2024). Reviewers will expect this to be stated and tested on longer chains than seen in training (the EpiGNN protocol).
- The soundness/completeness definitions of Wang et al. (ICLR 2024) and Morris et al. (KR 2024) transfer directly. Use MulVAL's own output as the reference, so precision ≈ soundness and recall ≈ completeness of the derived facts per derived predicate. Ideally also prove soundness for a monotonic/max architecture class, as in ICLR 2022 / KR 2023.
- The R-GCN result (high accuracy without sound rules) is the most likely reviewer counterexample to "high accuracy ⇒ the model learned MulVAL's rules".

### Gaps
- Presentation type (oral/poster) not retrieved for Barceló et al. ICLR 2020 or Qiu et al. ICLR 2024. OpenReview forum IDs not retrieved for Qiu et al., EpiGNN or Ahvonen et al.: the OpenReview API rate-limited this session (HTTP 429/403), so official proceedings links are used instead.
- No accepted paper was found that applies MGNN/max-sum-GNN ↔ Datalog correspondences to a *fixed, known* rule set such as MulVAL's. The literature targets *learning unknown rules* (KG completion).

---

## Q2. Neural logic / differentiable reasoning (NLM, NTP, DeepProbLog, Scallop, NeuralLP, DRUM, RNNLogic, NBFNet, A*Net, ULTRA, RuleTaker-style transformers)

### Takeaway
Nearly every canonical differentiable-reasoning system is an accepted paper at NeurIPS, ICLR or ICML. The transformer "soft reasoner" line, however, sits at IJCAI and ACL venues, which are not OpenReview. The recent OpenReview-venue papers on transformers (PrOntoQA, Faith and Fate, Transformers Struggle to Learn to Search) are mostly *negative* results on systematic/compositional generalization. Reviewers will use them to question faithfulness.

### Cited Findings
- ★ **"End-to-end Differentiable Proving"** (Rocktäschel, Riedel). NeurIPS 2017. Neural Theorem Provers are a differentiable backward chainer with soft unification. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2017/hash/b2ab001909a8a6f04b51920306046ce5-Abstract.html)
- ★ **"Differentiable Learning of Logical Rules for Knowledge Base Reasoning"** (Neural LP; Yang, Yang, Cohen). NeurIPS 2017. It learns chain rules through differentiable TensorLog operators. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2017/hash/0e55666a4ad822e0e34299df3591d979-Abstract.html)
- ★ **"DeepProbLog: Neural Probabilistic Logic Programming"** (Manhaeve et al.). NeurIPS 2018. It attaches neural predicates to ProbLog (Prolog-family) programs. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2018/hash/dc5d637ed5e62c36ecb73b654b05ba2a-Abstract.html)
- ★ **"Neural Logic Machines"** (Dong et al.). ICLR 2019. It uses tensorised forward-chaining layers over predicates of increasing arity and is evaluated on generalization to larger instances. — [OpenReview B1xY-hRctX](https://openreview.net/forum?id=B1xY-hRctX) (link via [mlanthology ICLR 2019 listing](https://mlanthology.org/iclr/2019/dong2019iclr-neural/)). A follow-up, "Improving Neural Logic Machines via Failure Reflection", is at ICML 2024: [PMLR](https://proceedings.mlr.press/v235/li24f.html)
- **"DRUM: End-To-End Differentiable Rule Mining On Knowledge Graphs"**. NeurIPS 2019. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2019/hash/0c72cb7ee1512f800abe27823a792d03-Abstract.html)
- **"Learning Reasoning Strategies in End-to-End Differentiable Proving"** (CTP; Minervini et al.). ICML 2020 (pre-OpenReview ICML). — [PMLR v119](https://proceedings.mlr.press/v119/minervini20a.html)
- **"RNNLogic: Learning Logic Rules for Reasoning on Knowledge Graphs"** (Qu et al.). ICLR 2021 **Poster**. — [OpenReview tGZu6DlbreV](https://openreview.net/forum?id=tGZu6DlbreV)
- ★ **"Scallop: From Probabilistic Deductive Databases to Scalable Differentiable Reasoning"** (Huang et al.). NeurIPS 2021. A differentiable Datalog built on probabilistic deductive databases, with a provenance framework that tunes reasoning granularity. It "generalizes exact probabilistic reasoning, asymptotically reduces computational cost, and provides relative accuracy guarantees", and scales better than DeepProbLog. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2021/hash/d367eef13f90793bd8121e2f675f0dc2-Abstract.html)
- ★ **"Neural Bellman-Ford Networks: A General Graph Neural Network Framework for Link Prediction"** (Zhu et al.). NeurIPS 2021 **Poster**. It is a path-formulation GNN generalising Bellman-Ford, the architectural basis for reachability-like derivations. — [OpenReview DEsIX_D_vR](https://openreview.net/forum?id=DEsIX_D_vR); [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2021/hash/f6a673f09493afcd8b129a0bcf1cd5bc-Abstract.html)
- **"Neural-Symbolic Models for Logical Queries on Knowledge Graphs"** (GNN-QE; Zhu et al.). ICML 2022. — [PMLR v162](https://proceedings.mlr.press/v162/zhu22c.html)
- ★ **"A\*Net: A Scalable Path-based Reasoning Approach for Knowledge Graphs"** (Zhu et al.). NeurIPS 2023 **poster**. A learned priority function prunes path-based reasoning for scalability. — [OpenReview dAJrxQz1lk](https://openreview.net/forum?id=dAJrxQz1lk); [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2023/hash/b9e98316cb72fee82cc1160da5810abc-Abstract-Conference.html)
- ★ **"Towards Foundation Models for Knowledge Graph Reasoning"** (ULTRA; Galkin et al.). ICLR 2024 **poster**. It transfers zero-shot to unseen graphs and relation vocabularies; an earlier version was a NeurIPS 2023 GLFrontiers workshop paper. — [OpenReview jVEoydFOl9](https://openreview.net/forum?id=jVEoydFOl9)
- **"Neural Compositional Rule Learning for Knowledge Graph Reasoning"** (NCRL). ICLR 2023. — [OpenReview F8VKQyDgRVj](https://openreview.net/forum?id=F8VKQyDgRVj); **"Logical Message Passing Networks with One-hop Inference on Atomic Formulas"**. ICLR 2023. — [OpenReview SoyOsp7i_l](https://openreview.net/forum?id=SoyOsp7i_l) (both via the mlanthology ICLR 2023 listing)
- ★ **"Neural Datalog Through Time: Informed Temporal Modeling via Logical Specification"** (Mei, Qin, Eisner). ICML 2020. It uses "a temporal deductive database to track structured facts over time". Rules prove facts from facts and past events. Each fact has a neural, time-varying state whose topology follows the fact's **provenance**. Datalog encodes domain knowledge as architecture to avoid overfitting to spurious patterns. This is the closest accepted precedent for *Datalog-structured neural models over facts that change in time*. — [PMLR v119](https://proceedings.mlr.press/v119/mei20a.html)
- ★ **"Transformers as Soft Reasoners over Language"** (RuleTaker; Clark, Tafjord, Richardson). IJCAI 2020 (**not OpenReview**). Transformers emulate deductive reasoning over natural-language rule bases. — DOI [10.24963/ijcai.2020/537](https://doi.org/10.24963/ijcai.2020/537)
- **"ProofWriter: Generating Implications, Proofs, and Abductive Statements over Natural Language"**. Findings of ACL-IJCNLP 2021 (not OpenReview). It generates forward-chained implications together with proofs. — DOI [10.18653/v1/2021.findings-acl.317](https://doi.org/10.18653/v1/2021.findings-acl.317); **"FaiRR: Faithful and Robust Deductive Reasoning over Natural Language"**. ACL 2022 (long). Modular, faithful forward-chaining steps. — DOI [10.18653/v1/2022.acl-long.77](https://doi.org/10.18653/v1/2022.acl-long.77)
- ★ **"On the Paradox of Learning to Reason from Data"** (Zhang, Li, Meng, Chang, Van den Broeck). IJCAI 2023 (not OpenReview). BERT can perfectly *represent* forward chaining on SimpleLogic: the authors construct a fixed-parameter BERT simulation of a forward-chaining algorithm. Yet a trained BERT reaches near-perfect in-distribution accuracy while failing on other distributions over the same problem space, because it learns statistical features rather than the reasoning function. — [IJCAI proceedings](https://www.ijcai.org/proceedings/2023/375); DOI 10.24963/ijcai.2023/375
- ★ **"Language Models Are Greedy Reasoners: A Systematic Formal Analysis of Chain-of-Thought"** (PrOntoQA; Saparov, He). ICLR 2023. — [OpenReview qFVVBzXxR2V](https://openreview.net/forum?id=qFVVBzXxR2V) (via the mlanthology ICLR 2023 listing; a dblp record also lists ICLR 2023: [bNMYKlEapr](https://openreview.net/forum?id=bNMYKlEapr))
- **"Faith and Fate: Limits of Transformers on Compositionality"** (Dziri et al.). NeurIPS 2023 **spotlight**. — [OpenReview Fkckkr3ya8](https://openreview.net/forum?id=Fkckkr3ya8)
- ★ **"Transformers Struggle to Learn to Search"** (Saparov et al.). ICLR 2025 **Poster**. It studies graph-connectivity search, essentially a reachability derivation. — [OpenReview 9cQB1Hwrtw](https://openreview.net/forum?id=9cQB1Hwrtw)
- "How Far Can Transformers Reason? The Globality Barrier and Inductive Scratchpad" (Abbe et al.). NeurIPS 2024. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2024/hash/3107e4bdb658c79053d7ef59cbc804dd-Abstract-Conference.html)

### Inferences
- For a GNN-on-MulVAL paper, the most defensible framing uses NBFNet/A\*Net (path/Bellman-Ford alignment) and Scallop / Neural Datalog Through Time (Datalog-structured neural computation). Their accepted precedents argue *scalability* and *domain-knowledge-as-inductive-bias*, not "replacing the reasoner".
- The Paradox paper is the canonical reviewer citation against "the model learned the rules". The rebuttal protocol it implies is to test on *different generating distributions over the same rule set*. For MulVAL that means different topology generators, vulnerability densities and host counts.

### Gaps
- Presentation type (poster/oral) not retrieved for NLM, NCRL, LMPNN and PrOntoQA.
- Scallop also has a PLDI 2023 paper (not an ML venue). I did not verify it in this pass.

---

## Q3. Learning to approximate symbolic reasoners, algorithms and program analyses (neural SAT, neural algorithmic reasoning, learned static analysis): how they argue speed/scalability vs exactness

### Takeaway
The neural algorithmic reasoning (NAR) line, all at ICLR/NeurIPS/ICML, supplies the standard *protocol*: train on small instances, test out-of-distribution on larger ones, often with supervision on intermediate algorithm traces. It also supplies the standard *argument*: algorithmic alignment gives sample efficiency and extrapolation. The networking paper by Beurer-Kellner et al. is the most quotable precedent for "approximate but much faster than the exact symbolic tool". Recent ICML 2025 papers push for **discrete/sharp computation with provable correctness**, because soft models lose sharpness as size grows.

### Cited Findings
- ★ **"Learning a SAT Solver from Single-Bit Supervision"** (NeuroSAT; Selsam et al.). ICLR 2019. Trained only on the SAT/UNSAT bit; evaluated on larger and harder instances than seen in training. — [OpenReview HJMC_iA5tm](https://openreview.net/forum?id=HJMC_iA5tm)
- ★ **"Learning To Solve Circuit-SAT: An Unsupervised Differentiable Approach"** (Amizadeh et al.). ICLR 2019. Learns on **AND/OR/NOT circuit DAGs** with a DAG-recurrent GNN, a structural analogue of AND/OR derivation graphs. — [OpenReview BJxgz2R9t7](https://openreview.net/forum?id=BJxgz2R9t7)
- ★ **"Neural Execution of Graph Algorithms"** (Veličković et al.). ICLR 2020. Supervised imitation of BFS reachability, Bellman-Ford and Prim, evaluated on larger graphs. — [OpenReview SkgKO0EtvS](https://openreview.net/pdf?id=SkgKO0EtvS)
- ★ **"What Can Neural Networks Reason About?"** (Xu et al.). ICLR 2020. Introduces "algorithmic alignment": networks whose structure aligns with the algorithm learn with better sample complexity. — [OpenReview rJxbJeHFPS](https://openreview.net/forum?id=rJxbJeHFPS)
- ★ **"How Neural Networks Extrapolate: From Feedforward to Graph Neural Networks"** (Xu et al.). ICLR 2021 **Oral**. — [OpenReview UH-cmocLJC](https://openreview.net/forum?id=UH-cmocLJC)
- ★ **"Pointer Graph Networks"** (Veličković et al.). NeurIPS 2020 (spotlight per the NeurIPS virtual page). On **dynamic graph connectivity** tasks with edges inserted and removed over time, it generalises to inputs ~5× larger than training. It learns parallelisable disjoint-set-union and link/cut-tree behaviour. This is the closest accepted precedent for *learned incremental reachability maintenance*. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper/2020/hash/176bf6219855a6eb1f3a30903e34b6fb-Abstract.html); [virtual page](https://neurips.cc/virtual/2020/public/poster_176bf6219855a6eb1f3a30903e34b6fb.html)
- ★ **"From Local Structures to Size Generalization in Graph Neural Networks"** (Yehudai et al.). ICML 2021. When local structure depends on graph size, there are "bad" global minima that fit small graphs but fail on large ones. — [PMLR v139](https://proceedings.mlr.press/v139/yehudai21a.html)
- ★ **"The CLRS Algorithmic Reasoning Benchmark"** (Veličković et al.). ICML 2022. A unified benchmark of textbook algorithms, including graph algorithms and dynamic programming. — [PMLR v162](https://proceedings.mlr.press/v162/velickovic22a.html)
- **"Graph Neural Networks are Dynamic Programmers"** (Dudzik, Veličković). NeurIPS 2022. Formalises the GNN–dynamic-programming alignment "well beyond ... Bellman-Ford". — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2022/hash/8248b1ded388fcdbbd121bcdfea3068c-Abstract-Conference.html)
- ★ **"Learning to Configure Computer Networks with Neural Algorithmic Reasoning"** (Beurer-Kellner et al.). NeurIPS 2022. It relaxes the hard synthesis problem to a learnable approximate objective. The learned synthesizer is "up to 490x faster than state-of-the-art SMT-based methods", satisfying on average >93% of requirements. It is "protocol-agnostic ... does not depend on hardcoded rules" and scales to much larger networks. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract-Conference.html)
- ★ **"ProGraML: A Graph-based Program Representation for Data Flow Analysis and Compiler Optimizations"** (Cummins et al.). ICML 2021. Casts data-flow analyses (fixpoint analyses, i.e. Datalog-like) as supervised tasks, with a dataset of programs and analysis labels. It argues "if ML cannot [replicate data flow analyses], then it is insufficiently able to reason about programs". — [PMLR v139](https://proceedings.mlr.press/v139/cummins21a.html)
- **"Learning to Represent Programs with Graphs"** (Allamanis et al.). ICLR 2018. Gated GNNs over program graphs with data-flow edges. — [OpenReview BJOFETxR-](https://openreview.net/forum?id=BJOFETxR-)
- **"Learning Loop Invariants for Program Verification"** (Code2Inv). NeurIPS 2018. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2018/hash/65b1e92c585fd4c2159d5f33b5030ff2-Abstract.html)
- ★ **"Discrete Neural Algorithmic Reasoning"** (Rodionov et al.). ICML 2025. Current neural reasoners "struggle to generalize well on out-of-distribution data". The paper forces execution through finite predefined states and supervises on state transitions, achieving "perfect test scores" and *provable correctness* of the learned algorithm. — [PMLR v267](https://proceedings.mlr.press/v267/rodionov25a.html)
- ★ **"Softmax is not Enough (for Sharp Size Generalisation)"** (Veličković et al.). ICML 2025. Proves that learned softmax circuitry "must disperse as the number of items grows at test time", even for max-finding. It proposes adaptive temperature. — [PMLR v267](https://proceedings.mlr.press/v267/velickovic25a.html)
- Supporting items: "Neural Execution Engines: Learning to Execute Subroutines" (NeurIPS 2020, [proceedings](https://papers.nips.cc/paper_files/paper/2020/hash/c8b9abffb45bf79a630fb613dcd23449-Abstract.html)); "Learning to Execute Programs with Instruction Pointer Attention Graph Neural Networks" (NeurIPS 2020, [proceedings](https://papers.nips.cc/paper_files/paper/2020/hash/62326dc7c4f7b849d6f013ba46489d6c-Abstract.html)); "Enhancing Size Generalization in Graph Neural Networks through Disentangled Representation Learning" (ICML 2024, [PMLR](https://proceedings.mlr.press/v235/huang24ac.html)).

### Inferences
- MulVAL's core derivations (netAccess / canAccessHost closure over hacl) are reachability or transitive-closure-like, which is exactly the BFS/Bellman-Ford family of the NAR papers. A max-aggregation, NBFNet/NEGA-style architecture is the well-precedented choice. Supervising on MulVAL's proof trace is the analogue of CLRS "hints" and of the state-transition supervision in Discrete NAR.
- The Beurer-Kellner paper's reporting format (speedup factor plus % of specification satisfied) is a ready-made template for reporting "speedup vs MulVAL/XSB plus per-predicate fact recall/precision".
- Softmax-dispersion results (ICML 2025) argue for max/min aggregators or discrete states rather than attention when claiming size generalization to large enterprise networks.

### Gaps
- No accepted ML-venue paper was found that learns to approximate a **Datalog program analysis engine** (e.g., Soufflé/Doop points-to) directly. ProGraML (data-flow analyses) is the closest.
- I did not verify a "learned Datalog evaluation" paper at any OpenReview venue.

---

## Q4. Incremental / dynamic / temporal graph learning and incremental Datalog maintenance baselines

### Takeaway
Temporal GNNs (DyRep, TGAT, CAWN, GraphMixer, DyGFormer) and their benchmarks (EdgeBank/negative sampling, TGB) are well established at ICLR/NeurIPS. They model *event streams for link or node prediction*, not *incremental maintenance of derived facts*. I found **no accepted ML-venue paper that compares a learned incremental reasoner with exact incremental Datalog maintenance** (DRed, counting, Backward/Forward). The closest neighbours are Pointer Graph Networks (learned dynamic connectivity), Neural Datalog Through Time (neural states over a temporal deductive database) and ICML 2024 learning-augmented incremental graph algorithms.

### Cited Findings
**Temporal / dynamic GNNs (OpenReview venues)**
- ★ **"DyRep: Learning Representations over Dynamic Graphs"** (Trivedi et al.). ICLR 2019. — [OpenReview HyePrhR5KX](https://openreview.net/forum?id=HyePrhR5KX)
- ★ **"Inductive Representation Learning on Temporal Graphs"** (TGAT; Xu et al.). ICLR 2020. — [OpenReview rJeW1yHYwH](https://openreview.net/pdf?id=rJeW1yHYwH)
- **"Inductive Representation Learning in Temporal Networks via Causal Anonymous Walks"** (CAWN). ICLR 2021. — [OpenReview KYPz4YsCPj](https://openreview.net/forum?id=KYPz4YsCPj)
- ★ **"Do We Really Need Complicated Model Architectures For Temporal Networks?"** (GraphMixer). ICLR 2023 **notable top 5%**. — [OpenReview ayPPc0SyLv1](https://openreview.net/forum?id=ayPPc0SyLv1)
- ★ **"Towards Better Evaluation for Dynamic Link Prediction"** (Poursafaei et al.). NeurIPS 2022 **Datasets & Benchmarks**. A pure memorisation baseline (EdgeBank) "achieves surprisingly strong performance", showing that standard negatives are too easy. It proposes harder negative sampling. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2022/hash/d49042a5d49818711c401d34172f9900-Abstract-Datasets_and_Benchmarks.html)
- ★ **"Temporal Graph Benchmark for Machine Learning on Temporal Graphs"** (TGB). NeurIPS 2023 **Datasets & Benchmarks Poster**. "Simple methods often achieve superior performance" on dynamic node property prediction. — [OpenReview qG7IkQ7IBO](https://openreview.net/forum?id=qG7IkQ7IBO); [proceedings](https://papers.nips.cc/paper_files/paper/2023/hash/066b98e63313162f6562b35962671288-Abstract-Datasets_and_Benchmarks.html)
- **"Towards Better Dynamic Graph Learning: New Architecture and Unified Library"** (DyGFormer/DyGLib). NeurIPS 2023 **poster**. — [OpenReview xHNzWHbklj](https://openreview.net/forum?id=xHNzWHbklj)
- "Temporal Graph Networks for Deep Learning on Dynamic Graphs" (TGN; Rossi et al.). **Not found as a main-track paper.** It is an arXiv preprint (2006.10637), commonly described as an ICML 2020 GRL workshop paper; the workshop status was not verified here. Mark as unverified.

**Temporal KGs with rules (OpenReview and AAAI)**
- **"Explainable Subgraph Reasoning for Forecasting on Temporal Knowledge Graphs"** (xERTE). ICLR 2021. — [OpenReview pGIHq1m7PU](https://openreview.net/forum?id=pGIHq1m7PU)
- ★ **"TILP: Differentiable Learning of Temporal Logical Rules on Knowledge Graphs"** (Xiong et al.). ICLR 2023. — [OpenReview _X12NmQKvX](https://openreview.net/forum?id=_X12NmQKvX); [ICLR virtual poster](https://iclr.cc/virtual/2023/poster/11426). Note: the arXiv version is dated 2024, and some aggregators mislabel it ICLR 2024.
- "TLogic: Temporal Logical Rules for Explainable Link Forecasting on Temporal Knowledge Graphs". AAAI 2022 (not OpenReview). — DOI [10.1609/aaai.v36i4.20330](https://doi.org/10.1609/aaai.v36i4.20330)

**Continual / incremental graph learning**
- **"CGLB: Benchmark Tasks for Continual Graph Learning"**. NeurIPS 2022 **Datasets & Benchmarks**. Task-incremental and class-incremental settings, node and graph level. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2022/hash/548a41b9cac6f50dccf7e63e9e1b1b9b-Abstract-Datasets_and_Benchmarks.html)
- "A Topology-aware Graph Coarsening Framework for Continual Graph Learning". NeurIPS 2024. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2024/hash/ef283d62b4bce30854a8d4827f331229-Abstract-Conference.html)
- "Overcoming Catastrophic Forgetting in Graph Neural Networks". AAAI 2021 (not OpenReview). — DOI [10.1609/aaai.v35i10.17049](https://doi.org/10.1609/aaai.v35i10.17049)
- Non-OpenReview dynamic-GNN classics: JODIE, "Predicting Dynamic Embedding Trajectory in Temporal Interaction Networks", KDD 2019 — DOI [10.1145/3292500.3330895](https://doi.org/10.1145/3292500.3330895); "EvolveGCN", AAAI 2020 — DOI [10.1609/aaai.v34i04.5984](https://doi.org/10.1609/aaai.v34i04.5984)

**Incremental inference / learning-augmented incremental algorithms**
- ★ **"Incremental Topological Ordering and Cycle Detection with Predictions"** (McCauley et al.). ICML 2024. A learned data structure for edge-arrival dynamic graphs. It guarantees "consistency, robustness, and smoothness with respect to predictions": best running time under perfect predictions and never worse than worst-case methods. This is a theoretically framed alternative to "replace the exact algorithm with a network". — [PMLR v235](https://proceedings.mlr.press/v235/mccauley24a.html)
- Pointer Graph Networks (NeurIPS 2020), dynamic connectivity under edge insertions and deletions; see Q3. — [proceedings](https://proceedings.neurips.cc/paper/2020/hash/176bf6219855a6eb1f3a30903e34b6fb-Abstract.html)
- Neural Datalog Through Time (ICML 2020), a temporal deductive database with neural fact states; see Q2. — [PMLR](https://proceedings.mlr.press/v119/mei20a.html)
- Systems-venue incremental GNN inference (not ML venues): RIPPLE++ (arXiv 2601.12347; extends an ICDCS 2025 paper) handles edge/vertex additions, deletions and feature updates for monotonic and accumulative aggregators. InkStream appeared at IPDPS 2025. — [arXiv 2601.12347](https://arxiv.org/pdf/2601.12347)

**Exact incremental Datalog maintenance baselines (not OpenReview)**
- ★ **"Incremental Update of Datalog Materialisation: the Backward/Forward Algorithm"** (Motik, Nenov, Piro, Horrocks). AAAI 2015. — DOI [10.1609/aaai.v29i1.9409](https://doi.org/10.1609/aaai.v29i1.9409) (OpenReview holds only a dblp-imported record: [B1-78RldbS](https://openreview.net/forum?id=B1-78RldbS))
- ★ **"Maintenance of datalog materialisations revisited"** (Motik et al.). Artificial Intelligence, 2019. Revisits counting, DRed and B/F. — DOI [10.1016/j.artint.2018.12.004](https://doi.org/10.1016/j.artint.2018.12.004)
- DRed: "Maintaining views incrementally" (Gupta, Mumick, Subrahmanian). Originally SIGMOD 1993; the Crossref record found is the reprint in *Materialized Views* (MIT Press 1999). — DOI [10.7551/mitpress/4472.003.0019](https://doi.org/10.7551/mitpress/4472.003.0019)
- An OpenReview-mirrored Datalog 2024 workshop paper, "Incremental Evaluation of Dynamic Datalog Programs as a Higher-order DBSP Program", indicates active DB-side work on incremental Datalog. It is a Public_Article record, not an ML venue. — [OpenReview xG85BO1muQ](https://openreview.net/forum?id=xG85BO1muQ)

### Inferences
- Positioning: temporal-GNN papers predict *future events*. The MulVAL setting is *maintenance of a deterministic fixpoint under fact insertions and deletions*, so DRed/B-F (exact) are the correct primary baselines and TGN/TGAT-style models are secondary ones. Report update latency vs. Δ-size and vs. full recomputation. Report fact-level agreement with exact B/F after each window, and accumulated drift over many windows; the drift test is not common in the temporal-GNN literature and is a likely reviewer request.
- The EdgeBank lesson (memorisation baselines are strong) suggests including a trivial "carry over previous window's derived facts" baseline. If windows change little, this baseline may score very high.
- The McCauley ICML 2024 framing (consistency/robustness w.r.t. predictions) offers a principled hybrid: use the GNN to *predict* which derived facts or nodes are affected, then let exact B/F verify them. This sidesteps "why learn what an exact reasoner can compute".

### Gaps
- No accepted ML-venue paper was found that benchmarks a learned model against DRed/B-F or counting-based maintenance. This is a likely novelty claim, but also a gap reviewers will probe.
- "Towards Robust Graph Incremental Learning on Evolving Graphs" (Su, Zou, Wu) is often cited as ICML 2024, but it was **not found** in the PMLR v235 title listing grepped here, so its status is unverified.
- TGN's workshop status is unverified.

---

## Q5. Graph generation conditioned on rules/constraints (DAG / AND–OR graph generation)

### Takeaway
DAG generation and encoding have accepted OpenReview-venue precedents: D-VAE (NeurIPS 2019), DAGNN (ICLR 2021), LayerDAG (ICLR 2025 Spotlight) and ConStruct (NeurIPS 2024, hard structural constraints such as acyclicity). None generates *logical derivation/proof graphs* under rule semantics. The NLP proof-generation work (ProofWriter) is the nearest rule-conditioned analogue, at a non-OpenReview venue.

### Cited Findings
- ★ **"D-VAE: A Variational Autoencoder for Directed Acyclic Graphs"**. NeurIPS 2019. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2019/hash/e205ee2a5de471a70c1fd1b46033a75f-Abstract.html)
- ★ **"Directed Acyclic Graph Neural Networks"** (Thost, Chen). ICLR 2021. Topological-order message passing for DAGs. — [OpenReview JbuYF437WB6](https://openreview.net/forum?id=JbuYF437WB6)
- ★ **"LayerDAG: A Layerwise Autoregressive Diffusion Model for Directed Acyclic Graph Generation"**. ICLR 2025 **Spotlight**. It interprets the partial order as a sequence of bipartite graphs: autoregression handles directional dependencies and diffusion handles "logical dependencies". It generalises to DAGs of up to 400 nodes. — [OpenReview kam84eEmub](https://openreview.net/forum?id=kam84eEmub); [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2025/hash/3e25d1aff47964c8409fd5c8dc0438d7-Abstract-Conference.html)
- ★ **"Generative Modelling of Structurally Constrained Graphs"** (ConStruct). NeurIPS 2024. Hard constraints (planarity, **acyclicity**) are maintained along the whole diffusion trajectory via an edge-absorbing noise model and a projector. Unconstrained or conditioned diffusion "fail[s] to guarantee such domain-specific structural properties". — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2024/hash/f82385b8804009f9a81e1a30f1ff14e3-Abstract-Conference.html)
- "DiGress: Discrete Denoising diffusion for graph generation". ICLR 2023. — [OpenReview UaAD-Nu86WX](https://openreview.net/forum?id=UaAD-Nu86WX)
- "Constrained Graph Variational Autoencoders for Molecule Design". NeurIPS 2018. Validity constraints during generation. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2018/hash/b8a03c5c15fcfa8dae0b03351eb1742f-Abstract.html)
- Circuit-SAT (ICLR 2019; see Q3) is the accepted precedent for *encoding* AND/OR DAGs with a DAG-recurrent GNN. — [OpenReview BJxgz2R9t7](https://openreview.net/forum?id=BJxgz2R9t7)

### Inferences
- For MulVAL's AND/OR graph, generation is better framed as a **node/edge classification over a candidate derivation hypergraph** (rule instantiations) than as free-form graph generation. The output is then sound by construction with respect to rule shapes. If free-form generation is used, ConStruct-style projection, which guarantees acyclicity and AND-node arity constraints, is the closest accepted precedent.

### Gaps
- No accepted ML-venue work was found that generates Datalog/Prolog **proof DAGs** (AND/OR derivation graphs) with rule-semantics guarantees. PRover (EMNLP 2020, proof-graph generation over rules) was not verified in this pass.

---

## Q6. Applications to cybersecurity (attack graphs, network reachability, access control)

### Takeaway
I found **no accepted paper at ICLR, NeurIPS, ICML, AAAI or IJCAI that trains a GNN to emulate MulVAL or other logical attack-graph generation**. GNN + MulVAL work appears on arXiv or at security/networking workshops. The closest ML-venue neighbours are network configuration via NAR (NeurIPS 2022) and rule extraction for security anomaly detectors (NeurIPS 2023).

### Cited Findings
- ★ "Learning to Configure Computer Networks with Neural Algorithmic Reasoning". NeurIPS 2022. Routing/reachability-specification synthesis, 490× faster than SMT. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract-Conference.html)
- ★ **"Interpreting Unsupervised Anomaly Detection in Security via Rule Extraction"**. NeurIPS 2023. Post-hoc global rule extraction for black-box security anomaly detectors, motivated by "the high stakes of trusting black-box models". — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2023/hash/c43b987f23fd5ea840df2b2be426315c-Abstract-Conference.html)
- "Euler: Detecting Network Lateral Movement via Scalable Temporal Link Prediction". NDSS 2022 (security venue, not OpenReview). — DOI [10.14722/ndss.2022.24107](https://doi.org/10.14722/ndss.2022.24107)
- SPGNN-API, "A Transferable Graph Neural Network for Attack Paths Identification and Autonomous Mitigation". arXiv 2023, **no accepted venue verified**. It is benchmarked against MulVAL, and its edge-criticality classifier is tested in semi-supervised and transfer settings. — [arXiv 2305.19487](https://arxiv.org/pdf/2305.19487)
- Vulnet (SECSOFT 2024, per the PDF host; venue not independently verified). A message-passing NN trained on simulation data applied to new attack graphs without rerunning simulations. — [orbilu PDF](https://orbilu.uni.lu/bitstream/10993/63285/1/secsoft24.pdf)
- A MulVAL extensions survey (arXiv 2208.05750) and MulVAL supply-chain extension (arXiv 2511.11171) are non-ML background. — [arXiv 2208.05750](https://arxiv.org/pdf/2208.05750); [arXiv 2511.11171](https://arxiv.org/pdf/2511.11171)

### Inferences
- The application gap at ML venues is genuine. Reviewers will judge the work on methodology (faithfulness, generalization, incremental baselines), so the strands above, not the security literature, should carry the related-work section.

### Gaps
- No OpenReview-venue papers were found on learned access-control-policy reasoning or learned network reachability verification beyond the NeurIPS 2022 configuration paper. A dedicated security-venue search (CCS, S&P, USENIX, NDSS) was out of scope.

---

## Q7. Synthesis: how accepted papers justify learning a rule-based or exact reasoner, and which evaluation protocols are standard

### Takeaway
Accepted papers justify learning an exact or symbolic procedure with six recurring arguments: speed/scalability, flexibility without hard-coded rules, robustness and inductive transfer, domain knowledge as inductive bias, alignment-driven extrapolation, and interpretability/compliance. They rarely argue "replace the reasoner". Standard evaluation pairs **OOD size/depth generalization** with, increasingly, **formal faithfulness (soundness/completeness of rules w.r.t. the model)** or **provable correctness**. For dynamic graphs, standard evaluation also includes **hard-negative / memorisation-baseline** checks.

### Cited Findings
**Justification arguments (with exemplars)**
1. *Speed/scalability vs the exact tool*: 490× faster than SMT with >93% of requirements met — [Beurer-Kellner et al. NeurIPS 2022](https://papers.nips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract-Conference.html). Asymptotically reduced cost with relative accuracy guarantees — [Scallop NeurIPS 2021](https://papers.nips.cc/paper_files/paper/2021/hash/d367eef13f90793bd8121e2f675f0dc2-Abstract.html). Scalable path reasoning — [A\*Net](https://openreview.net/forum?id=dAJrxQz1lk).
2. *Flexibility / no hard-coded rules*: "protocol-agnostic, enables cross-protocol reasoning, and does not depend on hardcoded rules" — [Beurer-Kellner et al.](https://papers.nips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract-Conference.html).
3. *Inductive transfer to new constants/graphs*: [INDIGO](https://papers.nips.cc/paper_files/paper/2021/hash/0fd600c953cde8121262e322ef09f70e-Abstract.html); zero-shot to new KGs with [ULTRA](https://openreview.net/forum?id=jVEoydFOl9).
4. *Domain knowledge as architecture, against spurious patterns*: [Neural Datalog Through Time](https://proceedings.mlr.press/v119/mei20a.html).
5. *Algorithmic alignment → sample efficiency and extrapolation*: [Xu et al. ICLR 2020](https://openreview.net/forum?id=rJxbJeHFPS); [Xu et al. ICLR 2021](https://openreview.net/forum?id=UH-cmocLJC); [Dudzik & Veličković NeurIPS 2022](https://papers.nips.cc/paper_files/paper/2022/hash/8248b1ded388fcdbbd121bcdfea3068c-Abstract-Conference.html).
6. *Reasoning as a prerequisite for downstream learning*: ProGraML's "if ML cannot do [data-flow analysis] ... it is insufficiently able to reason about programs" — [ICML 2021](https://proceedings.mlr.press/v139/cummins21a.html).
7. *Interpretability/compliance via faithful rules*: safety-critical and legal-compliance motivation — [Wang et al. ICLR 2024](https://proceedings.iclr.cc/paper_files/paper/2024/hash/40168e00bf87869c5d153e934d8a3602-Abstract-Conference.html); security operators distrust black boxes — [NeurIPS 2023 security rule extraction](https://papers.nips.cc/paper_files/paper/2023/hash/c43b987f23fd5ea840df2b2be426315c-Abstract-Conference.html).

**Counter-evidence reviewers will cite**
- In-distribution near-perfect but OOD failure, because models learn statistical features — [Paradox, IJCAI 2023](https://www.ijcai.org/proceedings/2023/375).
- High accuracy yet zero sound rules — [Morris et al. KR 2024](https://proceedings.kr.org/2024/84/).
- Bounded-depth GNNs cannot express reachability — [KR 2023](https://proceedings.kr.org/2023/64/).
- Regular GNNs fail on longer inference chains — [EpiGNN ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/6590cb829f5ffef50050f3e5845fbb4c-Abstract-Conference.html).
- Softmax sharpness disperses with size — [ICML 2025](https://proceedings.mlr.press/v267/velickovic25a.html).
- Size-dependent local structure creates non-generalizing minima — [Yehudai et al. ICML 2021](https://proceedings.mlr.press/v139/yehudai21a.html).
- Transformers struggle to learn search on larger graphs — [ICLR 2025](https://openreview.net/forum?id=9cQB1Hwrtw).

**Standard evaluation protocols**
- *Size / length / depth generalization (train small, test large or deeper)*: ~5× larger graphs on dynamic connectivity — [Pointer Graph Networks](https://proceedings.neurips.cc/paper/2020/hash/176bf6219855a6eb1f3a30903e34b6fb-Abstract.html). Longer inference chains — [EpiGNN](https://proceedings.iclr.cc/paper_files/paper/2025/hash/6590cb829f5ffef50050f3e5845fbb4c-Abstract-Conference.html). Large DAGs up to 400 nodes — [LayerDAG](https://proceedings.iclr.cc/paper_files/paper/2025/hash/3e25d1aff47964c8409fd5c8dc0438d7-Abstract-Conference.html). Shifted generating distributions over the same problem space — [Paradox](https://www.ijcai.org/proceedings/2023/375). Unified OOD algorithmic benchmark — [CLRS](https://proceedings.mlr.press/v162/velickovic22a.html).
- *Rule faithfulness (soundness/completeness of extracted rules w.r.t. the model on all datasets)*: [Wang et al. ICLR 2024](https://proceedings.iclr.cc/paper_files/paper/2024/hash/40168e00bf87869c5d153e934d8a3602-Abstract-Conference.html); [Tena Cucala et al. ICLR 2022](https://openreview.net/forum?id=CrCvGNHAIrz); [Morris et al. KR 2024](https://proceedings.kr.org/2024/84/); [KR 2022](https://proceedings.kr.org/2022/50/kr2022-0050-tena-cucala-et-al.pdf).
- *Provable correctness / exact execution*: [Discrete NAR, ICML 2025](https://proceedings.mlr.press/v267/rodionov25a.html).
- *Inductive splits (unseen entities/graphs)*: [INDIGO](https://papers.nips.cc/paper_files/paper/2021/hash/0fd600c953cde8121262e322ef09f70e-Abstract.html); [ULTRA](https://openreview.net/forum?id=jVEoydFOl9).
- *Speed vs exact solver plus fraction of the specification satisfied*: [Beurer-Kellner et al.](https://papers.nips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract-Conference.html).
- *Dynamic-graph rigor*: memorisation baseline (EdgeBank) and hard negatives — [NeurIPS 2022 D&B](https://papers.nips.cc/paper_files/paper/2022/hash/d49042a5d49818711c401d34172f9900-Abstract-Datasets_and_Benchmarks.html); standardized temporal splits — [TGB](https://papers.nips.cc/paper_files/paper/2023/hash/066b98e63313162f6562b35962671288-Abstract-Datasets_and_Benchmarks.html); task- and class-incremental protocols — [CGLB](https://papers.nips.cc/paper_files/paper/2022/hash/548a41b9cac6f50dccf7e63e9e1b1b9b-Abstract-Datasets_and_Benchmarks.html).

**Venue map (which venues are OpenReview-reviewed), as observed from OpenReview venueids in this session**
- OpenReview-hosted reviewing: ICLR (records `ICLR.cc/<year>/Conference`, e.g. [CrCvGNHAIrz](https://openreview.net/forum?id=CrCvGNHAIrz)); NeurIPS from 2021, including the Datasets & Benchmarks track (`NeurIPS.cc/2021/Conference`, e.g. [m4k66oJFK9P](https://openreview.net/forum?id=m4k66oJFK9P); `NeurIPS.cc/2023/Track/Datasets_and_Benchmarks`, [qG7IkQ7IBO](https://openreview.net/forum?id=qG7IkQ7IBO)); ICML from 2023 (`ICML.cc/2023/Conference` observed in search output, e.g. [wRgJwQKLmC](https://openreview.net/forum?id=wRgJwQKLmC)). NeurIPS 2017–2020 and ICML ≤2022 appear on OpenReview only as dblp imports; verify those via proceedings.neurips.cc / proceedings.mlr.press, as done above.
- Not OpenReview-reviewed (dblp mirrors only): KR ([proceedings.kr.org](https://proceedings.kr.org/2023/64/)), AAAI (e.g. the B/F record is `dblp.org/conf/AAAI/2015`, [B1-78RldbS](https://openreview.net/forum?id=B1-78RldbS)), IJCAI, ACL/EMNLP final proceedings, KDD and NDSS.

### Inferences
- MulVAL's rules are *known and fixed*, unlike KG completion. Arguments 3 (unknown rules) and 7 (interpretability of learned rules) are therefore weaker for this project. The strongest available arguments are: (1) speed and latency of incremental updates on large or streaming networks (Beurer-Kellner-style reporting); (4) a learned model that is differentiable and composable with downstream decision models (e.g., hypergame or defender optimisation), as in Neural Datalog Through Time and Scallop; and soft reasoning under uncertain or incomplete primitive facts (Scallop's probabilistic provenance).
- A reviewer-proof evaluation suite, assembled from these precedents:
  - (i) per-predicate precision/recall vs MulVAL as empirical soundness/completeness;
  - (ii) train on small networks, test on larger hosts/subnets and longer attack-chain depth;
  - (iii) different topology/vulnerability generators, per the Paradox paper;
  - (iv) for incremental mode, latency and accuracy vs exact B/F/DRed and vs full recomputation, plus multi-window drift;
  - (v) a trivial carry-over baseline, per EdgeBank;
  - (vi) optionally, a provably sound architectural subclass (monotonic max GNN) to claim soundness formally.

### Gaps
- Oral/poster status was not individually verified for ICLR 2018–2021 entries listed via mlanthology (NLM, NeuroSAT, Circuit-SAT, NEGA, TGAT, DyRep, CAWN, DAGNN, xERTE). Their acceptance at ICLR is verified through the mlanthology listings linked to OpenReview forums.
- Exact numbers in the CLRS train/test size splits were not retrieved. The OOD-size protocol is described only qualitatively here.
- The OpenReview API rate limit (HTTP 429 "limit of 5 requests") prevented further automated forum-ID lookups late in the session.
