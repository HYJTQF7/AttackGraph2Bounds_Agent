# Technical obstacles to learning to generate a complete MulVAL logical attack graph, and remedies with accepted-paper precedent

Scope note (2026-11-13). This file builds on, and does not repeat, `reports/01_ML逻辑攻击图 OpenReview 相关工作调研/调研笔记/neurosymbolic_incremental.md`. That file already covers: GNN↔Datalog expressivity (KR 2023: bounded-depth monotonic GNNs cannot express reachability; AAAI 2024 / NeurIPS 2024 recurrent-GNN logics), NLM, NTP, Scallop, NBFNet, A\*Net, ULTRA, EpiGNN, the Paradox paper, NAR basics (CLRS, Pointer Graph Networks, Discrete NAR, "Softmax is not Enough"), LayerDAG, D-VAE, DAGNN and ConStruct. Those works are cited below only as "(prior notes)".

**Acceptance verification.** "Verified" means the venue is confirmed by an official proceedings, conference-virtual, ACL Anthology, DBLP or journal page linked inline. Items whose venue I could not confirm are marked **[venue unverified]**.

**Own measurements.** Section 1 and later sections use statistics I computed on the researcher's exported MulVAL graph, `data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml`. The computation was a streaming GraphML parse followed by round-based forward chaining over the exported AND/OR graph: stage(leaf)=0, stage(AND)=1+max stage(premises), stage(OR)=min stage(producing AND). Strongly connected components came from an iterative Tarjan pass. The source for those numbers is cited as **[own computation]**. The rule file `MulVAL/upstream/kb/interaction_rules.P` contains 34 `interaction_rule` clauses (counted with grep).

---

## 1. Recursion / fixpoint depth: what depth is real, and what remedies beyond "bounded GNNs can't do reachability" have precedent

### Takeaway
On the real AIT graph the least-fixpoint depth is short: **at most 6 semi-naive rounds**, and execCode is reached at rounds 2–6. The recursion is still real, because **every execCode fact sits inside a cycle**. Depth will also grow with lateral-movement chain length on other topologies. Accepted remedies fall into four families:
- iterate a shared step until convergence (IterGNN, recall/progressive recurrent nets);
- solve for the fixed point directly (IGNN, SSE, DEAR);
- learn one forward-chaining step and apply it repeatedly (∂ILP, ProofWriter-Iterative, FaiRR, Selection-Inference);
- generate layer by layer (LayerDAG, prior notes).

Only the third family matches Datalog's semi-naive semantics directly.

### Cited Findings
**Measured depth and structure of the real MulVAL graph [own computation]**
- **Graph size.** 406,935 nodes (235,928 AND, 85,267 OR, 85,740 LEAF) and 707,759 edges. Edge direction: premise fact → AND node, and AND node → conclusion fact. — [own computation on local GraphML](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml)
- **Fixpoint depth.**
  - The maximum first-derivation stage is **6 rule applications**, which is 12 hops in the bipartite fact/AND graph. No OR node is unreachable from the leaves.
  - Stage distributions:

    | Predicate | Stage: count |
    |---|---|
    | execCode | 2:4, 3:1, 4:12, 5:8, 6:5 |
    | canAccessHost | 2:4, 3:1, 4:4 |
    | principalCompromised | 3:2, 5:5 |
    | netAccess | 1:1,773, 3:21, 5:72,560 |
    | logInService, canAccessFile, vulExists(/5) | all at stage 1 |

  — [own computation](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml)
- **The graph is not a DAG.**
  - It has two non-trivial strongly connected components, of 3,425 and 105 nodes (3,530 nodes, 0.87% of the graph).
  - They contain **all 30 execCode facts, all 7 principalCompromised facts, 7 of the 9 canAccessHost facts**, 13 netAccess facts and 3,473 AND nodes.
  - Kahn's algorithm topologically orders only 109,254 of the 406,935 nodes. Most of the graph, including the 72k-node netAccess fan-out, therefore lies *downstream* of the cyclic execCode core.

  — [own computation](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml)
- **Where the recursion comes from.** The cycle-forming rule is "multi-hop access": `netAccess(H2,Protocol,Port) :- execCode(H1,_Perm), advances(H1,H2), hacl(H1,H2,Protocol,Port)`. execCode on H1 enables netAccess to H2, which enables execCode on H2 via exploit rules, and possibly back. — [interaction_rules.P (local)](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/MulVAL/upstream/kb/interaction_rules.P)
- **Comparable depths in NLP proof work.** RuleTaker/PRover datasets have a maximum proof depth of 5. PRover reaches 65.1% proof accuracy at depth 5 and predicts on average 6 of 7 edges of a depth-5 proof. — [PRover, EMNLP 2020 (ACL Anthology)](https://aclanthology.org/2020.emnlp-main.9); details from [ar5iv full text](https://ar5iv.labs.arxiv.org/html/2010.02830)
- **Depth extrapolation is hard for one-shot proof generators.** Trained on depth ≤0/1/2/3 and tested on DU5, PRover's proof accuracy is 44.4 / 63.8 / 72.6 / 79.1. The paper notes that proofs generalize less well than answers. — [ar5iv PRover](https://ar5iv.labs.arxiv.org/html/2010.02830)

**Remedy family A: iterate a shared step to convergence (recurrent / adaptive depth)**
- **"Towards Scale-Invariant Graph-related Problem Solving by Iterative Homogeneous GNNs"** (Tang et al.). NeurIPS 2020, verified. IterGNN *adaptively stops* message passing, and HomoGNN enforces homogeneity w.r.t. edge weights. Models trained on small graphs generalize to much larger graphs (size, diameter) on graph-theory problems. Reviewers called the experiments "too focused on shortest-path problems". — [NeurIPS proceedings](https://proceedings.neurips.cc/paper/2020/hash/b64a70760bb75e3ecfd1ad86d8f10c88-Abstract.html); [meta-review](https://proceedings.neurips.cc/paper/2020/file/b64a70760bb75e3ecfd1ad86d8f10c88-MetaReview.html)
- **"End-to-end Algorithm Synthesis with Recurrent Networks: Extrapolation without Overthinking"** (Bansal et al.). NeurIPS 2022, verified.
  - Recurrent nets extrapolate to harder instances by running more iterations, but they degrade when run too long ("overthinking").
  - Fix 1: a *recall* architecture that re-injects the input at every iteration.
  - Fix 2: *progressive training*, which pushes the model toward iteration-count-agnostic steps.

  — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2022/hash/7f70331dbe58ad59d83941dfa7d975aa-Abstract.html)
- The recurrent-GNN logic characterisations, AAAI 2024 and NeurIPS 2024 (prior notes), are the matching expressivity results.

**Remedy family B: solve for the fixed point directly (implicit / equilibrium models)**
- **"Implicit Graph Neural Networks"** (Gu et al.). NeurIPS 2020, verified. Node states are the solution of a fixed-point equilibrium equation. Perron–Frobenius conditions guarantee well-posedness, training uses implicit differentiation, and the model captures long-range dependencies that finite-depth GNNs miss. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper/2020/hash/8b5c8441a8ff8e151b191c53c1842a38-Abstract.html)
- **"Learning Steady-States of Iterative Algorithms over Graphs"** (Dai et al.). ICML 2018, verified. It learns an operator whose steady state matches an iterative graph algorithm, covering connected components, PageRank, mean-field inference and node labelling. It alternates embedding updates with projection onto the steady-state constraints, and reports graphs with >10^8 nodes on one machine. — [PMLR v80](https://proceedings.mlr.press/v80/dai18a.html)
- **"Deep Equilibrium Algorithmic Reasoning"** (Georgiev et al.). NeurIPS 2024, verified. It treats the algorithm's output as an equilibrium, so the ground-truth number of steps is not needed at train or test time. It reports a 4–5% overall improvement over baseline NAR on CLRS-30, with per-algorithm variation. — [NeurIPS proceedings](https://papers.nips.cc/paper_files/paper/2024/hash/3b1675de6b49cc00084374213f8c38ae-Abstract-Conference.html)
- Caveat: "Convergent Graph Solvers" (arXiv 2106.01680) observes that existence of fixed points is "seldom guaranteed" in learned iterative maps. — [arXiv](https://arxiv.org/pdf/2106.01680) **[venue unverified]**

**Remedy family C: learn one forward-chaining step and apply it repeatedly (neural forward chaining)**
- **"Learning Explanatory Rules from Noisy Data"** (∂ILP; Evans & Grefenstette). JAIR 61 (2018), journal, verified. Its core is a differentiable implementation of forward chaining on definite clauses. — [JAIR](https://jair.org/index.php/jair/article/view/11172)
- **"ProofWriter: Generating Implications, Proofs, and Abductive Statements over Natural Language"**. Findings of ACL-IJCNLP 2021. "Iterating a 1-step implication generator results in proofs that are highly reliable." Gains generalize to proof depths unseen in training and to out-of-domain problems, with +9% absolute proof accuracy on RuleTaker. The model also does *abduction* of a missing fact that makes a conclusion provable. — DOI [10.18653/v1/2021.findings-acl.317](https://doi.org/10.18653/v1/2021.findings-acl.317); [arXiv abstract](https://arxiv.org/abs/2012.13048)
- **"FaiRR: Faithful and Robust Deductive Reasoning over Natural Language"**. ACL 2022 long paper, verified. It decomposes each step into a rule selector, a fact selector and a knowledge composer, which makes every step causally tied to its inference. It is more robust to language perturbations and faster at inference. — [ACL Anthology 2022.acl-long.77](https://aclanthology.org/2022.acl-long.77)
- **"Selection-Inference: Exploiting Large Language Models for Interpretable Logical Reasoning"**. ICLR 2023 **Oral**, verified. It alternates selection and inference steps to produce a causal reasoning trace. — [ICLR virtual oral](https://iclr.cc/virtual/2023/oral/12542); [OpenReview PDF](https://openreview.net/pdf/4c8f591f9bb58ccd07ed826e0e57885bc4227b12.pdf)
- NLM (ICLR 2019, prior notes) is the tensorised forward-chaining counterpart over predicates of increasing arity.

**Remedy family D: algorithmic alignment and protocol (train small, test large, with hints)**
- **CLRS-30 protocol.** Train on 16-node instances, test OOD on 64-node instances, with "hints" (intermediate algorithm trajectories) as supervision. A follow-up reports that hints give no gain on the final output for most algorithms in that benchmark form. — [Mahdavi et al., arXiv 2211.00692](https://arxiv.org/pdf/2211.00692) **[venue of the follow-up unverified]**; CLRS itself is ICML 2022 (prior notes)

### Inferences
- **Depth is not the binding constraint on this snapshot.** Six rule rounds is far less than RuleTaker-style "depth 5" in difficulty, because each MulVAL round is one join. A message-passing net with ≥6 rule rounds (≥12 bipartite hops, or 6 hops on a fact-level graph) can in principle cover AIT.
  - The real risk is depth *extrapolation*: networks with longer pivot chains (more hosts in the attacker's lateral-movement chain) have larger stage depth.
  - Reviewers will want train-shallow/test-deep curves in the style of PRover/ProofWriter and EpiGNN.
- **Family C is the natural fit**, because MulVAL evaluation *is* semi-naive forward chaining. Supervising a learned step to predict Δfacts at round t from facts at round t−1 is exactly the "hints" idea, with labels obtained free by instrumenting the engine's rounds.
  - ProofWriter-Iterative and FaiRR show that this kind of iteration extrapolates in depth better than one-shot proof prediction such as PRover.
- **Fixed-point models need a monotone operator to be safe.** The Datalog immediate-consequence operator is monotone over a finite lattice, so iteration from the leaves reaches the least fixpoint in finitely many rounds.
  - A *monotone* learned step (max aggregation, non-negative weights, as in the MGNNs of prior notes) inherits this guarantee.
  - An unconstrained DEQ/IGNN does not: see the Convergent Graph Solvers caveat.
- **The cycle finding changes which generators apply.** DAG generators assume acyclicity, while the real MulVAL graph has execCode-centred SCCs.
  - Layer-wise generation should therefore use the **first-derivation stage** as the layer index. That yields an acyclic "first-proof" skeleton.
  - The back edges (later or alternative derivations into SCCs) are then added in a separate step.

### Gaps
- Stage depth was measured on one snapshot only. I found no published distribution of MulVAL derivation depths across enterprise networks.
- I did not verify whether any accepted work applies DEQ/IGNN to *logical* (Datalog) fixpoints rather than numeric algorithms.

---

## 2. Structured output with hard consistency constraints (AND completeness, OR support, argument unification, well-foundedness)

### Takeaway
Accepted proof-graph generators enforce only **local** constraints:
- PRover: ILP for node/edge consistency and connectivity;
- multiPRover: proof sets;
- NLProofS: a learned step verifier inside search;
- SPL: exact constraint satisfaction via circuits.

MulVAL validity also needs a **global** property: a well-founded derivation from leaves, and this graph contains positive cycles. The precedent-backed way to get hard validity at this scale is therefore the **neural-proposes / symbolic-engine-disposes** decomposition (Logic-LM, ABL, ProofWriter abduction, NLProofS verifier): predict facts, then let MulVAL build the AND/OR graph.

### Cited Findings
- **"PRover: Proof Generation for Interpretable Reasoning over Rules"** (Saha et al.). EMNLP 2020, verified.
  - It jointly answers questions and generates proof graphs. Nodes are predicted first; edges are then chosen by an **ILP at inference**.
  - ILP constraints: edges only between predicted nodes; type restrictions (no fact→fact or rule→fact edges); flow-conservation constraints that enforce connectivity.
  - Invalid edge types are masked out of the training loss.

  — [ACL Anthology 2020.emnlp-main.9](https://aclanthology.org/2020.emnlp-main.9); [ar5iv](https://ar5iv.labs.arxiv.org/html/2010.02830)
- **"multiPRover: Generating Multiple Proofs for Improved Interpretability in Rule Reasoning"**. NAACL 2021, verified. It casts proof generation as **set generation over structured output spaces**, each proof being a directed graph. Multilabel-multiPRover predicts a proof set by multi-label classification. Iterative-multiPRover generates one proof at a time, conditioned on earlier ones. — [ACL Anthology 2021.naacl-main.287](https://aclanthology.org/2021.naacl-main.287)
- **"Generating Natural Language Proofs with Verifier-Guided Search"** (NLProofS). EMNLP 2022, verified. A separately trained **step verifier** scores validity, and search maximises an aggregated proof score. Without the verifier the method "performs worse on EntailmentBank and fails completely on RuleTaker". — [ACL Anthology 2022.emnlp-main.7](https://aclanthology.org/2022.emnlp-main.7); [arXiv](https://arxiv.org/abs/2205.12443v3)
- ProofWriter (Findings ACL 2021) and FaiRR (ACL 2022) obtain consistency *by construction*: each output step is a rule application on already-derived facts. See Section 1 for links.
- **"Semantic Probabilistic Layers for Neuro-Symbolic Learning"** (Ahmed et al.). NeurIPS 2022, verified. A drop-in output layer restricts the predictive distribution's support to solutions of a logical constraint, using tractable circuits. It is trained by maximum likelihood and reports *perfect constraint satisfaction* on hierarchical multi-label classification, pathfinding and preference learning. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2022/hash/c182ec594f38926b7fcb827635b9a8f4-Abstract.html)
- **"PICARD: Parsing Incrementally for Constrained Auto-Regressive Decoding from Language Models"**. EMNLP 2021, verified. At each decoding step it rejects tokens that would make the output unparseable. It needs no training or model changes and gave SOTA text-to-SQL on Spider/CoSQL. — [ACL Anthology 2021.emnlp-main.779](https://aclanthology.org/2021.emnlp-main.779)
- **"Logic-LM: Empowering Large Language Models with Symbolic Solvers for Faithful Logical Reasoning"**. Findings of EMNLP 2023, verified. A neural model formalises the problem and a deterministic symbolic solver performs inference. Solver error messages drive self-refinement. — [ACL Anthology 2023.findings-emnlp.248](https://aclanthology.org/2023.findings-emnlp.248)
- **"Bridging Machine Learning and Logical Reasoning by Abductive Learning"** (ABL). NeurIPS 2019, verified. A neural model maps raw data to primitive logical facts, and a logical reasoner with domain knowledge detects and *corrects* inconsistent facts by abduction, with joint training. The meta-review called the experiments "small-scale and somewhat toy-like". — [NeurIPS proceedings](https://proceedings.neurips.cc/paper/2019/hash/9c19a2aa1d84e04b0bd4bc888792bd1e-Abstract.html); [meta-review](https://papers.nips.cc/paper/2019/file/9c19a2aa1d84e04b0bd4bc888792bd1e-MetaReview.html)
- ConStruct (NeurIPS 2024, prior notes) maintains hard *structural* constraints such as acyclicity along a diffusion trajectory. It has no notion of rule semantics.
- **Real-graph constraint profile [own computation].**
  - AND-node premise counts: 235,827 nodes have 2 premises, 63 have 1, 38 have 3.
  - Alternative derivations: 72,557 of 74,354 netAccess facts have exactly 3 producing AND nodes, and 9 of 30 execCode facts have ≥10.
  - So "≥1 valid derivation" is heavily redundant for netAccess but sparse for most execCode facts.

  — [own computation](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml)

### Inferences
- **Local constraints are not enough when the graph has cycles.** Inside the SCCs, a set of execCode/netAccess/principalCompromised nodes and AND nodes can be locally consistent with nothing grounded in leaves. Locally consistent means every AND has all its premises and every OR has a producer.
  - Such a set is a *supported but unfounded* loop. PRover-style ILP connectivity and ConStruct-style projections would accept it, yet it is unsound with respect to MulVAL's least model.
  - Checking well-foundedness requires forward chaining from the leaves (linear-time Horn propagation), i.e., running the engine.
  - (Standard logic-programming fact: least model vs supported models differ on positive loops. I found no accepted *ML* paper that addresses unfounded loops in generated proof graphs; see Gaps.)
- **Argument unification is cheapest when enforced by construction**, by predicting facts and instantiating rules symbolically, rather than by decoding constraints.
  - SPL-style circuits would need to compile a constraint over ~10^5–10^6 Boolean variables with joins. No accepted precedent shows that scale.
  - PICARD-style incremental checking works because a parser checks a prefix cheaply. A Datalog engine can act as the "parser" if the model emits facts in stage order (Section 1).
- **The decomposition with the strongest precedent and soundness guarantee** has two steps:
  - (i) a neural model predicts the uncertain *inputs* (primitive facts such as hacl, vulExists and networkServiceInfo from flows and logs), and optionally a small set of *core derived facts* used as search guidance;
  - (ii) MulVAL derives everything else and builds the AND/OR graph.

  Precedent comes from Logic-LM, ABL, ProofWriter abduction and NLProofS's verifier.
  - The output is sound and complete *relative to the predicted inputs* by construction.
  - The learning problem moves to where the noise actually is (Section 5).

### Gaps
- I found no accepted paper that generates cyclic AND/OR derivation graphs with least-model (well-founded) validity guarantees.
- I did not verify the "Semantic Loss" paper (Xu et al., ICML 2018) in this pass. It is not cited as verified.

---

## 3. N-ary facts and argument binding (hyper-relational / knowledge-hypergraph prediction, inductive entities, symmetric hosts)

### Takeaway
Derived MulVAL facts are 1–3-ary, and primitive facts are up to 5-ary. Accepted n-ary prediction work agrees on two points:
- reducing n-ary facts to binary edges loses accuracy (HypE, IJCAI 2020);
- position- or role-aware message passing (StarE, GRAN, HC-MPNN) and query-conditioned labelling (labeling trick, GraIL) are needed, especially inductively.

For MulVAL, the cheapest remedy is to exploit typed, small-domain arguments by splitting predicates on constant arguments. Protocol/port become relation qualifiers, so netAccess(H,tcp,80) becomes a unary label on H.

### Cited Findings
- **"Knowledge Hypergraphs: Prediction Beyond Binary Relations"** (Fatemi et al.; HSimplE/HypE). IJCAI 2020, verified. Converting non-binary relations to binary ones (reification, star-to-clique) and then applying link prediction "does not yield satisfactory results". Position-aware embeddings handle entity position in tuples, and the models are fully expressive. — [IJCAI proceedings 2020/303](https://www.ijcai.org/Proceedings/2020/303)
- **"Message Passing for Hyper-Relational Knowledge Graphs"** (StarE; Galkin et al.). EMNLP 2020, verified. A GNN encoder for statements with key-value qualifiers, keeping triple and qualifier roles distinct. Qualifiers improve link prediction by up to 25 MRR points. It introduced WD50K. — [ACL Anthology 2020.emnlp-main.596](https://aclanthology.org/2020.emnlp-main.596)
- **"Link Prediction on N-ary Relational Facts: A Graph-based Approach"** (GRAN). Findings of ACL 2021, verified. Each n-ary fact becomes a small heterogeneous graph processed with edge-biased attention. It reported SOTA on n-ary benchmarks. — [ACL Anthology 2021.findings-acl.35](https://aclanthology.org/2021.findings-acl.35)
- **"Link Prediction with Relational Hypergraphs"** (Huang, Romero Orth, Barceló, Bronstein, Ceylan). **TMLR 2025** per the mlanthology listing; the OpenReview TMLR record was not fetched.
  - It defines HR-MPNNs and HC-MPNNs, the latter using *conditional* message passing with query-dependent initialisation, i.e., an NBFNet-style approach for k-ary relations.
  - It characterises expressivity via relational WL and logic, and is SOTA on *inductive* k-ary link prediction.

  — [mlanthology TMLR 2025](https://mlanthology.org/tmlr/2025/huang2025tmlr-link); [arXiv 2402.04062](https://arxiv.org/abs/2402.04062v3)
- **"Inductive Relation Prediction by Subgraph Reasoning"** (GraIL). ICML 2020, verified. It uses entity-agnostic local-subgraph GNN reasoning, so it handles entities unseen at training. — [PMLR v119](https://proceedings.mlr.press/v119/teru20a.html)
- **"Labeling Trick: A Theory of Using Graph Neural Networks for Multi-Node Representation Learning"** (Zhang et al.). NeurIPS 2021, verified. Pooling single-node GNN embeddings cannot capture dependencies within a target node set. Labelling nodes by their relation to the target set (as in SEAL, distance encoding and ID-GNN) lets a sufficiently expressive GNN learn the most expressive node-set representations. — [NeurIPS PDF](https://proceedings.neurips.cc/paper_files/paper/2021/file/4be49c79f233b4f4070794825c323733-Paper.pdf); [poster page](https://neurips.cc/virtual/2021/poster/28535)
- INDIGO (NeurIPS 2021), ULTRA (ICLR 2024) and NBFNet (NeurIPS 2021) are covered in prior notes as inductive/conditional binary-relation models.
- **Real-graph binding facts.**
  - The exported graph contains unresolved-address entities, for example `netAccess(address:39119…, tcp, 80)` [own computation on the local GraphML].
  - The multi-hop rule *projects out* the source host and user (`execCode(H1,_Perm)`). Each netAccess fact therefore aggregates many source-host groundings, which is why most netAccess facts have 3 producers.

  — [interaction_rules.P (local)](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/MulVAL/upstream/kb/interaction_rules.P)

### Inferences
- **Binding difficulty differs by predicate.**
  - netAccess/3, logInService/3, accessFile/3 and accessMaliciousInput/3 have one host argument plus arguments from small closed vocabularies (protocol, port, access mode, path, principal, program) that already occur in the input facts.
  - Splitting each predicate by its constant arguments, e.g. netAccess[tcp,80](H), turns most derived-fact prediction into *unary node classification over hosts*, or binary prediction for execCode(Host,User).
  - That avoids the HypE-reported loss from naive binarisation, because no entity pair is reified.
  - Only primitive inputs (hacl/4, vulExists/5, networkServiceInfo/5) remain genuinely n-ary. HC-MPNN/StarE are the precedents if these must be *predicted* (OWA completion; see Section 5).
- **Symmetric hosts and many-to-one rules need conditioning.** Hosts with identical configuration, such as employee workstations, are WL-indistinguishable. Rules whose head drops body variables (multi-hop access) make derived facts depend on *which* other host is compromised.
  - Pairwise and conditional encodings (labeling trick, NBFNet/HC-MPNN query-conditioning) are the accepted remedy.
  - Plain node-embedding pooling is the reviewer-visible failure mode.
- **Open-world entities** (unresolved addresses, new hosts) require entity-agnostic models: GraIL, ULTRA and HC-MPNN all have accepted precedent. Learned per-entity embeddings cannot transfer to unseen networks.

### Gaps
- I did not find an accepted paper on n-ary *derived-fact* prediction under a fixed, known rule base. All n-ary works target KG completion with unknown regularities.
- I did not check the acceptance status of the "HYPER" knowledge-hypergraph foundation-model preprint.

---

## 4. Output scale and sparsity (10^5–10^6 nodes, grounding explosion, extreme label imbalance)

### Takeaway
Accepted graph generators top out far below 4×10^5 nodes with hard validity. BiGG is about 10^5 nodes and *unconstrained*, EDGE about 10^3, LayerDAG about 400. The real graph is overwhelmingly one deterministic one-join fan-out: **93.3% of AND nodes are "multi-hop access" instances**. Everything that matters for attack semantics sits in ≈100 rare core facts, three of which (execCode, principalCompromised, canAccessHost) are cyclic. The accepted remedies are:
- do not generate the bulk: let the engine expand it;
- prune or amortise candidate groundings (ExpressGNN, A\*Net);
- use balanced-error objectives (logit adjustment) for the rare core.

Predicates with **zero positives cannot be learned from this snapshot at all**.

### Cited Findings
- **Composition of the real graph [own computation].**
  - AND nodes by rule:

    | Rule | AND nodes | Share |
    |---|---|---|
    | R5 "multi-hop access" | 220,010 | 93.3% |
    | R19 (`vulExists/5 :- vulExists/3, vulProperty`) | 10,839 | 4.6% |
    | R1 "local exploit" | 3,158 | 1.3% |
    | R6 "direct network access" | 1,768 | 0.75% |
    | All other rules | 153 | — |

  - **Only 14 of the 34 rules fire.**
  - The R5 fan-out, its 74,354 netAccess conclusions and its 74,473 hacl leaves together make up ≈368.8k of the 406.9k nodes (≈90.6%).

  — [own computation](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml); rule bodies in [interaction_rules.P](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/MulVAL/upstream/kb/interaction_rules.P)
- **Size bound for logical attack graphs.** "A Scalable Approach to Attack Graph Generation" (Ou, Boyer, McQueen). CCS 2006, verified via DBLP. The logical attack graph's size is polynomial in network size. It was built from the MulVAL derivation trace, with experiments on fully connected networks of up to 1,000 machines. Exact bound not re-checked: the full-text PDF redirected and was unavailable. — [DBLP](https://dblp.uni-trier.de/rec/conf/ccs/OuBM06.html); abstract-level claims from search snippets
- **"Scalable Deep Generative Modeling for Sparse Graphs"** (BiGG). ICML 2020, verified. Autoregressive generation in O((n+m) log n), versus Ω(n²) for earlier deep models. It models graphs with **100k nodes on one GPU** and notes that earlier deep models could not exceed about 10k nodes. No validity constraints. — [ICML 2020 poster](https://icml.cc/virtual/2020/poster/6334); [ar5iv](https://ar5iv.labs.arxiv.org/html/2006.15502)
- **"Efficient and Degree-Guided Graph Generation via Discrete Diffusion Modeling"** (EDGE). ICML 2023, verified. Edge-removal diffusion keeps graphs sparse and touches only a subset of nodes per step. It scales to graphs with *thousands* of nodes. — [ICML 2023 poster](https://icml.cc/virtual/2023/poster/25116); [mlanthology](https://mlanthology.org/icml/2023/chen2023icml-efficient-a)
- LayerDAG (ICLR 2025 Spotlight; up to about 400-node DAGs) — prior notes.
- **"Efficient Probabilistic Logic Reasoning with Graph Neural Networks"** (ExpressGNN). ICLR 2020, verified. MLN inference over the full grounding is computationally intensive. A GNN-parameterised posterior inside variational EM, with stochastic training, amortises inference to large KGs. — [ICLR 2020 poster](https://iclr.cc/virtual/2020/poster/1733); [arXiv](https://arxiv.org/abs/2001.11850v2)
- A\*Net (NeurIPS 2023; learned priority pruning of path reasoning) — prior notes.
- **"Long-tail learning via logit adjustment"** (Menon et al.). ICLR 2021, verified. Post-hoc or loss-based logit adjustment by label priors is Fisher-consistent for minimising *balanced* error, and unifies earlier rebalancing heuristics. — [ICLR 2021 poster](https://iclr.cc/virtual/2021/poster/2675); [arXiv](https://arxiv.org/abs/2007.07314)
- **Real label counts.** Derived facts: netAccess 74,354; execCode 30; logInService 24; canAccessHost 9; principalCompromised 7; canAccessFile 4; accessFile 0; accessMaliciousInput 0; and dos is absent from the export. These match the researcher's stated counts. — [own computation](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml)

### Inferences
- **The scale problem dissolves under the right factorisation.** Given hacl (an input), execCode (30 facts) and the `advances` guard, all 220k R5 AND nodes and almost all netAccess facts follow by one symbolic join.
  - A model that predicts the ≈100 core facts (execCode, principalCompromised, canAccessHost, logInService, canAccessFile) plus the stage-1 netAccess from attackerLocated could hand the expansion to MulVAL or a Datalog engine.
  - Under that factorisation, output size is no longer an ML obstacle.
  - Free-form generation of the full graph would have to exceed BiGG's unconstrained scale by about 4× *and* add validity constraints. No accepted precedent exists for that.
- **Candidate space.** Even for the core, candidate groundings are |hosts|×|users| for execCode and |hosts| for the unary predicates. That is small after predicate splitting, so ExpressGNN-style amortisation matters only if hacl/vulExists themselves must be predicted under OWA, where candidates scale with |hosts|²×|services|.
- **Zero-positive predicates.** accessFile and accessMaliciousInput have 0 positives, and canAccessFile has 4. They are unlearnable from this snapshot.
  - Only synthetic MulVAL-labelled networks with those configurations (Section 7), or delegating those rules to the engine, can cover them.
  - Logit adjustment fixes *prior* imbalance, not absent classes.
- **Report balanced, per-predicate metrics.** With 74k netAccess against 30 execCode, aggregate node F1 is dominated by netAccess and says nothing about attack-relevant correctness. Per-predicate metrics (Section 6) are mandatory.

### Gaps
- I found no accepted work generating ≥10^5-node graphs *with hard logical validity*.
- The exact Ou et al. CCS 2006 size bound (e.g., quadratic in hosts) was not confirmed from the full text in this pass.

---

## 5. Label semantics: deterministic, monotone labels computed from noisy, closed-world inputs

### Takeaway
MulVAL labels are a deterministic, monotone function (no negation in the rule file) of the input facts. Given *perfect* inputs, the Bayes-optimal predictor is the engine itself, and any learned error is pure approximation error. That is why reviewers ask "why learn?" (prior notes Q7) and cite the Paradox result.

The genuine learning problem lies *upstream*: turning noisy, partial flow and log evidence into primitive facts under an open-world assumption. Accepted precedents that train perception through a fixed logic program are ABL, DeepProbLog and Scallop (prior notes), plus ProofWriter abduction.

### Cited Findings
- **The rule base is negation-free.** It has 34 interaction rules, and MulVAL is evaluated as a least fixpoint, so the mapping input facts → derived facts is monotone. — [interaction_rules.P (local)](file:///home/hongyi/桌面/Incremental_AttackGraph_Hypergame/MulVAL/upstream/kb/interaction_rules.P)
- **Learning a deterministic reasoner from data can fit statistical shortcuts.** BERT represents forward chaining perfectly, yet trained BERT fails on other distributions over the same problem space. — Paradox, IJCAI 2023 (prior notes)
- **High accuracy does not mean sound rules.** R-GCNs reach near-perfect accuracy with no sound Datalog rules. — KR 2024 (prior notes)
- **ABL** (NeurIPS 2019) trains a perception model whose outputs are primitive logical facts. A reasoner abduces corrections when those facts are inconsistent with knowledge and observed outcomes. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper/2019/hash/9c19a2aa1d84e04b0bd4bc888792bd1e-Abstract.html)
- **ProofWriter abduction.** Given a theory and an unprovable conclusion, it identifies a missing fact that makes the conclusion provable, with high precision. — [arXiv abstract](https://arxiv.org/abs/2012.13048); DOI [10.18653/v1/2021.findings-acl.317](https://doi.org/10.18653/v1/2021.findings-acl.317)
- **∂ILP** is explicitly designed to be "robust to noise and error in the training data". — [JAIR 2018](https://jair.org/index.php/jair/article/view/11172)
- Scallop (probabilistic provenance) and DeepProbLog (neural predicates in ProbLog) supply probabilistic input facts, so derived-fact probabilities follow (prior notes).

### Inferences
- **Errors in noisy inputs propagate predictably.** Because the rules are monotone, a *missing* primitive fact (an unobserved flow, so a missing hacl) can only remove derived facts, and a *spurious* one can only add them.
  - Input false negatives give output false negatives only, and vice versa.
  - This allows clean error attribution, and justifies reporting soundness and completeness separately.
- **Closed vs open world.** MulVAL treats unobserved hacl as false (CWA). Flow-derived hacl is a *sample* of allowed communication over a time window, so CWA under-reports reachability.
  - A model that predicts plausible-but-unobserved hacl/vulExists (OWA completion via Section 3 methods) adds information MulVAL cannot derive.
  - By definition, its outputs will then *disagree* with MulVAL labels computed on observed facts. Evaluation must use a held-out-window or ground-truth reference (e.g., the AIT attack labels), not the CWA labels.
- **"MulVAL output" is teacher-consistency, not ground truth.** If labels come from MulVAL run on the same noisy facts, imitating them reproduces input noise. Using MulVAL on cleaner configuration-derived facts as targets for a flow-based model is a different and more defensible label-noise setup.
- **Three distinct learning targets**, each with its own justification:
  - (a) emulating MulVAL exactly — speed/differentiability argument;
  - (b) predicting primitive facts from evidence — perception/OWA;
  - (c) predicting derived facts directly from evidence, skipping fact extraction — end-to-end.

  Only (b), and (c) with probabilistic semantics, have a "learning adds value" argument that survives the Paradox/KR-2024 criticisms.

### Gaps
- I found no accepted paper that specifically studies *label noise induced by noisy input facts through a fixed Datalog program*. ABL, DeepProbLog and Scallop are the nearest.

---

## 6. Evaluation of full-graph generation (graph-level, derivation-level, path-level)

### Takeaway
Accepted proof-graph papers use **exact-match proof accuracy** (PRover), **proof-set F1** (multiPRover), and **leaves/steps/intermediates F1 plus AllCorrect** (EntailmentBank, NLProofS). Graph-generation papers mostly use MMD, which ICLR 2022 shows is kernel-sensitive and can rank models arbitrarily.

MulVAL nodes are canonical ground atoms and rule instances, so graph comparison reduces to **exact set comparison of typed nodes and edges**: no graph matching or GED solver is needed while entity identifiers are shared. Exact whole-graph match is uninformative at 4×10^5 nodes.

### Cited Findings
- **PRover metrics.** Node Accuracy, Edge Accuracy, Proof Accuracy (exact match to any gold proof) and Full Accuracy (answer and proof both exact) are reported per example. Results are stratified by proof depth. — [ar5iv PRover](https://ar5iv.labs.arxiv.org/html/2010.02830); [ACL Anthology](https://aclanthology.org/2020.emnlp-main.9)
- **multiPRover** reports proof-set F1 over multiple gold proofs, including a zero-shot single-proof setting. — [ACL Anthology 2021.naacl-main.287](https://aclanthology.org/2021.naacl-main.287)
- **"Explaining Answers with Entailment Trees"** (EntailmentBank). EMNLP 2021.
  - Metrics: **Leaves** F1 and AllCorrect; **Steps** F1 and AllCorrect, where a step is correct iff its input node set exactly matches the gold step; **Intermediates** F1 and AllCorrect (BLEURT > 0.28 for text matching); **Overall AllCorrect**.
  - Predicted intermediates are aligned to gold ones by the **Jaccard similarity of their ancestor leaf sets**.
  - Trees average about 3.2 steps (the paper also says 2.7) and range up to 17 steps.

  — [ACL Anthology 2021.emnlp-main.585](https://aclanthology.org/2021.emnlp-main.585) (ID confirmed via ACL Anthology preview pages); metric definitions from [ar5iv](https://ar5iv.labs.arxiv.org/html/2104.08661)
- NLProofS reports on EntailmentBank and RuleTaker with these metrics, e.g. the share of fully correct proofs in the distractor setting. — [ACL Anthology 2022.emnlp-main.7](https://aclanthology.org/2022.emnlp-main.7)
- **"Evaluation Metrics for Graph Generative Models: Problems, Pitfalls, and Practical Solutions"** (O'Bray et al.). ICLR 2022, verified. Current practice relies mostly on MMD, whose outcome depends strongly on kernel and parameter choices and can yield arbitrary model rankings. The paper gives practical recommendations. — [ICLR 2022 poster](https://iclr.cc/virtual/2022/poster/7082); [arXiv](https://arxiv.org/abs/2106.01098)
- Prior notes cover rule-faithfulness evaluation (soundness/completeness w.r.t. the model, ICLR 2024 / KR 2024) and the speed-vs-exact-tool format of Beurer-Kellner et al. (NeurIPS 2022).

### Inferences
- **Recommended metric suite** for full MulVAL graph generation, each item mapped to a precedent:
  - (1) **Per-predicate derived-fact precision/recall**, read as empirical soundness/completeness. This mirrors EntailmentBank "Intermediates" and the soundness/completeness of prior notes.
  - (2) **Rule-instance (AND node) P/R per rule id**, the analogue of EntailmentBank "Steps". A step is correct iff rule id plus exact premise set match.
  - (3) **Leaf P/R**, needed only if primitive facts are predicted; the analogue of "Leaves".
  - (4) **Derivation validity rate**: the fraction of predicted derived facts that have a *well-founded* derivation from predicted leaves under the rule base, checked by running the engine. This catches the unfounded loops of Section 2.
  - (5) **Depth-stratified recall** by first-derivation stage, following PRover's depth stratification.
  - (6) **Goal/path-level metrics**: recall of execCode/principalCompromised on target hosts, and attack-path-set F1 (each path a set of rule instances, as in multiPRover's proof-set F1).
  - (7) **AllCorrect per goal fact**: the full proof DAG of that goal is exact.
  - (8) **Wall-clock vs MulVAL**.
- **Report rare and bulk predicates separately**, so that netAccess cannot hide execCode errors (Section 4). Avoid MMD-only graph statistics, per O'Bray et al.
- **GED is only needed when entity IDs are not shared**, for example after re-identifying unresolved addresses on an unseen network. EntailmentBank's ancestor-leaf Jaccard alignment is then an accepted, cheap alternative to NP-hard GED.

### Gaps
- I found no accepted paper that evaluates *cyclic* derivation-graph generation, or that defines a well-foundedness validity metric.

---

## 7. Generalization across topologies when only one real topology exists

### Takeaway
Accepted reasoner papers almost always **train on synthetic or small instances and test on larger or different ones**: CLRS (16→64), IterGNN, S2V-DQN, NeuroSAT and Pointer Graph Networks. Networking has the closest synthetic-to-real precedent: RouteNet-Fermi (IEEE/ACM ToN 2023) trains on synthetic topologies and generalises to topologies 10× larger and to real traces. Theory warns that size generalization fails when local structure shifts (Yehudai, prior notes), and graphon transferability results have caveats.

With one real AIT topology, the defensible protocol is: **synthetic MulVAL-labelled corpus for training; AIT real snapshot and time windows for testing**.

### Cited Findings
- **"Learning Combinatorial Optimization Algorithms over Graphs"** (Dai, Khalil et al.; S2V-DQN). NeurIPS 2017, verified. Learned greedy heuristics "preserve their effectiveness even when used on graphs much larger than the ones they were trained on". — [NeurIPS 2017 poster](https://neurips.cc/virtual/2017/poster/9405); [arXiv](https://arxiv.org/abs/1704.01665v4)
- **"RouteNet-Fermi: Network Modeling With Graph Neural Networks"**. IEEE/ACM Transactions on Networking 31(6) 2023, journal, verified via DBLP.
  - It generalises to unseen topologies, traffic and routing.
  - Mean relative delay error is 6.24% on a test set that includes topologies an order of magnitude larger than training.
  - It reaches 5.64% on real packet traces and 11% on a physical testbed, and evaluates networks up to 300 nodes.

  — [DBLP](https://dblp.uni-trier.de/rec/journals/ton/GalmesPSRXSCBC23.html); [arXiv 2212.12070](https://arxiv.org/abs/2212.12070)
- IterGNN (NeurIPS 2020): train small, generalise to much larger graphs. — [NeurIPS proceedings](https://proceedings.neurips.cc/paper/2020/hash/b64a70760bb75e3ecfd1ad86d8f10c88-Abstract.html)
- **"Graphon Neural Networks and the Transferability of Graph Neural Networks"** (Ruiz et al.). NeurIPS 2020, verified. It bounds the GNN-to-graphon-NN output gap, with a discriminability/transferability trade-off. The **meta-review** says the analysis uses a deterministic graph sequence, so "a GNN trained on one graph transfers to other graphs drawn from the same graphon" does not follow. — [NeurIPS proceedings](https://papers.nips.cc/paper/2020/hash/12bcd658ef0a540cabc36cdf2b1046fd-Abstract.html); [meta-review](https://papers.nips.cc/paper_files/paper/2020/file/12bcd658ef0a540cabc36cdf2b1046fd-MetaReview.html)
- **SizeShiftReg** (Buffelli, Liò, Vandin). It simulates size shift via graph coarsening as a regulariser, with up to 30% gains on the 10% largest graphs. Reported as NeurIPS 2022 by search summaries; the proceedings page was not fetched. — [arXiv 2207.07888](https://arxiv.org/abs/2207.07888v2) **[venue unverified]**
- **Theory and evidence on size and chain-length generalization:**
  - Yehudai et al., ICML 2021: size generalization fails when local structure depends on size;
  - EpiGNN, ICLR 2025: regular GNNs fail on longer inference chains;
  - Paradox, IJCAI 2023: shifted generating distributions;
  - Pointer Graph Networks, NeurIPS 2020: ~5× larger graphs.

  All are in prior notes.
- **Inductive KG reasoners that transfer to unseen graphs** without entity embeddings: GraIL (ICML 2020, [PMLR](https://proceedings.mlr.press/v119/teru20a.html)), HC-MPNN (TMLR 2025, [mlanthology](https://mlanthology.org/tmlr/2025/huang2025tmlr-link)), and ULTRA (ICLR 2024, prior notes).

### Inferences
- **The real snapshot can only be a test set.** One real topology gives *no* topology-level training diversity, and time windows of AIT flows vary flows over a fixed topology.
  - Because labels are free (run MulVAL), the RouteNet/CLRS recipe is available: a synthetic generator of topologies, services, accounts, vulnerabilities and flows, labelled by MulVAL.
  - Vary host count, segmentation (`advances`/hacl density), CVE density and pivot-chain length to cover depth extrapolation (Section 1) and the zero-positive predicates (Section 4).
  - The Paradox and Yehudai results mean the generator must vary *local* structure, not just size. Report OOD splits by generator family, following the Paradox protocol.
- **Use an entity-agnostic, query-conditioned architecture** (GraIL/NBFNet/HC-MPNN family) with monotone/max aggregation (prior notes) to give transfer a chance. Per-host learned embeddings make cross-network generalization impossible by construction.
- **For the dynamic-flow requirement**, the generalisation claim splits in two:
  - across time windows on AIT (feasible, real);
  - across topologies (synthetic to AIT).

  Conflating them is a likely reviewer objection.

### Gaps
- I found no accepted ML-venue paper that trains on *synthetic security configurations* and tests on a real enterprise network for attack-graph prediction. Prior notes reached the same conclusion for MulVAL-emulating GNNs.
- The SizeShiftReg venue and the Mahdavi et al. CLRS follow-up venue were not verified.

---

## 8. Ranking: fatal vs serious-but-solvable vs manageable (for the goal "learn to generate the complete MulVAL AND/OR graph")

### Takeaway
Pursued literally, as end-to-end neural generation of all ~4×10^5 nodes and ~7×10^5 edges with guaranteed derivation validity, three obstacles are effectively **fatal**: scale combined with validity, well-foundedness on cyclic output, and zero-positive predicates. No accepted precedent covers any of them.

All three become **solvable** under a precedent-backed decomposition:
- neural prediction of primitive facts (OWA, noisy evidence) and of the rare core derived facts, using iterated forward-chaining steps;
- the MulVAL/Datalog engine expands the bulk and certifies well-foundedness.

### Cited Findings
- **Scale ceiling of accepted generators:** BiGG 100k nodes, unconstrained ([ICML 2020](https://icml.cc/virtual/2020/poster/6334)); EDGE thousands ([ICML 2023](https://icml.cc/virtual/2023/poster/25116)); LayerDAG ~400 (prior notes). Compare the real graph's 406,935 nodes and 93.3% R5 fan-out [own computation].
- **Validity enforcement in accepted proof generators is local:** PRover's ILP ([EMNLP 2020](https://aclanthology.org/2020.emnlp-main.9)), SPL ([NeurIPS 2022](https://proceedings.neurips.cc/paper_files/paper/2022/hash/c182ec594f38926b7fcb827635b9a8f4-Abstract.html)) and ConStruct (prior notes). The real graph's execCode core is cyclic [own computation].
- **Symbolic-engine-in-the-loop precedents:** Logic-LM ([Findings EMNLP 2023](https://aclanthology.org/2023.findings-emnlp.248)), ABL ([NeurIPS 2019](https://proceedings.neurips.cc/paper/2019/hash/9c19a2aa1d84e04b0bd4bc888792bd1e-Abstract.html)), NLProofS's verifier ([EMNLP 2022](https://aclanthology.org/2022.emnlp-main.7)).
- **Iterated-step precedents** for depth extrapolation: ProofWriter ([DOI](https://doi.org/10.18653/v1/2021.findings-acl.317)), FaiRR ([ACL 2022](https://aclanthology.org/2022.acl-long.77)), IterGNN ([NeurIPS 2020](https://proceedings.neurips.cc/paper/2020/hash/b64a70760bb75e3ecfd1ad86d8f10c88-Abstract.html)), Bansal et al. ([NeurIPS 2022](https://proceedings.neurips.cc/paper_files/paper/2022/hash/7f70331dbe58ad59d83941dfa7d975aa-Abstract.html)), DEAR ([NeurIPS 2024](https://papers.nips.cc/paper_files/paper/2024/hash/3b1675de6b49cc00084374213f8c38ae-Abstract-Conference.html)).

### Inferences
**Fatal, if pursued as free-form end-to-end generation**
1. **Output scale × hard validity.** Free-form generation would need roughly 4× BiGG's unconstrained scale *plus* rule-level validity, with no precedent. *Escape:* do not generate the R5/R6/R19 bulk (≈98% of AND nodes); let the engine expand it.
2. **Well-foundedness on cyclic output.** The attack-relevant core (all execCode and principalCompromised facts) lies in SCCs. Local-constraint decoders can emit unfounded self-supporting loops, and no accepted method guarantees least-model validity. *Escape:* certify by forward chaining from leaves (the engine), or generate in first-derivation-stage order so that every emitted fact is supported by earlier stages.
3. **Zero-positive / near-zero predicates** (accessFile 0, accessMaliciousInput 0, canAccessFile 4, principalCompromised 7) on the single snapshot. They are unlearnable from AIT alone. *Escape:* a synthetic MulVAL-labelled corpus, or delegating those rules to the engine.

**Serious but solvable (accepted remedies exist)**

4. **Topology generalization with one real topology.** Synthetic train → real test (RouteNet-Fermi, CLRS, S2V-DQN), with entity-agnostic conditional GNNs. Risk: Yehudai-type local-structure shift.
5. **Recursion-depth extrapolation.** Depth is only 6 on AIT, but grows with pivot chains. Use iterated forward-chaining steps with per-round supervision, IterGNN/recall-style recurrence, or DEQ with a monotone operator.
6. **Noisy, closed-world input facts.** Use probabilistic facts (Scallop/DeepProbLog), ABL-style abduction and OWA completion of hacl/vulExists. Evaluate against held-out windows or attack ground truth rather than CWA labels.
7. **Rare-class imbalance of core facts.** Use logit adjustment / balanced loss plus predicate-wise reporting.

**Manageable**

8. **N-ary binding.** Predicate-splitting on constant arguments reduces most derived predicates to unary/binary. Use HC-MPNN/StarE only for genuinely n-ary primitive predictions, and the labeling trick for symmetric hosts.
9. **Evaluation.** Canonical ground-atom IDs make typed node/edge P/R exact. Add EntailmentBank-style step/leaf metrics, a validity rate and depth-stratified recall.
10. **Fixed-depth expressivity.** Already settled in prior notes. It is not a separate blocker once family C/A/B is used.

**Net implication.** The defensible research object is not "a neural MulVAL graph generator". It is a neural model of the *uncertain parts* (evidence → primitive facts; Δ core facts per round) coupled to the exact engine. This decomposition carries accepted precedent from the Logic-LM, ABL, ProofWriter and NLProofS lines. A novelty claim could rest on two points:
- (i) learned per-round Δ-prediction with first-derivation-stage supervision on a cyclic AND/OR program;
- (ii) OWA primitive-fact completion from flows, evaluated with soundness, completeness and well-foundedness.

### Gaps
- The ranking is an inference from the precedents above plus measurements on a single snapshot. Its stability across other networks (depth, cycle size, rule-firing mix) is unknown.
- I did not survey 2026 preprints for very-large-graph generators with logical constraints. A dedicated search could change item 1's "no precedent" claim.
