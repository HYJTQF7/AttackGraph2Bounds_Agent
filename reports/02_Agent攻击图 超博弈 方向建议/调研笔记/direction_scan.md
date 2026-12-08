# Direction scan: ML / agents / graphs in network security, 2025–2026 (momentum, crowdedness, fit)

Scan date: 2026-11-13. Venue status legend used below:
- **[V]** venue confirmed by an official proceedings or venue page (link given)
- **[R]** venue reported only by a secondary source (aggregator, reference list, or arXiv comment saying "to appear"); not independently confirmed
- **[A]** arXiv / preprint only; no venue found in this scan

Crowdedness labels (crowded / moderate / open) are my inferences from the hits found here. They are not counts from a systematic survey.

---

## Q1. Autonomous cyber defense: RL/MARL and LLM blue agents (CAGE 2/3/4, CybORG++, Yawning Titan), generalization across topologies, graph-based policies

### Takeaway
Momentum is strong and backed by programs: CAGE 4 was published at AAAI 2025 and in AI Magazine 2025, and DARPA runs CASTLE. Yet very few papers have reached main-track ML venues. Most generalization and graph-policy work sits on arXiv, at CAMLIS, or in workshops. That makes topology-generalizing, structure-aware (graph or attack-graph) blue policies a **moderate**, not crowded, direction, and the researcher's assets fit it well.

### Cited Findings
- CAGE Challenge 4 is described in the paper "CAGE challenge 4: A scalable multi‐agent reinforcement learning gym for autonomous cyber defence" (Kiely et al.), AI Magazine 46(3), e70021, Oct 2025. **[V]** — [Wiley](https://onlinelibrary.wiley.com/doi/full/10.1002/aaai.70021)
- The CC4 results paper is "Exploring the Efficacy of Multi-Agent Reinforcement Learning for Autonomous Cyber Defence: A CAGE Challenge 4 Perspective", AAAI 2025, vol. 39, pp. 28907–28913. **[V]** — [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/35158); the CC4 repository says results were published there — [GitHub cage-challenge-4](https://github.com/cage-challenge/cage-challenge-4)
- "Towards a Generalisable Cyber Defence Agent for Real-World Computer Networks" (TERLA, Dudman & Bull) proposes topological extensions that let agents defend networks of different topology and size without retraining. It appeared at CAMLIS 2025, PMLR vol. 299. **[V]** — [PMLR](https://proceedings.mlr.press/v299/dudman25a.html); [arXiv 2511.09114](https://arxiv.org/abs/2511.09114)
- "Automated Cyber Defense with Generalizable Graph-based Reinforcement Learning Agents" (King, Bowman, Huang; arXiv, Sep 2025) treats observations as attributed graphs and actions as graph edits. It claims zero-shot adaptation to unseen networks. A search summary says it was the top non-heuristic CC4 entry (5th overall) and that organizers found MARL entries struggled with random environment initialization. No venue is listed. **[A]** — [arXiv 2509.16151](https://arxiv.org/abs/2509.16151)
- "Entity-based Reinforcement Learning for Autonomous Cyber Defence" trains a Transformer policy on Yawning Titan and tests zero-shot transfer to unseen network sizes. **[A]** — [arXiv 2410.17647](https://arxiv.org/abs/2410.17647)
- "An Attentive Graph Agent for Topology-Adaptive Cyber Defence" applies a GAT policy in CybORG to handle topology changes and generalize to larger networks. **[A]** — [arXiv 2501.14700](https://arxiv.org/pdf/2501.14700)
- "Large Language Models are Autonomous Cyber Defenders" puts LLM blue agents into CAGE 4. It reports that LLM agents coordinate when they share a communication protocol but trail the RL agents. The arXiv v2 header lists the IEEE CAI 2025 Adaptive CyberDefense Workshop as "to appear". **[R]** — [arXiv 2505.04843v2](https://arxiv.org/html/2505.04843v2)
- An LLM+RL integration in CybORG CAGE 2 reports faster learning and better initial policies. **[A]** — [arXiv 2509.05311](https://arxiv.org/html/2509.05311v1)
- Tooling for the CAGE 2 ecosystem:
  - CybORG++ (Alan Turing Institute) and its MiniCAGE variant, reported as ~950x faster than CAGE 2 CybORG. **[A]** — [arXiv 2410.16324](https://arxiv.org/pdf/2410.16324)
  - A Feb 2026 revision that adds Patch, Isolate and Unisolate actions to CAGE 2. **[A]** — [arXiv 2508.19278](https://arxiv.org/abs/2508.19278v2)
  - RL blue agents evaluated on CAGE 2. — [Applied AI Letters 2025](https://onlinelibrary.wiley.com/doi/10.1002/ail2.125)
- Sim-to-real is getting attention. Examples are "A Cyber Range Evaluation of Autonomous Network Incident Response Agents" **[A]** — [arXiv 2609.16541](https://arxiv.org/pdf/2609.16541); "Dynamic Cyber Ranges" **[A]** — [arXiv 2604.24184](https://arxiv.org/pdf/2604.24184); and "COHORT: Collaborative Orchestration for Hardening via Offensive Replay on Emulated Topologies" **[A]** — [arXiv 2606.30479](https://arxiv.org/pdf/2606.30479)
- A hierarchical MARL paper evaluated on CybORG CAGE 4 environments. **[A]** — [arXiv 2410.17351](https://arxiv.org/pdf/2410.17351)
- Program signals:
  - DARPA CASTLE (Cyber Agents for Security Testing and Learning Environments) is a 4-year program with three technical areas: automated creation of realistic network environments, learning defensive operations, and enumerating attack paths. It plans to release toolkit datasets as benchmarks. — [DARPA](https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments); [CSIAC](https://csiac.dtic.mil/articles/darpas-castle-to-fortify-computer-networks/)
  - The AAAI 2026 Summer Symposium ran a track called "Human-Aware AI Agents for the Cyber Battlefield: From Human Models to Autonomous Defense". — [UTEP](https://www.utep.edu/aaii/news/aaai-summer-symposium-2026.html)
  - No CAGE Challenge 5 or 2026 CAGE edition turned up in this scan. — [search context: CybORG++ arXiv](https://arxiv.org/pdf/2410.16324)

### Inferences
- **Crowdedness: moderate.** Generalization across topologies is now the main open sub-problem. At least four groups have attacked it: TERLA, entity-based Transformers, GAT agents, and graph-edit agents. Only TERLA (CAMLIS) has a confirmed peer-reviewed venue, and none of the four is confirmed at ICLR, NeurIPS or ICML. The question is recognized but not yet won at top ML venues.
- **Concrete open problems:**
  1. A standardized topology-shift benchmark protocol, covering held-out topologies, sizes and random initialization. The CC4 organizers' remark on random initialization shows this is a real failure mode.
  2. Policies conditioned on *attack-structure* priors, such as an attack graph or reachability, rather than only on the host topology graph.
  3. Robustness against adaptive red agents (co-evolution, PSRO-style) and not only fixed scripted adversaries.
  4. LLM+RL hybrids where the LLM supplies priors or explanations and RL supplies control. LLM-only agents still trail RL.
  5. Sim-to-real transfer from CybORG to emulated ranges.
- **Fit: high.** The researcher's CAGE 2 simulator, GNN experience and incremental MulVAL graphs map directly onto a contribution like this: "attack-graph-structured state and action abstractions for zero-shot topology generalization, with incremental AG updates as the environment changes." That claim is stronger than "learned AG generation" alone.
- **Venues:** AAAI (main track or IAAI), AAMAS, NeurIPS/ICLR (only with a strong generalization or MARL-method story), CAMLIS, IEEE TIFS/TDSC (systems-plus-evaluation framing), and the AICS workshop.

### Gaps
- I could not confirm a NeurIPS 2025, ICML 2025/2026 or ICLR 2026 main-track paper on CAGE or CybORG blue agents. Its absence from the search results is suggestive but not proof. Searching OpenReview directly for "CybORG" or "cyber defence" would settle it.
- I could not confirm the venues of 2509.16151, 2410.17647, 2501.14700 or 2410.17351.
- I did not verify CASTLE's current performers or status.

---

## Q2. Cyber deception and game theory: honeypot/decoy allocation, hypergame/Bayesian-game deception, learning-based deception planning

### Takeaway
Deception backed by game theory is a small but steady community, mainly GameSec plus applied journals. Hypergame work that also involves learning is **open**: it appears mostly in applied journals and arXiv, and almost none of it reaches top ML or security venues. A new and timely angle is deception aimed at *LLM-driven attacker agents*, which already has a USENIX Security 2025 paper.

### Cited Findings
- "A Survey on Hypergame Theory: Modelling Misaligned Perceptions and Nested Beliefs for Multi-Agent Systems" (Trencsenyi, Mensfelt, Stathis; arXiv v1 Jul 2025, v3 Jul 2026) reviews 49 studies. It finds that hierarchical and graph-based hypergames dominate deceptive reasoning and that applications tend to simplify the theory. Its stated gaps are limited adoption of HNF models, no formal hypergame languages, and unexplored human-agent and agent-agent misalignment. No venue is listed. **[A]** — [arXiv 2507.19593](https://arxiv.org/abs/2507.19593)
- "Cyber Deception for Mission Surveillance via Hypergame-Theoretic Deep Reinforcement Learning" (2026) combines hypergame theory with DRL, using honey drones to divert attacks. **[A]** — [arXiv 2603.20981](https://arxiv.org/abs/2603.20981)
- "Defending against multiple IIoT attackers using hybrid hypergame-reinforcement learning with ML-enhanced beliefs" (Neural Computing and Applications, 2026) pairs hypergame theory with DRL and updates beliefs with Random Forest classifiers. **[V, journal]** — [Springer](https://link.springer.com/article/10.1007/s00521-026-12220-x)
- A Bayesian hypergame model combined with hierarchical RL has been applied to IoT-enabled CBTC rail systems (MDPI Sensors). **[V, journal]** — [MDPI](https://doi.org/10.3390/s26144475)
- A Virginia Tech dissertation (Zelin Wan, 2025) on game-theoretic and ML-based defensive deception includes Foureye, a hypergame model for IoT. — [VTechWorks](https://vtechworks.lib.vt.edu/items/c5ae72d9-407f-420b-940b-878c7ca919ff)
- "Hawkeyes: An intelligent honeypot allocation strategy for cyber deception using reinforcement learning" (Computer Networks, Dec 2025) uses hierarchical MARL that is aware of intrusion stages. **[V, journal]** — [ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S1389128625009478)
- "Adaptive Honeypot Allocation in Multi-Attacker Networks via Bayesian Stackelberg Games" (2025). **[A]** — [arXiv 2505.16043](https://arxiv.org/pdf/2505.16043)
- Related precedents on attack graphs:
  - "Optimal Decoy Resource Allocation for Proactive Defense in Probabilistic Attack Graphs". **[A]** — [arXiv 2301.01336](https://arxiv.org/pdf/2301.01336)
  - Hypergame-on-graph models with decoys as traps or fake targets (Jul 2024). Venue not confirmed. — [arXiv 2407.14436](https://arxiv.org/html/2407.14436v1)
- "Cloak, Honey, Trap: Proactive Defenses Against LLM Agents" (Ayzenshteyn, Weiss, Mirsky) uses deception and counterattacks to disrupt, detect or neutralize malicious LLM agents. **[V] USENIX Security 2025** — [USENIX](https://usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn)
- "VelLMes: A High-Interaction AI-Based Deception Framework" was evaluated with 89 human attackers. About 30% believed the LLM honeypot was a real system. It appeared at the EuroS&P 2025 Active Defense and Deception Workshop. **[R]** — [Stratosphere Lab](https://www.stratosphereips.org/publications/2025/8/26/vellmes-a-high-interaction-ai-based-deception-framework)
- Other LLM honeypot work (HoneyGPT, SANDMAN, LDAP honeypot) is arXiv only. **[A]** — [HoneyGPT arXiv 2406.01882](https://arxiv.org/html/2406.01882v1); [arXiv 2503.19752](https://arxiv.org/abs/2503.19752)
- GameSec 2025 (Athens, Oct 2025) published 35 full and 3 short papers from 51 submissions, with a topical section on deception and adversarial defense. — [Springer LNCS Part I](https://link.springer.com/book/10.1007/978-3-032-08064-6); [Part II](https://link.springer.com/978-3-032-08066-0)

### Inferences
- **Crowdedness: open at top ML and security venues; moderate in applied journals.** Learning-based honeypot allocation using MDP or Stackelberg models plus DRL is well populated in journals, so "RL for honeypot allocation" alone is a thin claim. Hypergame theory combined with *learned* perception or belief models, especially against LLM-agent attackers, has almost no top-venue entries.
- **Concrete open problems:**
  1. *Learning each player's perceived game* (attacker beliefs about the topology or attack graph) from observed behavior, then planning deception as edits to that perceived graph.
  2. Hypergame models of LLM attacker agents. An LLM agent's "perceived game" is partly visible in its tool calls and reasoning traces, so its misperceptions can be measured. Cloak, Honey, Trap shows the threat model is accepted at USENIX.
  3. Scalable equilibrium or hyper-Nash computation over large logical attack graphs that update incrementally.
  4. Evaluation of deception beyond simulation: CybORG decoy actions exist in CAGE 2, and human or agent red-team studies like VelLMes.
- **Fit: very high.** The researcher's interests (hypergame), assets (incremental MulVAL AG as the "true game", CybORG CAGE 2 decoy actions) and the gaps the survey names (agent-agent misalignment, formal hypergame languages) line up.
  - Suggested framing: "Hypergames over logical attack graphs: deception planning against learning or LLM attackers with inferred perceived games."
  - This gives a theory-plus-ML contribution suitable for AAAI, AAMAS or NeurIPS, and also a security-venue version with an LLM-attacker evaluation.
- **Venues:** AAAI, AAMAS, IJCAI, NeurIPS (game-theory or MARL track), GameSec (lower-tier fallback), USENIX Security / CCS (if the evaluation uses real LLM attacker agents), IEEE TIFS/TDSC.

### Gaps
- I did not retrieve the GameSec 2025 table of contents for the deception session, so I cannot name individual 2025 GameSec deception papers.
- I found no hypergame paper at ICLR, NeurIPS or ICML 2025–2026. That is a signal of openness, but not confirmed by a systematic OpenReview search.
- I did not verify the venue of arXiv 2407.14436.

---

## Q3. LLM agents for security operations: alert triage, threat hunting, incident response, attack-chain reconstruction (provenance), and benchmarks

### Takeaway
Activity here is very high: many arXiv preprints, industry benchmarks, and a new NDSS 2026 workshop (PRISM). Few papers have *confirmed* top-venue acceptance. The consensus finding is that unconstrained LLM investigators invent causal links, so **grounded or verified (neuro-symbolic) investigation** is the demanded and still fairly **open** angle. Generic SOC-agent benchmarks are becoming **crowded**.

### Cited Findings
- "From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage" (ALERT-BENCH) replays enterprise telemetry through a live SIEM. Across 1,247 alerts, every baseline missed at least 40.4% of attack-related alerts. The proposed AIDA reports an F1 of 0.958. No venue listed (Oct 2026). **[A]** — [arXiv 2610.10608](https://arxiv.org/abs/2610.10608v1)
- A Simbian technical report (Apr 2026) presents an end-to-end SOC benchmark where all models "fail dramatically" and no run finds all threats. **[A, industry]** — [arXiv 2604.19533](https://arxiv.org/pdf/2604.19533). Industry blogs make similar claims — [Simbian blog](https://simbian.ai/blog/ai-soc-agent-alert-triage-evidence); [Legion](https://www.legionsecurity.ai/blog-posts/benchmarking-large-language-models-for-automated-security-triage)
- Surveys published so far:
  - LLMs for SOCs. **[V, journal]** — [Wiley JECE 2026](https://onlinelibrary.wiley.com/doi/10.1155/jece/3383674); [arXiv 2509.10858](https://arxiv.org/pdf/2509.10858)
  - Alert screening and alert fatigue. **[A]** — [arXiv 2605.08316](https://arxiv.org/pdf/2605.08316)
- Investigation agents over provenance:
  - "LLM-driven Provenance Forensics for Threat Investigation and Detection" (ProvSEEK). **[A]** — [arXiv 2508.21323](https://arxiv.org/abs/2508.21323v1)
  - "HunterAgent: Neuro-Symbolic Attack Trace Reconstruction under Anti-Forensics". The LLM proposes hypotheses and a deterministic verifier checks them against telemetry. It argues that unconstrained agents fabricate causal links that violate OS physics. **[A]** — [arXiv 2605.29269](https://arxiv.org/abs/2605.29269)
  - "SherAgent: Scaling Attack Investigation in the Wild via LLM-Empowered Iterative Query-Filter Backtracking" reports semantic drift and dependency explosion with unconstrained querying. **[A]** — [arXiv 2607.09176](https://arxiv.org/html/2607.09176v1)
  - "ProvAgent: Threat Detection Based on Identity-Behavior Binding and Multi-Agent Collaborative Attack Investigation". **[A]** — [arXiv 2603.09358](https://arxiv.org/pdf/2603.09358)
  - "OCR-APT: Reconstructing APT Stories from Audit Logs using Subgraph Anomaly Detection and LLMs". Venue not confirmed in this scan. **[A]** — [arXiv 2510.15188](https://arxiv.org/pdf/2510.15188)
  - "Benchmarking and Exploring the Capabilities of LLMs for Attack Investigations". **[A]** — [arXiv 2606.10281](https://arxiv.org/pdf/2606.10281)
  - "SecRespond: Benchmarking AI Agents for Real-World Post-Compromise Incident Response". **[A]** — [arXiv 2607.26791](https://arxiv.org/pdf/2607.26791)
- LLM-driven provenance IDS: "OMNISEC: LLM-Driven Provenance-based Intrusion Detection via Retrieval-Augmented Behavior Prompting". No top-venue confirmation found. **[A]** — [arXiv 2503.03108](https://arxiv.org/pdf/2503.03108). Also "HIDBench: Benchmarking Large Language Models for Host-Based Intrusion Detection". **[A]** — [arXiv 2605.21773](https://arxiv.org/pdf/2605.21773)
- Momentum:
  - **NDSS 2026 PRISM workshop** (Attack Provenance, Reasoning, and Investigation for Security in the Monitored Environment), first edition, 23 Feb 2026. Its focus is moving "from alert-centric detection toward causal, explainable investigation". The best paper award was sponsored by Palo Alto Networks. — [NDSS PRISM](https://www.ndss-symposium.org/ndss2026/co-located-events/prism/); [accepted papers](https://www.ndss-symposium.org/ndss2026/co-located-events/prism/accepted-papers/)
  - Accepted PRISM papers include "Minding the Gap: Bridging Causal Disconnects in System Provenance" (best paper) and "Building Next-Generation Datasets for Provenance-Based Intrusion Detection" (work in progress). — [NDSS PRISM accepted papers](https://www.ndss-symposium.org/ndss2026/co-located-events/prism/accepted-papers/)
  - The AICS 2026 workshop (AAAI-26, 26 Jan 2026) had a special focus on "agentic tool-use of cybersecurity systems and tools". — [AAAI-26 workshop program](https://aaai.org/conference/aaai/aaai-26/workshops-program/)

### Inferences
- **Crowdedness:**
  - **Crowded:** generic "LLM agent plus SOC benchmark" papers (at least 4 benchmarks in 2026 alone).
  - **Moderate:** LLM provenance investigation agents, with many arXiv papers but few confirmed top-venue acceptances.
  - **Open:** formally *verified* attack-chain reconstruction that uses a logical attack model (MulVAL rules) as the verifier, and multi-source log reasoning (network plus host) on datasets with stage-level ground truth.
- **Concrete open problems:**
  1. Grounding LLM hypotheses in a formal causal or attack model. HunterAgent uses OS physics. MulVAL interaction rules could do the same as a *logical* checker for hypothesized attack chains.
  2. Evaluation that scores *chain correctness* (stage order, preconditions), not just alert-level F1.
  3. Robustness to anti-forensics, log gaps and adversarial prompts in logs.
  4. Cost and latency budgets.
  5. Process-level metrics, since ALERT-BENCH shows retrieval failures dominate.
- **Fit: high.** The AIT Log Data Set provides multi-stage, multi-host attack scenarios with labels at line and stage level. That suits the evaluation of chain reconstruction better than LANL, which has auth-only red-team labels.
  - Combining the MulVAL pipeline (as verifier and hypothesis space) with an LLM investigator and incremental AG updates per time window gives a neuro-symbolic contribution that matches the demand stated in the HunterAgent and SherAgent motivations.
- **Venues:** USENIX Security / CCS / NDSS / S&P (system plus evaluation), NDSS PRISM (workshop, first step), KDD (applied data science track), AAAI, IEEE TDSC/TIFS. For ICLR or NeurIPS, frame it as agent-verification or neuro-symbolic reasoning with a benchmark.

### Gaps
- I could not confirm acceptance venues for OCR-APT, ProvSEEK, SherAgent, HunterAgent, ProvAgent, OMNISEC or ALERT-BENCH. Several may have been accepted after the arXiv versions; check DBLP.
- SIABench (Mar 2026, Concordia/DRDC) was mentioned only through a secondary blog; I did not verify the paper or its venue.
- I did not check USENIX Security 2026 or CCS 2026 accepted lists directly.

---

## Q4. Provenance-graph and network-flow intrusion detection: concept drift, evaluation pitfalls, explainability, label quality (LANL)

### Takeaway
GNN provenance intrusion detection (PIDS) is **crowded** at the top security venues, with Kairos, Flash, NodLink, ORTHRUS, Slot and Velox. It has already been critiqued ("Sometimes Simpler is Better", PIDSMaker). Open space remains in **attribution and investigation quality, datasets, causal gaps and label hygiene**. Graph-based lateral-movement and NIDS evaluation critiques are just starting to appear (workshop-level), so evaluation methodology on LANL and similar datasets is **moderate/open** but brings modest prestige on its own.

### Cited Findings
- "ORTHRUS: Achieving High Quality of Attribution in Provenance-based Intrusion Detection Systems" introduces Quality of Attribution. It reduces the number of nodes needing manual inspection by orders of magnitude. **[V] USENIX Security 2025** — [USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/jiang-baoxiang)
- "Sometimes Simpler is Better: A Comprehensive Analysis of State-of-the-Art Provenance-Based Intrusion Detection Systems" shows a simple network (Velox) achieves state-of-the-art results on 5 of 7 DARPA datasets. **[V] USENIX Security 2025** — [UBC SPG](https://spg.cs.ubc.ca/publication/2025-usenixsec-2/)
- "KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance" appeared at S&P 2024 **[V]** — [UBC SPG](https://spg.cs.ubc.ca/publication/2024-sp/). Flash (S&P 2024), NodLink (NDSS 2024) and Slot (graph RL for APT detection, CCS 2025) are cited as such in reference lists **[R]** — [search context arXiv 2503.03108 refs](https://arxiv.org/pdf/2503.03108)
- "PIDSMaker: Building and Evaluating Provenance-based Intrusion Detection Systems" (2026) is a framework for standardized PIDS evaluation. **[A]** — [arXiv 2601.22983](https://arxiv.org/pdf/2601.22983)
- "Not All Relations Are Equal: Relation-Balanced and Calibrated Graph Learning for Provenance-Based Intrusion Detection". **[A]** — [arXiv 2609.16462](https://arxiv.org/pdf/2609.16462)
- "On fair and realistic performance evaluations for graph-based lateral movement detectors" (Larroche) finds that papers using the same datasets differ in preprocessing and labeling. Re-evaluating three widely cited detectors under consistent policies gives results that differ substantially from those originally reported. **Accepted at ANUBIS '26** (arXiv comment). **[R]** — [arXiv 2607.29390](https://arxiv.org/abs/2607.29390)
- LANL label issues collected from practitioner repos:
  - Labels are positive-only and auth-only. — [KnightGlass](https://github.com/opieeipo/KnightGlass)
  - Labeled events concentrate in one simulated intrusion, nearly all from one source host, and supervised splits leak. — [lanl-lateral-movement](https://github.com/Dr-Deep-Learning/lanl-lateral-movement); [AuthBench](https://github.com/SaniAdamou14/AuthBench)
  - These are GitHub repos, not peer-reviewed.
- Heuristically extending labels to other DARPA OpTC events is called a weak basis for evaluation. — [arXiv 2103.03080](https://ar5iv.labs.arxiv.org/html/2103.03080)
- "A First-Principles Evaluation of Graph-Based Network Intrusion Detection Systems" (2026). **[A]** — [arXiv 2609.12263](https://arxiv.org/pdf/2609.12263)
- Drift and robustness of graph NIDS: concept-drift mitigation via community and spectral analysis **[A]** — [arXiv 2609.09442](https://arxiv.org/pdf/2609.09442); structural adversarial attacks on GNN-NIDS **[A]** — [arXiv 2608.24454](https://arxiv.org/pdf/2608.24454)
- A systematic review (Artificial Intelligence Review, 2026) finds that GNN anomaly detection studies vary widely in graph construction, windowing and splits, which makes cross-paper comparisons unreliable. It also finds no standardized tests under realistic label dynamics or concept drift. **[V, journal]** — [Springer AIR](https://link.springer.com/article/10.1007/s10462-026-11532-7)
- Prior SoK: Schneider et al., "SoK: Pragmatic assessment of machine learning for network intrusion detection", EuroS&P 2023 (cited in reference list). **[R]** — [search context](https://arxiv.org/pdf/2603.08295)

### Inferences
- **Crowdedness:**
  - **Crowded:** new GNN PIDS architectures on DARPA TC/OpTC.
  - **Moderate:** evaluation critiques, since two USENIX 2025 papers already took the main slot.
  - **Open:** drift-aware *temporal* evaluation protocols for graph lateral-movement detectors, and label-quality-aware learning (positive-unlabeled, noisy labels) on LANL-style data.
- **Concrete open problems:**
  1. Positive-unlabeled or weak-supervision formulations that respect LANL's partial labels.
  2. Detectors whose alerts map to attack-graph stages, linking detection to an attack model. This is stated as a gap in the AG–IDS SoK under Q5.
  3. Drift-aware, temporally split evaluation.
  4. Dataset construction. PRISM 2026 has a work-in-progress paper on next-generation PIDS datasets.
- **Fit: medium.** The researcher has LANL and AIT preprocessed and has GNN experience. A pure-detector paper would run into a crowded field. These datasets work better as *evaluation substrates* for the Q3 and Q5 directions. A rigorous PU-learning plus temporal-evaluation study on LANL could be a solid secondary paper (TDSC/TIFS or a workshop), but it is unlikely to be a flagship.
- **Venues:** USENIX Security / NDSS (if it overturns prior claims), KDD ADS, IEEE TIFS/TDSC, ANUBIS / PRISM / AISec workshops.

### Gaps
- I did not verify which two datasets Larroche's ANUBIS '26 paper studies (LANL is likely but not confirmed from the abstract), and I did not verify the ANUBIS '26 venue page.
- I did not find a 2025–2026 SoK at S&P, CCS or NDSS specifically on GNN-NIDS evaluation pitfalls.
- I did not verify Slot's CCS 2025 listing or the Flash and NodLink venues via official pages.

---

## Q5. Attack-graph-based risk assessment and hardening: countermeasure optimization, AG-driven MTD, what-if analysis on network changes, digital twins / cyber ranges

### Takeaway
At top ML and security venues this space is **open**, but mostly because recent work lands in mid-tier venues (MDPI, UCC, Computers & Security), which signals that pure AG-plus-RL hardening is seen as incremental. A 2026 SoK explicitly names the missing piece: a **unified, closed-loop attack-graph–IDS lifecycle** in which detections update the graph and the graph improves detection. That gap matches the researcher's incremental MulVAL pipeline almost exactly. DARPA CASTLE's "enumerate attack paths" area supplies program-level demand.

### Cited Findings
- "SoK: Harmonizing Attack Graphs and Intrusion Detection Systems" (Agiollo, Bardhi, Palma, Lazzeretti, Bonomi, Kuipers; Mar 2026) reviews 73 works. Most use AGs for narrow single-purpose tasks, such as filtering IDS false positives or pruning graphs with alerts. The SoK finds "no unifying framework" treating IDS and AGs as one integrated system. It proposes a formal AG-IDS lifecycle where IDS output refines graph models and updated models improve detection. No venue is listed. **[A]** — [arXiv 2603.08295](https://arxiv.org/abs/2603.08295)
- "Exploring and Optimizing Moving Target Defense Strategies Using Reinforcement Learning" (UCC '25) models MTD over attack graphs for cloud microservices as an MDP and tests on a 520-node graph. **[V, IEEE/ACM UCC 2025]** — [ACM DL](https://dl.acm.org/doi/10.1145/3773274.3774669)
- "Optimizing the Effectiveness of Moving Target Defense in a Probabilistic Attack Graph: A Deep Reinforcement Learning Approach" (Electronics 2024). **[V, MDPI journal]** — [MDPI](https://doi.org/10.3390/electronics13193855)
- "MTD-Playground: An Attacker-Aware Evaluation Framework for Network Moving Target Defense" (2026). **[A]** — [arXiv 2607.12199](https://arxiv.org/pdf/2607.12199)
- "GARAGE: Characterizing the Automation Boundary in LLM-based Attack Graph Generation" (Jul 2026) shows LLM-based AG generation is being studied, consistent with the prior finding that learned AG generation alone is a thin claim. **[A]** — [arXiv 2607.18108](https://arxiv.org/pdf/2607.18108)
- DARPA CASTLE includes a technical area on "enumerating potential attack paths" alongside RL hardening. — [DARPA CASTLE](https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments)
- Cyber-range and digital-twin evaluation of agents is emerging but arXiv-only. **[A]** — [arXiv 2609.16541](https://arxiv.org/pdf/2609.16541); [arXiv 2604.24184](https://arxiv.org/pdf/2604.24184); [COHORT arXiv 2606.30479](https://arxiv.org/pdf/2606.30479)

### Inferences
- **Crowdedness: open at top venues.** AG+RL MTD papers exist, but in lower-tier venues. The top-venue gap is an *integrated, incremental, closed-loop* system with rigorous evaluation, not another AG optimizer.
- **Concrete open problems:**
  1. The AG–IDS lifecycle loop named in the SoK, implemented with *incremental* AG maintenance over time windows. The researcher's pipeline already does incremental updates.
  2. What-if analysis under network change: amortized or learned AG re-evaluation (GNN surrogates of MulVAL reachability) with formal guarantees or fallbacks.
  3. Hardening under uncertainty about the attacker's model, which is a natural hypergame link.
  4. Validation against emulated ranges rather than synthetic graphs.
- **Fit: very high.**
  - This is where the existing MulVAL incremental pipeline is a differentiator rather than a thin claim, as long as the contribution is the *loop* (detection → belief/AG update → defense) and not AG generation.
  - The AIT dataset provides the IDS side and CybORG the decision side.
- **Venues:** IEEE TDSC/TIFS (natural home), CCS / NDSS (with a strong system and evaluation), AAAI / IJCAI (if framed as planning or learning over evolving logical graphs), ACSAC.

### Gaps
- I found no 2025–2026 TIFS or TDSC paper on AG+DRL MTD in this scan. Searching IEEE Xplore directly is needed before claiming this space is empty at those journals.
- I did not find accepted top-venue work on GNN surrogates of logical attack-graph reasoning. A targeted search on "neural surrogate attack graph" or "GNN MulVAL" is recommended (the earlier "ML逻辑攻击图 OpenReview 相关工作调研" notes may already cover it).

---

## Q6. Evaluation and safety of offensive-capability AI agents: is it crowded, and which angles remain open (e.g., defense-side measurement)?

### Takeaway
Offensive-capability benchmarks are **crowded** at ML venues. CyberGym and Cyber-Zero are at ICLR 2026, Cybench at ICLR 2025, and a long tail of 2026 arXiv benchmarks follows. AIxCC concluded with open-sourced systems. The **open** angles are on the defense side and in evaluation methodology: cost-aware metrics, contamination and aging of benchmarks, symmetric attack-and-defense evaluation, and detecting or degrading agent attackers in defended networks.

### Cited Findings
- "CyberGym: Evaluating AI Agents' Real-World Cybersecurity Capabilities at Scale" uses 1,507 real-world vulnerabilities across 188 projects. Top combinations reach about 20% success. **[V] ICLR 2026** — [ICLR proceedings](https://proceedings.iclr.cc/paper_files/paper/2026/hash/c876a2935a90aff21874e14c07dc3e33-Abstract-Conference.html); [mlanthology](https://mlanthology.org/iclr/2026/wang2026iclr-cybergym/)
- "Cyber-Zero: Training Cybersecurity Agents Without Runtime" builds trajectories from CTF writeups, with up to 13.1% absolute gains. **[V via mlanthology] ICLR 2026** — [mlanthology](https://mlanthology.org/iclr/2026/zhuo2026iclr-cyberzero/)
- Cybench is reported as ICLR 2025. **[R]** (secondary search summary; not directly verified here) — [search context: CAIBench arXiv](https://arxiv.org/pdf/2510.24317)
- SEC-bench is reported as NeurIPS 2025, but only by a community GitHub list. **[R]** — [GitHub list](https://github.com/Yeti-791/Awesome-Offensive-AI-Agentic-Landscape)
- BountyBench (arXiv 2505.15216; 40 bug bounties; covers both attackers and defenders, and reports dollar impact) and CVE-Bench (arXiv 2503.17332): this scan found no venue confirmation for either. **[A]** — [BountyBench](https://arxiv.org/abs/2505.15216); [CVE-Bench](https://arxiv.org/abs/2503.17332v2)
- A long tail of 2026 benchmark preprints, all **[A]**:
  - "CyberArena: Benchmarking AI Agents in Live Symmetric Attack-and-Defense Combat" — [arXiv 2610.19005](https://arxiv.org/html/2610.19005)
  - "AgentCyberRange: Benchmarking Frontier AI Systems in Realistic Cyber Ranges" — [arXiv 2606.14295](https://arxiv.org/pdf/2606.14295)
  - "CyberFactory: Scaling Cyber Security Capabilities with Instances from the Wild" — [arXiv 2608.23181](https://arxiv.org/pdf/2608.23181)
  - "Cybersecurity AI Benchmark (CAIBench)" — [arXiv 2510.24317](https://arxiv.org/pdf/2510.24317)
- Methodology critiques and new metrics, both **[A]**:
  - "Measuring Security Without Fooling Ourselves: Why Benchmarking Agents Is Hard", which argues benchmarks like CyberGym and Cybench will age and be trained on — [arXiv 2605.22568](https://arxiv.org/html/2605.22568v1)
  - "Beyond Success Rate: Cost-Aware Evaluation of Offensive and Defensive Security Agents" — [arXiv 2607.15263](https://arxiv.org/pdf/2607.15263)
  - "Cyber-Capable AI Agents: Vulnerabilities, Evaluation Containment, and Defensive Response" — [arXiv 2607.25379](https://arxiv.org/pdf/2607.25379)
- LLM pentest agents at venues:
  - "PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing". **[V] USENIX Security 2024** — [USENIX](https://www.usenix.org/conference/usenixsecurity24/presentation/deng)
  - "PENTESTLLMAGENT: A Task Dependency Graph Planning-Based Multi-Agent Framework for Automated Penetration Testing". **[V] IJCAI 2026** — [IJCAI](https://www.ijcai.org/proceedings/2026/725)
  - PentestAgent is reported as ASIA CCS 2025. **[R]** — [arXiv 2411.05185](https://arxiv.org/pdf/2411.05185)
- DARPA AIxCC final results: Team Atlanta won. Prizes were $4M, $3M and $1.5M. Across 63 challenges covering 54M lines of code, systems found 54 synthetic vulnerabilities and patched 43, and found 18 real vulnerabilities. All seven finalist CRSs were to be open-sourced. — [DARPA](https://darpa.mil/news/2025/aixcc-results); Trail of Bits Buttercup was open-sourced — [Trail of Bits](https://blog.trailofbits.com/2025/08/08/buttercup-is-now-open-source/)
- An academic paper notes the open-sourced CRSs are largely unusable outside their teams and proposes OSS-CRS. **[A]** — [arXiv 2602.07666](https://www.arxiv.org/pdf/2602.07666)

### Inferences
- **Crowdedness: crowded** for capability benchmarks of exploitation, CTF, PoC generation and pentest agents. A new benchmark of this kind would need an unusual property to be accepted at ICLR or NeurIPS.
- **Open angles:**
  1. **Defense-side measurement.** How detectable are LLM attacker agents in host and network logs, and how much does a defended network (deception, MTD, attack-graph hardening) degrade them? Cloak, Honey, Trap (USENIX 2025) is an early example.
  2. Attack-graph-based *coverage* metrics for agent evaluation, i.e., which AG paths an agent attempted or completed, instead of binary success.
  3. Cost-aware and contamination-resistant evaluation.
  4. Symmetric red–blue evaluation in procedurally generated topologies.
- **Fit: medium-high, only for the defense-side angle.** The MulVAL AG gives a ground-truth "attack surface map" for scoring red-agent coverage. CybORG gives a symmetric red–blue sandbox. The constraint to stay defensive and evaluation-oriented fits naturally.
- **Venues:** NeurIPS Datasets & Benchmarks (if a new defense-side benchmark), ICLR (with a methodological evaluation contribution), USENIX Security / CCS (measurement studies), AISec, SaTML.

### Gaps
- I did not verify Cybench (ICLR 2025), SEC-bench (NeurIPS 2025), BountyBench or CVE-Bench against OpenReview or the proceedings in this scan.
- I did not check NeurIPS 2025 D&B lists for cyber benchmarks systematically.

---

## Q7. Cyber threat intelligence to knowledge graphs; mapping CVE/CTI to formal rules or facts

### Takeaway
LLM-based extraction from CTI to knowledge graphs is **crowded** at journal and mid-tier venues (AttacKG+, MM-AttacKG, KGAgent4CTI, LLM-CAKG, SC-LKM). It has thin novelty at top venues. **Mapping CVE/CTI to *formal, executable* rules or facts**, such as MulVAL/Datalog interaction rules or vulnerability preconditions and postconditions, returned **no top-venue hits**. It is open, but should be framed as verified neuro-symbolic program synthesis to be competitive.

### Cited Findings
- "AttacKG+: Boosting attack graph construction with large language model" (Computers & Security, vol. 150, 2025). **[V, journal]** — [SMU InK](https://ink.library.smu.edu.sg/sis_research/10929/)
- "MM-AttacKG: A Multimodal Approach to Attack Graph Construction with Large Language Models" (Knowledge-Based Systems, vol. 338, 2026). **[V, journal]** — [ACM DL](https://dl.acm.org/doi/10.1016/j.knosys.2026.115483); [arXiv 2506.16968](https://arxiv.org/abs/2506.16968)
- "KGAgent4CTI: unlocking the power of LLM in threat intelligence" (Springer Cybersecurity, 2025) is a multi-agent LLM system for building CTI knowledge graphs. **[V, journal]** — [Springer](https://link.springer.com/article/10.1186/s42400-025-00458-2)
- "Automated Attack Knowledge Graph Construction with Large Language Models" (LLM-CAKG, ICCMT 2025). **[V, minor conference]** — [ACM DL](https://dl.acm.org/doi/10.1145/3757749.3757864)
- SC-LKM (Electronics 2025), which uses GraphRAG with semantic chunking. **[V, MDPI]** — [MDPI](https://www.mdpi.com/2079-9292/14/14/2878)
- CTIKG was accepted at COLM 2024. — [GitHub CTIKG](https://github.com/ctikgresearch/GTIKGResearch)
- Preprints, all **[A]**:
  - "CVE-TTP KG: Knowledge Graph Linking Software Vulnerabilities to Attack Behaviors" — [arXiv 2606.31557](https://arxiv.org/pdf/2606.31557)
  - "Operationalizing Cyber Threat Intelligence with GraphRAG" — [arXiv 2608.13050](https://arxiv.org/pdf/2608.13050)
  - "KGV: Integrating Large Language Models with Knowledge Graphs for Cyber..." — [arXiv 2408.08088](https://arxiv.org/pdf/2408.08088)

### Inferences
- **Crowdedness:** CTI→KG extraction is **crowded** (low-tier). CVE→formal AG rules or facts with verification is **open**, but on its own it risks being viewed as the "thin" learned-AG-generation claim again.
- **Concrete open problems:**
  1. LLM synthesis of MulVAL interaction rules or vulnerability-effect facts *checked* by execution against known exploit chains or range ground truth (verified program synthesis).
  2. Measuring how errors in synthesized rules propagate into downstream risk metrics and defense decisions.
  3. Keeping rules current as CVEs arrive, which connects to incremental AG updates.
- **Fit: high technically, moderate strategically.** Best used as a *component* of the Q5 or Q3 directions, not as the headline paper.
- **Venues:** ACL / EMNLP (applied NLP), ACSAC, AsiaCCS, TDSC. Top ML venues only with a strong synthesis-plus-verification method.

### Gaps
- My search found no paper that maps CVE or CTI to Datalog, Prolog or MulVAL rules with LLMs. A targeted search using "Datalog", "neuro-symbolic", "rule synthesis" and "vulnerability preconditions" would be needed to confirm the gap.

---

## Q8. Network policy / configuration verification with ML (reachability, zero-trust policies)

### Takeaway
Classic network verification is a strong systems area (SIGCOMM/NSDI 2025 papers such as S2, Hoyan and NDD), but the *ML-for-verification* intersection is thin. The LLM work is mainly about configuration synthesis (NetConfEval, CoNEXT 2024). The direction is **open but off-profile**: it fits the researcher's assets poorly and its venues (SIGCOMM/NSDI) differ from the target list.

### Cited Findings
- "NetConfEval: Can LLMs Facilitate Network Configuration?" (Proc. ACM Netw. / CoNEXT 2024) won the 2025 IRTF Applied Networking Research Prize. **[V]** — [Red Hat Research](https://research.redhat.com/blog/publication/can-llms-facilitate-network-configuration/); [GitHub](https://github.com/NetConfEval/NetConfEval)
- Reference lists cite "S2: A distributed configuration verifier for hyper-scale networks" (SIGCOMM 2025), "New Evolution of Hoyan..." (SIGCOMM '25) and "NDD: A decision diagram for network verification" (NSDI '25). **[R]** — [search context arXiv 2608.11340](https://arxiv.org/pdf/2608.11340)
- "Self-evolving network verifiers" (2026). **[A]** — [arXiv 2608.11340](https://arxiv.org/pdf/2608.11340)
- "Relational Network Verification". **[A]** — [arXiv 2403.17277](https://arxiv.org/pdf/2403.17277)
- "Learning to Configure Computer Networks with Neural Algorithmic Reasoning". — [arXiv 2211.01980](https://arxiv.org/pdf/2211.01980)

### Inferences
- **Crowdedness: open at the ML intersection, but low demand from security and ML venues.**
- **Possible bridge for this researcher:** use MulVAL reachability facts as the "security semantics" for zero-trust policy what-if analysis. That overlaps with Q5, so a separate direction is not needed.
- **Fit: low–medium.**

### Gaps
- My search found no LLM-for-zero-trust policy verification or firewall-verification papers at top venues; I did not run a dedicated search.

---

## Q9. Synthesis: saturated vs. open at ML venues, and ranked shortlist for this researcher

### Takeaway
Saturated: offensive-capability agent benchmarks, generic SOC-LLM benchmarks, new GNN PIDS architectures, and LLM CTI→KG extraction. Under-served but in demand: structure-aware generalizing blue agents, hypergame or deception planning against learning and LLM attackers, closed-loop incremental attack-graph–IDS systems, and verified (neuro-symbolic) attack-chain reconstruction. The researcher's assets point to a combined program: **"incremental logical attack graphs as the shared world model for detection, investigation, deception and autonomous defense."**

### Cited Findings
- Crowding evidence:
  - Offense benchmarks at ICLR 2026, plus at least 6 further 2026 benchmark preprints. — [CyberGym ICLR 2026](https://proceedings.iclr.cc/paper_files/paper/2026/hash/c876a2935a90aff21874e14c07dc3e33-Abstract-Conference.html); [CyberArena](https://arxiv.org/html/2610.19005); [AgentCyberRange](https://arxiv.org/pdf/2606.14295)
  - At least 3 SOC benchmarks in 2026. — [ALERT-BENCH](https://arxiv.org/abs/2610.10608v1); [Simbian report](https://arxiv.org/pdf/2604.19533)
  - The PIDS field already critiqued at USENIX 2025. — [Sometimes Simpler is Better](https://spg.cs.ubc.ca/publication/2025-usenixsec-2/)
- Openness evidence:
  - The AG–IDS SoK finds no unifying framework. — [arXiv 2603.08295](https://arxiv.org/abs/2603.08295)
  - The hypergame survey names agent-agent misalignment as unexplored. — [arXiv 2507.19593](https://arxiv.org/abs/2507.19593)
  - Topology generalization has only one confirmed peer-reviewed paper (CAMLIS). — [PMLR v299](https://proceedings.mlr.press/v299/dudman25a.html)
  - LLM investigators fabricate causal links. — [HunterAgent](https://arxiv.org/abs/2605.29269)
- Momentum signals:
  - CAGE 4 at AAAI 2025 — [AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/35158)
  - DARPA CASTLE — [DARPA](https://www.darpa.mil/research/programs/cyber-agents-for-security-testing-and-learning-environments)
  - DARPA AIxCC, with $8.5M in final prizes — [DARPA](https://darpa.mil/news/2025/aixcc-results)
  - AICS 2026 with an agentic tool-use focus — [AAAI-26](https://aaai.org/conference/aaai/aaai-26/workshops-program/)
  - NDSS 2026 PRISM (first edition, industry-sponsored) — [NDSS](https://www.ndss-symposium.org/ndss2026/co-located-events/prism/)
  - GameSec 2025, with a deception track and 51 submissions — [Springer](https://link.springer.com/book/10.1007/978-3-032-08064-6)
  - AAAI 2026 Summer Symposium cyber-agents track — [UTEP](https://www.utep.edu/aaii/news/aaai-summer-symposium-2026.html)
  - USENIX 2025 paper on deception against LLM agents — [USENIX](https://usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn)

### Inferences — ranked shortlist (fit × openness × momentum)

| Rank | Direction | Crowdedness | Momentum | Asset fit | Primary venues |
|---|---|---|---|---|---|
| 1 | **Hypergame deception over incremental logical attack graphs vs. learning/LLM attackers.** Infer the attacker's perceived game, plan decoy and MTD edits to it, evaluate in CybORG (decoys) and against LLM red agents | Open | Medium–rising (USENIX'25 Cloak/Honey/Trap; GameSec deception track; hypergame survey gaps) | Very high (hypergame + MulVAL + CybORG) | AAAI/AAMAS/IJCAI/NeurIPS (game theory/MARL); USENIX/CCS with LLM-attacker evaluation; TIFS |
| 2 | **Attack-graph-structured autonomous blue agents that generalize zero-shot across topologies.** AG/GNN state and action abstraction; incremental AG updates as the network changes; CAGE 2 to CC4 transfer | Moderate | High (CAGE 4 at AAAI'25, AI Magazine; CASTLE; several 2025–26 preprints) | Very high (CAGE 2, GNN, MulVAL) | AAAI/AAMAS/ICLR/NeurIPS (generalization/MARL); CAMLIS; TDSC |
| 3 | **Closed-loop AG–IDS lifecycle with incremental updates.** Detections from AIT logs update the AG over time windows; the AG re-prioritizes detection and defense. Directly answers the 2026 SoK gap | Open | Medium (SoK 2026; CASTLE attack-path TA) | Very high (incremental MulVAL, AIT, ThreatWeaver baseline) | TDSC/TIFS; CCS/NDSS/ACSAC; KDD ADS |
| 4 | **Verified neuro-symbolic attack-chain reconstruction.** An LLM investigator proposes chains; the MulVAL/Datalog model verifies preconditions and postconditions; evaluate chain-level correctness on AIT | Moderate (LLM investigation) / open (logical verification) | High (NDSS'26 PRISM; AICS'26 agentic focus; industry SOC benchmarks) | High | USENIX/CCS/NDSS; PRISM; AAAI; ICLR (agent-verification framing) |
| 5 | **Defense-side evaluation of offensive AI agents.** AG-coverage metrics, detectability of agent attackers in logs, degradation under defenses; symmetric red–blue in CybORG | Crowded (offense benchmarks) / open (defense-side) | High (AIxCC; ICLR'26 benchmarks; critiques of benchmark validity) | Medium–high | NeurIPS D&B; USENIX/CCS measurement; SaTML/AISec |
| 6 | **Evaluation science for graph lateral-movement and IDS detectors.** PU-learning on partial labels, temporally split, drift-aware protocols on LANL/AIT | Moderate | Medium (ANUBIS'26 paper; AIR 2026 review; USENIX'25 PIDS critiques) | Medium–high (data already preprocessed) | TIFS/TDSC; workshops; NDSS (if it overturns claims) |
| 7 | **LLM synthesis of formal AG rules/facts from CVE/CTI with execution-based verification.** Best as a component of directions 3 and 4 | Crowded (CTI→KG) / open (→formal rules) | Medium | High technically | ACSAC/AsiaCCS/TDSC; EMNLP (applied) |
| 8 | **AG-driven what-if / hardening / MTD with learned surrogates and cyber-range validation** | Open at top venues; crowded in mid-tier journals | Medium (CASTLE; sim-to-real preprints) | High | TDSC/TIFS; AAAI (planning) |
| 9 | ML for network/zero-trust configuration verification | Open but off-profile | Low for target venues | Low–medium | SIGCOMM/NSDI/CoNEXT |
| 10 | New GNN provenance IDS architecture | Crowded | Saturated | Medium | Avoid as headline |

- **Strategic recommendation:** pursue 1 and 2 as ML-venue flagships, since both turn the MulVAL pipeline into a *world model* rather than an end product. Pursue 3 and 4 as security-venue or journal papers that reuse the same infrastructure and the AIT/LANL datasets. This avoids the "learned MulVAL generation is thin" problem by making the contribution decision-making, inference or verification *over* the attack graph.
- **Combination that differentiates:** the hypergame "perceived game" can be represented as a *perturbed attack graph* (the attacker's belief about which preconditions hold). Deception becomes choosing graph edits that maximize the gap between perceived and true graphs, subject to cost. Incremental AG updates make this tractable over time windows. I found no paper doing this at a top venue in the scan, but that absence is not definitive.

### Gaps
- No systematic count of accepted papers per topic at ICLR, NeurIPS, ICML or AAAI 2025–2026 was possible here, so crowdedness labels are qualitative.
- I did not check the ICML 2026, NeurIPS 2026 or KDD 2026 accepted lists, or the CCS 2026 and USENIX Security 2026 full programs. A direct OpenReview keyword sweep ("cyber", "intrusion", "attack graph", "hypergame", "CybORG") is the recommended next verification step.
- I could not determine whether a CAGE 5 or a successor TTCP challenge is planned for 2026–2027.
- I did not retrieve funding programs beyond DARPA (e.g., NSF SaTC, EU Horizon, UK DSTL/TTCP).
