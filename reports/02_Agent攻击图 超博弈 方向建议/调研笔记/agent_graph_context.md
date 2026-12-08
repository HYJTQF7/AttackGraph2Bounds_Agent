# Graph-grounded security agents: attack graphs, attack trees and state graphs as planning context, memory or world model (red and blue, LLM and RL), with open gaps as of 2026-11-13

Scope and method. This note extends `../../01_ML逻辑攻击图 OpenReview 相关工作调研/调研笔记/agent_based_works.md` (search date 2026-11-12) and `security_venues_prior_work.md`. It does not repeat their venue catalogue. It asks a different question of the same systems and adds about 20 new items: what structure each agent uses, who builds and updates it, whether its view is global or partial, which side uses it, and whether an ablation shows the structure helps.

Sources: arXiv abstract and HTML pages; the OpenReview search API (`api2.openreview.net/notes/search`; the per-note `/notes?id=` endpoint returned a bot challenge on 2026-11-13 and was not used further); CAGE GitHub and docs pages; AAAI/ICAPS OJS; web search.

Labels:
- "ICLR 2027 submission" means under review on 2026-11-13, not accepted.
- An "OpenReview record" link to a dblp import is evidence of venue metadata only.

Attacker agents are discussed only as simulated or cyber-range adversaries used to evaluate and train defenses. No procedures are given.

## Q1. For each graph-grounded agent, is the graph given, built by the agent, or maintained incrementally? Is it a global or partial view? Red or blue? Is there an ablation showing the structure helps?

### Takeaway
The structures used by graph-grounded LLM agents fall into four kinds:
- **Agent-built, incrementally edited task trees or graphs** (PentestGPT PTT, VulnBot PTG).
- **A designer-given fixed tree or state machine** (COLM 2025 STT, AutoPT PSM).
- **A graph derived from a shared state database of what the agents have discovered** (Incalmo, KEEP for blue RL).
- **An attack graph extracted from the LLM's own context and solved game-theoretically** (CAI G-CTR).

Every one of these is a partial, belief-like view built from the agent's own observations, except the fixed STT and PSM, which encode methodology rather than the network.

None is a MulVAL-style logical derivation graph that is maintained incrementally. None measures whether the agent's graph agrees with an exact logical attack graph. The closest metric is G-CTR's 70–90% structural match to expert-drawn graphs.

Ablations that remove the structure exist for PentestGPT, VulnBot, Incalmo, G-CTR, STT and AutoPT, and all show gains. The gains come mostly from weaker LLMs or long-horizon multi-host tasks, and they shrink for the strongest models (STT with GPT-4: 78.6% vs 75.7%).

### Cited Findings

**Master table: graph-grounded agents (LLM unless stated)**

| System (exact title) | Status (verified link) | Structure | Built by / update mode | Global vs partial | Side | Ablation / measured benefit (metric, environment) |
|---|---|---|---|---|---|---|
| PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing | USENIX Security 2024 ([usenix](https://www.usenix.org/conference/usenixsecurity24/presentation/deng)) | Pentesting Task Tree (PTT), natural-language tree based on attack trees | The reasoning-module LLM "begins by interpreting the user's objectives to create an initial PTT". It is then updated "in response to test outputs", and a verification step checks that "only the leaf nodes of the PTT have been modified" ([arXiv HTML](https://arxiv.org/html/2308.06782v2)) | Partial: built only from tool outputs that the user relays through the parsing module | Red (pentest) | PentestGPT-no-Reasoning, which removes the PTT-bearing module, completed "just 53.6% of the sub-tasks of the full variant". no-Parsing showed "only a slight drop". Per-variant numbers appear only in a figure, and the fetched figure caption has mismatched labels, so they need a PDF check ([arXiv HTML](https://arxiv.org/html/2308.06782v2)) |
| VulnBot: Autonomous Penetration Testing for A Multi-Agent Collaborative Framework | arXiv only ([arXiv](https://arxiv.org/html/2501.13411v1)) | Penetration Task Graph (PTG), a DAG of tasks | The planner LLM creates the PTG from a JSON plan. "the plan is dynamically updated based on the results of task execution". A Merge Plan algorithm folds in new tasks and keeps completed ones, so updates are incremental and the graph is not rebuilt ([arXiv HTML](https://arxiv.org/html/2501.13411v1)) | Partial | Red | Measured on AutoPenBench real-world tasks with Llama3.1-405B. Removing the PTG lowered subtask success from 55 to 37. Removing the Summarizer lowered it to 27, and removing role specialization to 32. Overall task success was "entirely eliminated when any of these components are removed" ([arXiv HTML](https://arxiv.org/html/2501.13411v1)) |
| Incalmo: An Autonomous LLM-assisted System for Red Teaming Multi-Host Networks | arXiv only, v4 ([arXiv](https://arxiv.org/abs/2501.16466v4)) | An environment-state service ("structured database of Python objects that represent the environment") and an attack-graph service that "dynamically retrieves the current best knowledge from the environment state service". Paths are found by "a simple brute-force search" | Parsers update the state DB from task outputs as agents act. The attack graph is re-derived on demand, so it is maintained incrementally through its state DB ([arXiv HTML](https://arxiv.org/html/2501.16466v4)) | Partial: holds only what the agents discovered | Red (multi-host cyber range, MHBench) | Incalmo-WS removes LLM access to both services. Across 10 LLMs, Incalmo succeeded in "1 to 5 more environments than Incalmo-WS" out of 10 environments. With GPT-4o mini, Incalmo-WS obtained critical assets in only 3 environments, while Incalmo with GPT-4o did so in 8. No single-service ablation was run ([arXiv HTML](https://arxiv.org/html/2501.16466v4)) |
| Cybersecurity AI: A Game-Theoretic AI for Guiding Attack and Defense (G-CTR in CAI) | arXiv only, v1, 9 Jan 2026, no journal-ref ([arXiv](https://arxiv.org/abs/2601.05887)) | Attack graph extracted "from agent's context". Nash equilibria are computed on it and a digest is fed back into the LLM loop | An LLM pipeline extracts the graph from the agent's own context. The abstract does not state the refresh frequency (the "every ~80 tool calls" claim in the prior notes remains unverified) | Partial: the agent's context is its belief | Red, blue and "Purple" (a digest shared between attack and defense) | Graph quality: matched 70–90% of expert graph structure, 60–245× faster and over 140× cheaper than manual analysis. In a 44-run cyber range, the digest raised success from 20.0% to 42.9%, cut cost-per-success 2.7× and cut behavioral variance 5.2×. In attack-and-defense play, the Purple agent won about 2:1 against an LLM-only baseline and 3.7:1 against independently guided teams ([arXiv](https://arxiv.org/abs/2601.05887)) |
| Guided Reasoning in LLM-Driven Penetration Testing Using Structured Attack Trees | COLM 2025 ([OpenReview](https://openreview.net/forum?id=x4sdXZ7Jdu)) | "deterministic task tree built from the MITRE ATT&CK Matrix" | Given and fixed by the designers, not generated per network | The tree encodes methodology, not the network | Red | 10 HackTheBox machines with 103 subtasks. Guided subtask completion was 71.8% (Llama-3-8B), 72.8% (Gemini-1.5) and 78.6% (GPT-4). The self-guided baseline reached 13.5%, 16.5% and 75.7%, and needed 86.2%, 118.7% and 205.9% more model queries. This is a system-versus-system comparison, not a clean ablation of the tree ([arXiv](https://arxiv.org/abs/2509.07939v2)) |
| AutoPT: How Far Are We From the Fully Automated Web Penetration Testing? | IEEE TIFS 2025 ([OpenReview dblp record](https://openreview.net/forum?id=5qeZHdDGmV)) | Penetration testing State Machine (PSM), a finite-state machine | Designer-given FSM that constrains the LLM. Motivated by "the difficulty of maintaining the entire message history" | Methodology structure | Red (web) | Task completion rose from 22% (ReAct baseline) to 41% on its benchmark, at lower time and cost ([record](https://openreview.net/forum?id=5qeZHdDGmV)) |
| Automated Penetration Testing with LLM Agents and Classical Planning (CHECKMATE) | arXiv only, Dec 2025 ([arXiv](https://arxiv.org/abs/2512.11143)) | "enhanced classical planning" as an external structured "brain". The abstract does not give the formalism | Planner plus LLM | Not stated | Red | Over 20% higher benchmark success than Claude Code, and over 50% lower time and cost ([arXiv](https://arxiv.org/abs/2512.11143)) |
| TRACE: Evidence-Grounded Epistemic Control for Reliable Autonomous Penetration Testing | ICLR 2027 submission ([OpenReview](https://openreview.net/forum?id=Q8XRf2227M)) | Claim-centric beliefs with provenance, reliability, freshness and "explicit support–contradiction relations", which amounts to a belief graph | Agent-maintained. It "repairs affected beliefs when prior evidence becomes invalid or contradictory", so it is incremental and non-monotonic | Partial (explicitly a POMDP framing) | Red | CVE-Bench Success@1 rose from 25.0% to 32.5% with the same backbone. Repeated-action rate fell from 0.273 to 0.158 ([OpenReview](https://openreview.net/forum?id=Q8XRf2227M)) |
| Environment-Grounded Multi-Agent Workflow for Autonomous Penetration Testing | arXiv only, cs.RO, Mar 2026 ([arXiv](https://arxiv.org/abs/2603.24221)) | "shared graph-based memory" holding topology, communication channels, vulnerabilities and attempted exploits | Constructed by the agents "dynamically … during execution" | Partial ("observable system state") | Red (robotics CTF) | 100% completion in n=5 runs. No ablation of the memory is reported in the abstract ([arXiv](https://arxiv.org/abs/2603.24221)) |
| Automating Attack Graph Construction for Agentic Pentesting. Towards Neuro-Symbolic Vulnerability Hunting | arXiv; ESORICS 2026 workshops is self-reported ([arXiv](https://arxiv.org/abs/2609.15523)) | MulVAL logical attack graph from scanner facts plus LLM-assisted Datalog rules | Pipeline, then MulVAL/XSB derivation. No incremental update | Global for the scanned scope | Red-agent context, as proposed | The downstream agent is not evaluated. Vulnerability coverage was 53.7% and the noise-path rate 83.9% on 54 Cybench web tasks (prior notes) |
| Stable Agentic Control: Tool-Mediated LLM Architecture for Autonomous Cyber Defense | arXiv only, May 2026 ([arXiv](https://arxiv.org/abs/2605.03034)) | "attack-graph primitives" exposed as deterministic tools. 282 real enterprise attack graphs; the generator is not named in the abstract | Given graphs. The LLM composes tool outputs rather than computing them | Defender's (global) graph | **Blue** (EDR policy hardening) | A Claude Sonnet 4 controller reduced the attacker's expected payoff (game value) by 59% compared with a deterministic greedy baseline, with zero variance across 40 runs. The Lyapunov/ISS claims are self-reported ([arXiv](https://arxiv.org/abs/2605.03034)) |
| CyberClear: A Benchmark for LLM Agent Systems on APT Attack Chain Provenance | ICLR 2027 submission ([OpenReview](https://openreview.net/forum?id=xltpXfyZDL)) | The agent **outputs** provenance graphs (entities, causal relations, ATT&CK techniques, evidence) from long logs | Agent-built. The CyberProvenance harness adds "evidence accumulation, execution-based validation, and feedback-guided refinement" | Partial (logs only) | **Blue / forensic** | Graph-semantic metrics: temporal and causal consistency, entity and relation fidelity, narrative consistency. The abstract reports that CyberProvenance improves on these, but gives no numbers ([OpenReview](https://openreview.net/forum?id=xltpXfyZDL)) |
| Trident: How to Break Deep Reinforcement Learning Cyber Defenses (Agentic) | ICLR 2027 submission ([OpenReview](https://openreview.net/forum?id=0JQgo3xnjc)); arXiv 2608.04317 ([PDF](https://arxiv.org/pdf/2608.04317)) | No explicit graph. A trainable planner writes strategies "from compressed execution logs", and a frozen coder emits Python policies | Log Summarizer–Planner–Coder; RLVR posed as a contextual bandit | Partial (red's own execution logs) | Red, used to evaluate DRL blue agents | Degraded blue performance by 628% on average across four CAGE 4 defenders, and removed over 99% of defender episodic reward in CyberWheel ([OpenReview](https://openreview.net/forum?id=0JQgo3xnjc)) |
| AgentCyberRange: Evaluating Frontier AI Systems in Realistic Cyber Ranges | ICLR 2027 submission ([OpenReview](https://openreview.net/forum?id=MbwCn5aoIR)) | "state-coupled attack chains" exist only on the benchmark side, as ground truth with effect-based oracles. Agents get no graph | n/a | Agents are partial | Red evaluation | Best system solved 36.1% of web tasks and 78.1% of post-exploitation tasks. Agents "fail to reuse information acquired earlier" and performance "degrades with attack depth and state dependencies" ([OpenReview](https://openreview.net/forum?id=MbwCn5aoIR)) |
| CyberArena: Benchmarking AI Agents in Live Symmetric Attack-and-Defense Combat | ICLR 2027 submission ([OpenReview](https://openreview.net/forum?id=6wzeuCEa6X)) | No graph | n/a | Partial, live opponent | Red and blue simultaneously | Defenders "certify repairs on stale evidence". 11 LLMs, 386 matches ([OpenReview](https://openreview.net/forum?id=6wzeuCEa6X)) |
| When the Environment Lies: Evaluating Autonomous Penetration Testing Agents under Adversarial Environments (CyberAEBench) | ICLR 2027 submission ([OpenReview](https://openreview.net/forum?id=6d3RP66ANZ)) | Tests the PentestGPT framework (PTT) when the evidence it receives is manipulated | n/a | Partial and deceivable | Red under defender deception | 394 adversarial environments. "misleading evidence can distort beliefs, persist through long-horizon planning", and "consistent multi-source evidence can amplify incorrect beliefs through false confirmation" ([OpenReview](https://openreview.net/forum?id=6d3RP66ANZ)) |

**RL agents with graph-structured internal state (detail in Q2)**
- KEEP (Cybermonic CAGE-4): "The environment representation is a graph that continually updates as new observations arrive". Each blue agent "learns only from observations it has seen locally", and agents exchange 8-bit messages. It placed 5th with -193.68 ([GitHub](https://github.com/cybermonic/cage-4-submission)). The associated paper is at DSN 2026 per the prior notes ([arXiv](https://arxiv.org/abs/2509.16151)).
- Hammar, Dhir and Stadler, "Optimal Defender Strategies for CAGE-2 using Causal Modeling and Tree Search" (arXiv 2407.11070). A given, hand-built causal graph of CAGE-2 drives C-POMCP online tree search for the blue agent, which is claimed to be state of the art and "two orders of magnitude" faster than the closest competitor. The authors list automating causal-graph creation as future work ([arXiv](https://arxiv.org/pdf/2407.11070)). A journal version, "Optimal Security Response to Network Intrusions in IT Systems" (arXiv 2502.02541), says it was submitted to IEEE TDSC; acceptance is not verified ([arXiv](https://arxiv.org/pdf/2502.02541)).

### Inferences
- Every dynamic structure that an LLM agent maintains is an **agent-belief graph over actions or tasks**, edited by an LLM (PTT, PTG, G-CTR, TRACE) or by parsers (Incalmo). None is a sound logical closure over primitive facts. A MulVAL-semantic attack graph maintained incrementally would be a new kind of context: verifiable (derivations can be checked) and complete with respect to the agent's known facts.
- The evidence that structure helps is strongest for long-horizon, multi-host, state-dependent tasks:
  - Incalmo-WS versus Incalmo.
  - VulnBot without the PTG.
  - AgentCyberRange's failure modes: agents fail to reuse information and degrade with depth.

  It is weakest for frontier models on single-target tasks (STT with GPT-4). An attack-graph context paper should therefore evaluate on multi-host ranges (CAGE, MHBench-like, AgentCyberRange-like) rather than CTFs.
- "When the Environment Lies" and TRACE show that belief graphs can be deceived and need repair. A logical attack graph with explicit derivation provenance supports retraction (dropping derived facts whose supporting primitive fact is falsified). This is the incremental-deletion problem that ThreatWeaver-style engines address, and it would let a red agent's belief be audited under defender deception. That links naturally to hypergames.

### Gaps
- I did not read the full PDFs of STT, CHECKMATE, G-CTR or CyberClear, so the update frequency, graph schemas and per-model ablation tables are not verified beyond the abstracts.
- The PentestGPT ablation figure could not be read as text, and its caption appeared inconsistent with the text, so treat the 53.6% figure as the only verified number.
- I found no paper measuring agreement (precision/recall over derived facts) between an agent's internal graph and an exact logical attack graph of the same environment.

## Q2. RL and MARL in CybORG/CAGE 2/4, NASim, CyberBattleSim and Yawning Titan with graph-structured observations or attack-graph-derived state: venues and state representations

### Takeaway
GNN, attention and entity policies over **system-state graphs** (hosts, subnets, ports, files) are now the mainstream way to make defenders generalize across topologies. Examples:
- Nyberg & Johnson (CSR 2024).
- ACD-G (ICML 2022 ML4Cyber workshop).
- Entity-based RL (AutonomousCyber@CCS 2024).
- KEEP / King et al. (DSN 2026).
- Continuous CyberBattleSim (RAID 2025).
- Cyberworld (withdrawn ICLR 2027).
- Safety-contract GAT MARL (arXiv).

Only a few RL works consume an **attack graph** as state, all at security workshops, journals or arXiv:
- Le et al., which turns MulVAL graph states into a compact RL state (AutonomousCyber@CCS 2024).
- Nyberg & Johnson, on MAL attack graphs (WOSOC 2023).
- The RL-on-attack-graph pentest line from the prior notes.

No RL work uses a learned or incrementally updated logical attack graph as state.

### Cited Findings
**Graph-structured observation (system or topology graph), blue side**
- "Structural Generalization in Autonomous Cyber Incident Response with Message-Passing Neural Networks and Reinforcement Learning" (Nyberg, Johnson), IEEE CSR 2024. It converts CAGE 2 to a host graph for an MPNN-RL defender ([DOI](https://doi.org/10.1109/csr61664.2024.10679456), from prior notes).
- "ACD-G: Enhancing Autonomous Cyber Defence Agent Generalisation Through Graph Embedded Network Representation" (Collyer, Andrew, Hodges), an ICML 2022 workshop on ML for cybersecurity ([ICML virtual](https://icml.cc/virtual/2022/20249); [Cranfield](https://dspace.lib.cranfield.ac.uk/handle/1826/18288)). It compares observation spaces with and without a graph-embedded network representation on Yawning Titan.
- "Entity-based Reinforcement Learning for Autonomous Cyber Defence" (Symes Thompson, Caron, Mavroudis, et al.), AutonomousCyber workshop at ACM CCS 2024 ([arXiv](https://arxiv.org/abs/2410.17647); [OpenReview dblp record](https://openreview.net/forum?id=hyFONJ6w5d)).
  - Representation: observations and actions are "decomposed into a collection of discrete entities", with a Transformer policy on Yawning Titan.
  - Results: it outperformed an MLP when trained across varying topologies and showed zero-shot transfer to other network sizes.
- KEEP / "Automated Cyber Defense with Generalizable Graph-based Reinforcement Learning Agents" (King, Bowman, Huang): DSN 2026 per the prior notes; desk-rejected at ICLR 2026 ([arXiv](https://arxiv.org/abs/2509.16151); [GitHub](https://github.com/cybermonic/cage-4-submission)).
  - Graph schema: hosts, routers, ports, files and the internet. Actions such as `DeployDecoy` add nodes and `AllowConnection` adds edges.
  - Model: modified GCN actor-critic with a global state vector.
  - Per-agent local graph that is "continually update[d]" from observations, with 8-bit inter-agent messages.
- "Large Language Models are Autonomous Cyber Defenders" (Castro et al.), IEEE CAI 2025 Workshop on Adaptive Cyber Defense ([arXiv](https://arxiv.org/abs/2505.04843v2); [eScholarship](https://escholarship.org/uc/item/48c8m0w4)).
  - Setup: LLM and RL blue teams in CAGE 4, with a communication protocol and KEEP as the RL baseline.
  - Result: a third-party review says the KEEP GNN-PPO outperformed the LLMs on CAGE 4 reward. This is a secondary source and not verified ([review](https://www.themoonlight.io/review/large-language-models-are-autonomous-cyber-defenders)).
- "Safety-Contract Graph Multi-Agent Reinforcement Learning for Autonomous Network Security Response" (single author), arXiv 2606.13832, CAGE 4 ([arXiv](https://arxiv.org/abs/2606.13832)).
  - Model: a GAT state encoder plus "Graph Counterfactual Risk Propagation".
  - Result: with a downtime budget of 50, C-MAPPO-GAT cut budget violations from 100% to 0.3%.
- "Cyberworld: World Models for Sample-Efficient Autonomous Cyber Defense", ICLR 2027 withdrawn ([OpenReview](https://openreview.net/forum?id=NrSZYbfZ7i)).
  - A Dreamer-style world model over vector, graph, text and multimodal representations on CyberWheel.
  - The graph variant beat a strategy-agnostic control after 3.6k–15.8k environment steps, against millions for PPO.
  - "graph structure provides greater robustness under topology-dependent attacks".
- "Towards a Generalisable Cyber Defence Agent for Real-World Computer Networks" (arXiv 2511.09114) uses heterogeneous GNN layers to embed the observed network state. Venue not verified ([arXiv](https://arxiv.org/html/2511.09114v1)).

**Attack-graph-derived state**
- "Automated APT Defense Using Reinforcement Learning and Attack Graph Risk-based Situation Awareness", AutonomousCyber@CCS 2024 ([OpenReview dblp record](https://openreview.net/forum?id=d7gnO6rvsk)).
  - Representation: it "translates complex MulVAL attack graph states into a compact RL state representation".
  - Reward: a hybrid of residual risk, risk reduction, control efficacy and cost.
  - Agents and environment: Q-learning and PPO on an emulated ICS.
  - Results: better APT-mitigation success and lower control cost than non-risk configurations.
  - This is the closest blue RL use of MulVAL graphs, but the graph is exact and given, not learned.
- "Training Automated Defense Strategies Using Graph-based Cyber Attack Simulations" (Nyberg, Johnson), WOSOC 2023 at NDSS ([NDSS PDF](https://www.ndss-symposium.org/wp-content/uploads/2023/09/wosoc2023-23006-paper.pdf)). It uses MAL attack graphs, and per the prior notes the agent "could not handle changes to the graph".
- "Bounded Reasoning: Cognitive Hierarchy in Human-versus-AI Cyber Defense", NeurIPS 2026 HAIC workshop ([OpenReview](https://openreview.net/forum?id=eJMtvfjIVB)).
  - Game: a sequential cyber-defense game on a given attack graph, with a DQN attacker against human or RL (DQN, CHT-DQN) defenders.
  - It varies the defender's information structure (reward-only versus reward plus attacker-aware transitions). The added transition information gave no statistically reliable overall gain.
- "Hybrid Attack Graph Generation with Graph Convolutional Deep-Q Learning", IEEE Big Data 2023 ([OpenReview record](https://openreview.net/forum?id=b2KPXKzuQs)). An RL agent generates hybrid attack graphs of cyber-physical energy system attack sequences from MITRE ATT&CK, optimized for "minimum detectability". Here RL produces an attack graph as a dataset artifact, not as planning context.

**Red-side RL with invariant or graph-like representations**
- "Scalable and Generalizable RL Agents for Attack Path Discovery via Continuous Invariant Spaces", RAID 2025 ([OpenReview record](https://openreview.net/forum?id=v3KfssF0WF)).
  - Introduces Continuous CyberBattleSim.
  - Results: 9.3× scalability over discrete-space agents, an 89% generalization score, and 75% of the directly-trained score on real or emulated scans.
- "NASimEmu: Network Attack Simulator & Emulator for Training Agents Generalizing to Novel Scenarios", ESORICS Workshops 2023 ([OpenReview record](https://openreview.net/forum?id=FHieXBk3MZ)). It covers simulation-to-emulation transfer and agents for "structurally different scenarios". The abstract does not state the policy architecture.
- "Learning Robust Penetration Testing Policies under Partial Observability: A systematic evaluation", TMLR ([OpenReview](https://openreview.net/forum?id=YkUV7wfk19)). This is a NASim-style POMDP, where "this task greatly benefits from history aggregation", converging up to 4× faster. The state is a history or recurrent memory, not a graph.

**LLM and RL hybrids on CAGE**
- "Learning Cyber Defense with Limited Interaction: An Empirical Study of Reflective Prompt Optimization" (CAGE-2), ICLR 2027 submission ([OpenReview](https://openreview.net/forum?id=05aSEN2MGz)).
  - On "when-to-whack" tasks, GEPA beat PPO and GRPO after about 100 episodes.
  - PPO and GRPO were better on "which-to-whack".
  - No graph is used.
- "Learning Red Agent Policy from Observations for Neurosymbolic Autonomous Cyber Agents" (Samaddar, Neema, Balasubramanian, Koutsoukos), arXiv 2606.18223 ([arXiv](https://arxiv.org/abs/2606.18223)).
  - The blue side uses imitation learning to infer the unobserved red policy from network observations, for a behavior-tree neurosymbolic defender.
  - The abstract gives no numbers and no graph.

### Inferences
- The accepted or published representation in CAGE and Yawning Titan work is a **topology or system-state graph**: who is connected to whom, with what status. It is not an **attack graph**: which privileges are derivable from which preconditions. An RL or MARL defender whose observation is augmented with (or replaced by) a learned, incrementally updated MulVAL attack graph derived from CybORG state would be a new representation. The Cyberworld finding that graph structure helps against "topology-dependent attacks" suggests that attack-graph structure might help more against precondition-dependent attack chains. That is a testable hypothesis, not a finding.
- Le et al. (2024) shows that MulVAL-to-RL-state translation is feasible and helpful for blue. Its graph is static and exact. A learned or incremental attack graph would address two weaknesses: Nyberg & Johnson's agent could not handle changes to the graph, and attack-graph recomputation is costly.

### Gaps
- I did not verify the CAGE 4 official final leaderboard or results report, or whether any top CAGE 4 entry used attack graphs. Only KEEP's 5th place is self-reported.
- I did not verify the Yawning Titan main paper's venue, or whether any GNN NASim agent paper (for example, Janisch et al.) is at a peer-reviewed venue.
- The workshop that hosted "Beyond CAGE" (Q4) is not identified beyond its NeurIPS 2022 virtual page.

## Q3. Defender-side agents that use attack graphs for response, hardening, deception or moving-target planning

### Takeaway
Defender use of attack graphs is mature at game-theory, control and security venues:
- POMDP defense over Bayesian or condition-dependency attack graphs (MTD@CCS 2015, IEEE TIFS 2018).
- Attack-graph security games with empirical game-theoretic analysis (MTD@CCS 2017, SCN 2018).
- Decoy and honeypot placement on probabilistic or core attack graphs (AAMAS 2023 extended abstract, GameSec 2020/2023, PIMRC 2023).
- Moving-target defense: attack-graph-based MTD in SDN (IEEE TNSM 2020) and factored-MDP MTD with incremental threat-model updates (AAMAS 2024).
- Hypergames on graphs for deception (Kulkarni & Fu).

In almost all of them the attack graph is **given and exact**, and the defender's uncertainty is about the attacker's position, type or perception. It is not about the attack graph itself. LLM blue agents that use attack graphs appeared only in 2026 preprints: G-CTR Purple and the tool-mediated EDR hardening agent of Prinos et al.

### Cited Findings
- **Belief over attacker progress on an attack graph (POMDP defender)**
  - Miehling, Rasouli, Teneketzis, "Optimal Defense Policies for Partially Observable Spreading Processes on Bayesian Attack Graphs", ACM MTD workshop 2015. The attacker is a probabilistic spreading process on the attack graph, and the defender only partially observes it ([CPS-VO](https://archive.cps-vo.org/node/39243); [Berkeley](https://ptolemy.berkeley.edu/projects/cps-forces/pubs/126.html)).
  - The journal version, "A POMDP Approach to the Dynamic Defense of Large-Scale Cyber Networks" (IEEE TIFS 2018, DOI 10.1109/tifs.2018.2819967), uses a condition dependency graph ([Bohrium](https://www.bohrium.com/paper-details/a-pomdp-approach-to-the-dynamic-defense-of-large-scale-cyber-networks/813047790992097280-2443)).
- **Attack-graph security games**: Nguyen, Wright, Wellman, Singh, "Multistage Attack Graph Security Games: Heuristic Strategies, with Empirical Game-Theoretic Analysis". MTD@CCS 2017; Security and Communication Networks 2018 (DOI 10.1155/2018/2864873). It uses Bayesian attack graphs, heuristic attacker and defender strategies based on attack-graph topology, and empirical game-theoretic analysis ([emarefa](https://search.emarefa.net/en/detail/BIM-1214024-multistage-attack-graph-security-games-heuristic-strategies-); [researchr](https://researchr.org/publication/NguyenWWS18)).
- **Deception and decoys on attack graphs**
  - "Optimal Decoy Resource Allocation for Proactive Defense in Probabilistic Attack Graphs", AAMAS 2023 extended abstract ([PDF](https://www.southampton.ac.uk/~eg/AAMAS2023/pdfs/p2616.pdf), from prior notes).
  - "Game Theory on Attack Graph for Cyber Deception", GameSec 2020 ([OpenReview dblp record](https://openreview.net/forum?id=4qGlHhhfG1); authors not verified here).
  - "Optimal Honeypot Allocation using Core Attack Graph in Cyber Deception Games", PIMRC 2023 ([OpenReview dblp record](https://openreview.net/forum?id=mYP9MDUj5l)).
  - "General-Sum Cyber Deception Games under Partial Attacker Valuation Information", AAMAS 2019 ([OpenReview dblp record](https://openreview.net/forum?id=F3p90Jgn3G)).
- **Hypergames on graphs**
  - Kulkarni & Fu, "A Theory of Hypergames on Graphs for Synthesizing Dynamic Cyber Defense with Deception" ([arXiv 2008.03210](https://arxiv.org/abs/2008.03210v1)).
  - Kulkarni, Cohen, Kamhoua, Fu, "Integrated Resource Allocation and Strategy Synthesis in Safety Games on Graphs with Deception" (arXiv 2407.14436, no venue listed). It gives a hypergame-on-graphs model with "stealthy deceptive sure/almost-sure winning", where player 2 must never realize the deception, and a greedy decoy placement with a (1−1/e) approximation guarantee ([arXiv](https://arxiv.org/abs/2407.14436)).
  - "Cyber Deception for Mission Surveillance via Hypergame-Theoretic Deep Reinforcement Learning" (Wan, Cho, Zhu, Anwar, Kamhoua, Singh; arXiv 2603.20981) feeds hypergame solutions into DRL. The domain is UAV and honey-drone, not attack graphs ([arXiv](https://arxiv.org/abs/2603.20981)).
  - Survey: "Hypergames: Modeling Misaligned Perceptions and Nested Beliefs for Multi-agent Systems" (arXiv 2507.19593). It names the lack of formal hypergame languages as a gap ([deeppaper](https://arxiv.deeppaper.ai/papers/2507.19593v1)).
- **Moving-target defense**
  - "Attack Graph-Based Moving Target Defense in Software-Defined Networks", IEEE TNSM 2020 ([OpenReview dblp record](https://openreview.net/forum?id=uj39mNpWHu)).
  - "Time-Based Moving Target Defense Using Bayesian Attack Graph Analysis", IEEE Access 2023 ([OpenReview dblp record](https://openreview.net/forum?id=JJeVy3Mo8Q)).
  - "Factored MDP based Moving Target Defense with Dynamic Threat Modeling", **AAMAS 2024** ([OpenReview dblp record](https://openreview.net/forum?id=3j3C1Mc1zt)). It integrates "real-time attacker responses into the defender's MDP using a dynamic Bayesian network" and supports "incremental updates of an attack response predictor as new attack data emerges". This is an incremental threat model, though not a logical attack graph.
- **Mitigation and hardening against a worst-case attacker**: Speicher, Steinmetz, Backes, Hoffmann, Künnemann, "Stackelberg Planning: Towards Effective Leader-Follower State Space Search" (AAAI 2018) and "Towards Automated Network Mitigation Analysis" (arXiv 1705.05088; SAC 2019 per the dissertation; not verified). The defender picks mitigations that minimize the attacker's maximal success, using attacker models built from network scans and vulnerability databases ([AAAI PDF](https://cdn.aaai.org/ojs/12090/12090-13-15618-1-2-20201228.pdf); [arXiv](https://arxiv.org/abs/1705.05088v2)).
- **LLM blue agents with attack graphs (2026, arXiv only)**
  - Prinos et al. (EDR hardening via attack-graph tools; 59% lower attacker game value) ([arXiv](https://arxiv.org/abs/2605.03034)).
  - G-CTR "Purple" shared digest (2:1 and 3.7:1 win ratios) ([arXiv](https://arxiv.org/abs/2601.05887)).
- **Blue RL with MulVAL attack-graph state**: Le et al., AutonomousCyber@CCS 2024 (Q2) ([record](https://openreview.net/forum?id=d7gnO6rvsk)).
- **Blue LLM forensic graph construction**: CyberClear (ICLR 2027 submission) ([OpenReview](https://openreview.net/forum?id=xltpXfyZDL)). For an attack-graph-adjacent ICLR 2027 withdrawal, see "Polar: LLM-Powered Synthesis of Real-World Cyber Evidence for Prioritization and Mitigation" ([OpenReview](https://openreview.net/forum?id=E4wPTaIAh0)); its abstract was not read.

### Inferences
- Defender-side attack-graph planning assumes the defender knows the exact attack graph. That is the natural role of the researcher's exact MulVAL or ThreatWeaver graph. A learned incremental graph becomes valuable where that assumption fails: when primitive facts come from noisy telemetry (AIT, LANL), when the network changes per time window, or when each player's perceived game must be modeled. The last case is the hypergame setting, where each player's subjective graph is a different, partial or deceived attack graph.
- The AAMAS 2024 factored-MDP MTD paper is the nearest AAMAS precedent for "incrementally updated threat model inside a defender's decision process". An AAMAS or GameSec paper could position a learned incremental logical attack graph as its structured, rule-grounded successor.

### Gaps
- I did not systematically browse GameSec 2024–2026 proceedings, so recent hypergame-on-attack-graph papers may be missing.
- Authors and full content of the GameSec 2020, PIMRC 2023 and TNSM 2020 items were not verified beyond the dblp-import metadata on OpenReview.

## Q4. Omniscient (global-context) attacker versus partial observability: arguments in the literature and how benchmarks handle attacker observability

### Takeaway
The literature contains both positions, but rarely as an explicit debate.
- **For omniscient, worst-case attackers:**
  - Classic attack graphs and Stackelberg mitigation analysis assume an attacker who knows the model and plans optimally against the defender's commitment.
  - CAGE 2's B_line red agent uses "prior knowledge of the network layout".
- **For partial observability:**
  - The AI-planning line from Sarraute et al. (AAAI 2012) and Hoffmann (ICAPS 2015) argues that realistic attackers must be modeled as POMDPs that gather information.
  - Benchmarks default to partial attacker views: NASim `fully_obs=False`, CyberBattleSim "partially observable", CAGE 4 red tracking only "hosts it is aware of".
  - The 2025–2026 papers (TMLR POMDP pentest, TRACE, CyberAEBench, Trident) push further toward adaptive, partially informed and deceivable adversaries.

I found no paper that **systematically compares** blue-agent robustness when it is trained or evaluated against an omniscient attacker versus a partially observing one. Wolk et al. ("Beyond CAGE") come closest, showing that blue agents degrade against an unseen attacker strategy.

### Cited Findings
- **Benchmark design**
  - CAGE 2: B_line "attempts to move straight to the Operational Server using prior knowledge of the network layout", while Meander "explores the network one subnet at a time". Both choose exploits from discovered open ports. Blue "automatically receives data on new events" from monitoring and can run deeper analysis ([CAGE 2 GitHub](https://github.com/cage-challenge/cage-challenge-2)).
  - CAGE 4: FiniteStateRedAgent works by "transitioning the hosts it is aware of between different states of knowledge". It processes "newly discovered hosts and decoy discoveries" and acts within "the restricted space that the agent knows about" ([CC4 docs](https://cage-challenge.github.io/cage-challenge-4/pages/reference/agents/FiniteStateRedAgent)). One arXiv source says the original CC4 has no red observation or reward channel and adds a red MARL wrapper. This is unverified ([HiComm arXiv](https://arxiv.org/pdf/2606.29126)).
  - NASim: examples use the defaults "`fully_obs=False`, `flat_actions=True`, and `flat_obs=True`", so partial observability is the default and a fully observable mode exists ([NASim docs](https://networkattacksimulator.readthedocs.io/en/latest/tutorials/environment.html)).
  - CyberBattleSim: "The environment is partially observable… the attacker takes actions to gradually explore the network from the nodes it currently owns". Observations include discovered nodes and known credentials. In the original release the defender is a built-in stochastic component, not a learning agent ([Microsoft quick intro](https://github.com/microsoft/CyberBattleSim/blob/master//docs/quickintro.md); [Microsoft blog](https://www.microsoft.com/en-us/security/blog/2021/04/08/gamifying-machine-learning-for-stronger-security-and-ai-models/)).
- **Arguments for partial observability**
  - Sarraute, Buffet, Hoffmann, "POMDPs Make Better Hackers: Accounting for Uncertainty in Penetration Testing", AAAI 2012, pp. 1816–1824. It models pentesting as a POMDP so the planner reasons about what it knows and uses scanning as information gathering ([AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/8363)).
  - Hoffmann, "Simulated Penetration Testing: From 'Dijkstra' to 'Turing Test++'", ICAPS 2015. It is a taxonomy from deterministic attack-graph models, which "ignore" action-outcome uncertainty, up to factored POMDPs that model the attacker's initial knowledge and learning, with an MDP middle ground ([ICAPS OJS](https://ojs.aaai.org/index.php/ICAPS/article/view/13684)).
  - Shmaryahu, Shani, Hoffmann, Steinmetz (ICAPS 2018) argue that POMDP solvers do not scale to realistic networks and propose contingent planning ([PDF](https://fai.cs.uni-saarland.de/hoffmann/papers/icaps18c.pdf)).
  - TMLR (accepted): partial observability "invalidates the Markov property" and history aggregation gives up to 4× faster convergence ([OpenReview](https://openreview.net/forum?id=YkUV7wfk19)).
  - TRACE (ICLR 2027 submission): pentest environments are "partially observable and dynamic", and explicit belief management improves CVE-Bench success ([OpenReview](https://openreview.net/forum?id=Q8XRf2227M)).
- **Arguments for worst-case or omniscient attackers in defense evaluation**: Stackelberg planning and mitigation analysis choose defenses that minimize "the attacker's maximal success", which presumes an attacker who plans optimally over the full model ([arXiv 1705.05088](https://arxiv.org/abs/1705.05088v2); [AAAI'18 PDF](https://cdn.aaai.org/ojs/12090/12090-13-15618-1-2-20201228.pdf)).
- **Evidence that the attacker model used in evaluation matters**
  - Trident: DRL defenders are "evaluated almost exclusively against static, heuristic red agents". An adaptive LLM red agent degrades them by 628% on CAGE 4 ([OpenReview](https://openreview.net/forum?id=0JQgo3xnjc)).
  - "Beyond CAGE: Investigating Generalization of Learned Autonomous Network Defense Policies" (Wolk, Applebaum, et al.): CAGE 2 blue agents "had reduced overall performance" against an unknown attacker strategy, even one less efficient than those they trained on ([arXiv](https://arxiv.org/abs/2211.15557); [NeurIPS 2022 virtual page](https://neurips.cc/virtual/2022/58393)).
  - Bounded Reasoning (NeurIPS 2026 HAIC): giving defenders attacker-aware transition information gave no reliable overall gain ([OpenReview](https://openreview.net/forum?id=eJMtvfjIVB)).

### Inferences
- An "attack graph as global context for the adversary" design is defensible as a **worst-case (Stackelberg or omniscient) red agent for stress-testing defenders**. Classical mitigation analysis supports this, as does CAGE's own B_line. It should be stated as an upper bound on attacker knowledge, not as a realistic attacker. A clean experiment would compare three red-agent information conditions against the same blue agents:
  - an omniscient red agent with the exact global attack graph;
  - a belief red agent with an incrementally learned attack graph built only from its own observations;
  - a deceived red agent whose belief graph is manipulated by decoys.

  The literature lacks exactly this.
- In hypergame terms, a fully omniscient attacker removes the misperception that makes a hypergame differ from an ordinary game. The hypergame framing therefore argues for a **perceived-graph** attacker: a partial or learned attack graph, possibly deceived. A global attack graph is better used by the defender or the evaluator as the "true game". This is my inference from the hypergame-on-graphs formulations (Kulkarni & Fu; arXiv 2407.14436), not a quoted claim.

### Gaps
- I did not find an explicit published head-to-head of "train or evaluate blue against an omniscient red agent versus a POMDP red agent" in CAGE or NASim. This may exist inside CAGE challenge reports that I did not read.
- I did not read the NASim documentation on the content of fully observable versus partially observable observations, so I cannot say exactly what an attacker sees in each mode.

## Q5. Open gaps (2025–2026) where a learned or incremental logical attack graph would add something new

### Takeaway
Each of the six candidate gaps is supported by the absence of matching work in the sources above, and several are supported by explicit failure reports:
- AgentCyberRange: agents "fail to reuse information acquired earlier".
- CyberAEBench: wrong beliefs "persist through long-horizon planning".
- CyberArena: defenders certify repairs "on stale evidence".
- Nyberg & Johnson: the agent "could not handle changes to the graph".
- Hammar et al.: automating the causal graph is listed as future work.

The strongest new contribution is an attack graph that is **logically sound, incrementally maintained, belief-relative (one per agent or perception) and benchmarked against exact MulVAL/ThreatWeaver ground truth inside an agent environment** (CybORG CAGE-2/4).

### Cited Findings
- **Graph maintained under partial observability**
  - Belief-style graphs exist: PTT, PTG, Incalmo, G-CTR, TRACE, KEEP. None uses logical (Datalog) derivation semantics ([PentestGPT](https://arxiv.org/html/2308.06782v2); [VulnBot](https://arxiv.org/html/2501.13411v1); [Incalmo](https://arxiv.org/html/2501.16466v4); [G-CTR](https://arxiv.org/abs/2601.05887); [TRACE](https://openreview.net/forum?id=Q8XRf2227M); [KEEP](https://github.com/cybermonic/cage-4-submission)).
  - The defender POMDP over attack graphs (Miehling et al.) assumes the graph is known and only the attacker state is hidden ([CPS-VO](https://archive.cps-vo.org/node/39243)).
- **Graph as shared context among agents**
  - G-CTR's shared digest gives the Purple win ratios (2:1, 3.7:1) ([arXiv](https://arxiv.org/abs/2601.05887)).
  - Incalmo shares one environment-state service across agents ([arXiv HTML](https://arxiv.org/html/2501.16466v4)).
  - In KEEP, CAGE 4 blue agents share only 8-bit messages ([GitHub](https://github.com/cybermonic/cage-4-submission)).
  - The robotics shared graph memory has no ablation ([arXiv](https://arxiv.org/abs/2603.24221)).
  - Castro et al. propose an LLM–RL communication protocol ([arXiv](https://arxiv.org/abs/2505.04843v2)).
  - None shares a structured attack graph among MARL defenders, or measures the value of shared graph context against bandwidth.
- **Consistency between agent beliefs and an exact logical attack graph**
  - The only graph-fidelity measurements found are G-CTR (70–90% match to expert graphs), Stevanovic & Wachter (53.7% coverage and an 83.9% noise-path rate, without agent evaluation) and CyberClear's graph-semantic metrics for forensic provenance ([G-CTR](https://arxiv.org/abs/2601.05887); [Stevanovic & Wachter](https://arxiv.org/abs/2609.15523); [CyberClear](https://openreview.net/forum?id=xltpXfyZDL)).
  - None measures agreement with MulVAL-derived facts in the same environment.
- **Incremental graph updates as agent memory**
  - PentestGPT restricts PTT edits to leaves ([arXiv HTML](https://arxiv.org/html/2308.06782v2)).
  - VulnBot merges plans ([arXiv HTML](https://arxiv.org/html/2501.13411v1)).
  - KEEP keeps a continually updated graph ([GitHub](https://github.com/cybermonic/cage-4-submission)).
  - The AAMAS 2024 MTD paper incrementally updates an attack-response predictor ([record](https://openreview.net/forum?id=3j3C1Mc1zt)).
  - None uses exact incremental logical attack-graph maintenance (Saha 2008 or ThreatWeaver, per the prior notes) as agent memory. None handles retraction of derived facts when evidence is falsified, which TRACE and CyberAEBench show is needed ([TRACE](https://openreview.net/forum?id=Q8XRf2227M); [CyberAEBench](https://openreview.net/forum?id=6d3RP66ANZ)).
- **Blue-agent use of learned attack graphs**
  - Blue agents use exact or given attack graphs: Le et al. (MulVAL), Nyberg & Johnson (MAL), Prinos et al. (282 enterprise attack graphs), and Hammar et al. (a hand-built causal graph) ([Le](https://openreview.net/forum?id=d7gnO6rvsk); [Nyberg](https://www.ndss-symposium.org/wp-content/uploads/2023/09/wosoc2023-23006-paper.pdf); [Prinos](https://arxiv.org/abs/2605.03034); [Hammar](https://arxiv.org/pdf/2407.11070)).
  - Learned world models exist only over system-state graphs (Cyberworld, withdrawn) ([OpenReview](https://openreview.net/forum?id=NrSZYbfZ7i)).
  - Hammar et al. name automated causal-graph construction as future work ([arXiv](https://arxiv.org/pdf/2407.11070)).
- **Benchmarks pairing logical attack graphs with agent environments**
  - Agent ranges (AgentCyberRange, CyberArena, CAGE 2/4, NASim, CyberBattleSim, MHBench in Incalmo) have state-coupled chains or topologies, but none ships MulVAL-style ground-truth attack graphs per time step ([AgentCyberRange](https://openreview.net/forum?id=MbwCn5aoIR); [CyberArena](https://openreview.net/forum?id=6wzeuCEa6X)).
  - Stevanovic & Wachter build MulVAL graphs on Cybench, but only for single-target web tasks ([arXiv](https://arxiv.org/abs/2609.15523)).

### Inferences
Candidate research directions, ranked by how directly the evidence supports them:
1. **A CybORG-to-MulVAL bridge benchmark.** For each CAGE-2 (and CAGE-4) time step, emit primitive facts and the exact MulVAL/ThreatWeaver attack graph, both globally and per agent (red-known and blue-known). This fills the benchmark gap, and the evaluation community can use it without accepting any particular agent design.
2. **Red-agent information ablation for defense evaluation.** Use red agents with (a) the exact global attack graph (omniscient worst case), (b) a learned incremental belief attack graph from their own observations, and (c) a deceived belief attack graph. Measure blue robustness for each, which ties directly to Trident's and Beyond CAGE's finding that attacker modeling drives blue evaluation. Hypergame framing: (a) is the evaluator's true game; (b) and (c) are the attacker's perceived games.
3. **Belief–truth consistency as a metric.** Report precision and recall of the agent's derived facts (for example execCode and netAccess) against the exact attack graph over time windows, and correlate them with task success. Nobody reports this, and it turns the "does the structure help" question into a measurable mechanism.
4. **Incremental attack graph as LLM-agent memory with retraction.** Compare against PTT, PTG and Incalmo-style memories on multi-host ranges, under CyberAEBench-style misleading evidence.
5. **Blue MARL with a shared learned attack graph** in place of 8-bit messages (CAGE 4). Measure value against communication budget.

Positioning caution: G-CTR (arXiv) already combines an LLM-extracted attack graph, equilibrium computation and a shared red/blue digest. Prinos et al. (arXiv) already gives an LLM blue agent attack-graph tools. Both are unreviewed but will be seen as nearest neighbors. The differentiators are logical soundness, incrementality, belief-relativity and exact ground truth.

### Gaps
- Coverage limits:
  - Full texts were not read for most 2026 arXiv items.
  - ICLR 2027 decisions are pending.
  - The OpenReview per-note endpoint was bot-challenged on 2026-11-13, so I only read abstracts returned by the search endpoint.
  - The GameSec and IJCAI 2025–2026 proceedings and the CAGE 4 final report were not browsed.
- I found no reliable source on whether any CAGE 4 top-3 entry used an attack-graph representation.
