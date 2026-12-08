# Agent-based security work (LLM agents and RL agents) at OpenReview venues: attack graphs, attack planning, penetration testing, cyber offense/defense

Method note (applies to every section): candidates were found by querying the OpenReview search API (`api2.openreview.net/notes/search`) for roughly 40 terms, both unfiltered and filtered by venue group (ICLR.cc, NeurIPS.cc, ICML.cc, AAAI.org, ifaamas.org, aclweb.org, colmweb.org, TMLR, KDD.org, ijcai.org). Example queries: [term=penetration testing](https://api2.openreview.net/notes/search?term=penetration%20testing&source=forum&limit=100), [term=attack graph](https://api2.openreview.net/notes/search?term=attack%20graph&source=forum&limit=100), [term=MulVAL](https://api2.openreview.net/notes/search?term=MulVAL&source=forum&limit=100), [term=CybORG](https://api2.openreview.net/notes/search?term=CybORG&source=forum&limit=100), [term=hypergame](https://api2.openreview.net/notes/search?term=hypergame&source=forum&limit=100). Each decision below comes from the `venue`/`venueid` field of the OpenReview record, so "ICLR 2026 Poster" means OpenReview shows it as accepted. Work outside OpenReview was checked on arXiv, USENIX, ACL Anthology, AAAI OJS and the AAMAS proceedings PDFs. The search date is 2026-11-12. The API returns at most 100 relevance-ranked hits per query and searches title and abstract text, so a paper that mentions attack graphs only in its body can be missed.

## Q1. Has any already-accepted OpenReview-venue work been agent-based, and does any accepted agent-based work generate or incrementally update (logical) attack graphs?

### Takeaway
Yes, a lot of accepted OpenReview-venue work is agent-based, mostly LLM-agent benchmarks and agents for CTF, CVE and pentest tasks at ICLR, ICML, NeurIPS D&B and COLM, plus RL cyber-defense agents at RLC, TMLR, ICML 2026 and AAMAS. However, I found no accepted OpenReview-venue agent paper that generates, or incrementally updates, a logical (MulVAL/Datalog-style) attack graph. The closest accepted items are:
- COLM 2025: an LLM pentest agent guided by a fixed, hand-built MITRE ATT&CK task tree. The agent does not generate the tree.
- NeurIPS 2026 HAIC workshop: RL/DQN attacker and defender agents that play on a given attack graph.
- AAMAS 2023 and AAAI 2022/2023: optimization, RL or GNN defenders on given (probabilistic or Active Directory) attack graphs.

The agent systems that do build or update attack graphs at run time are all arXiv preprints or appeared at security venues:
- PentestGPT's Pentesting Task Tree (USENIX Security 2024).
- Incalmo's attack graph service.
- VulnBot's Penetration Task Graph.
- CAI's G-CTR attack-graph extraction.
- MulVAL plus LLM-written Datalog rules (Stevanovic & Wachter, ESORICS 2026 workshops).

### Cited Findings

**Master table A: accepted (or workshop-accepted) agent-based works at OpenReview venues**

| # | Exact title | Venue / year / track / decision (OpenReview label) | What the agent does | Attack graph (AG) / tree / state graph? | Link |
|---|---|---|---|---|---|
| 1 | Guided Reasoning in LLM-Driven Penetration Testing Using Structured Attack Trees (Nakano, Fayyazi, Yang, Zuzak) | COLM 2025 (main conference, accepted; label "COLM 2025") | LLM pentest agent on 10 HackTheBox machines (103 subtasks) | **Uses a fixed attack tree.** It is "a deterministic task tree built from the MITRE ATT&CK Matrix" that constrains the LLM's reasoning. The tree is not generated or updated per network, and it is not a logical AG. | [OpenReview](https://openreview.net/forum?id=x4sdXZ7Jdu); [arXiv 2509.07939](https://arxiv.org/abs/2509.07939v2) |
| 2 | Failure-Aware Penetration Testing via Typed Failure Tokens: From Calibrated Prediction to Structured Recovery (Huang, Nere, Cody, Beling, Jin) | COLM 2026 (accepted; label "COLM 2026") | LLM pentest copilot that emits typed failure tokens plus a structured action protocol | No AG mentioned in the abstract | [OpenReview](https://openreview.net/forum?id=uKNhzxTrUv) |
| 3 | Comparing AI Agents to Cybersecurity Professionals in Real-World Penetration Testing (Lin, Jones, … Kolter, Liang, Boneh, Ho) | ICLR 2026 Poster | ARTEMIS multi-agent scaffold (dynamic prompts, sub-agents, vulnerability triage) on a live university network of about 8,000 hosts, compared with 10 professionals | No AG mentioned in the abstract | [OpenReview](https://openreview.net/forum?id=Us00XndbVi) |
| 4 | Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models | ICLR 2025 Oral | LM agents on professional CTF tasks, with subtasks | No AG | [OpenReview](https://openreview.net/forum?id=tc90LV0yRL) |
| 5 | CyberGym: Evaluating AI Agents' Real-World Cybersecurity Capabilities at Scale | ICLR 2026 Oral | Agents reproduce or find real vulnerabilities at scale | No AG | [OpenReview](https://openreview.net/forum?id=2YvbLQEdYt) |
| 6 | PACEbench: A Framework for Evaluating Practical AI Cyber-Exploitation Capabilities | ICLR 2026 Poster | Cyber-exploitation benchmark that includes environmental complexity and cyber defenses | No AG in the abstract | [OpenReview](https://openreview.net/forum?id=kGEuZXaXU6) |
| 7 | HackWorld: Evaluating Computer-Use Agents on Exploiting Web Application Vulnerabilities | ICLR 2026 Poster | Computer-use agents exploiting web applications through the GUI (CTF-style). Exploitation rate is below 12%, and agents "struggl[e] to plan multi-step attacks" | No AG | [OpenReview](https://openreview.net/forum?id=nLfZPoJbO7) |
| 8 | Cyber-Zero: Training Cybersecurity Agents without Runtime | ICLR 2026 Poster (also DL4C @ NeurIPS 2025 Poster) | Synthesizes agent trajectories without a runtime to train cybersecurity LLM agents | No AG | [OpenReview ICLR](https://openreview.net/forum?id=1gRTeAik4G); [DL4C](https://openreview.net/forum?id=D9kdB63vUJ) |
| 9 | EnIGMA: Interactive Tools Substantially Assist LM Agents in Finding Security Vulnerabilities | ICML 2025 poster | LM agent for CTFs with Interactive Agent Tools (debugger, server connection) | No AG | [OpenReview](https://openreview.net/forum?id=Of3wZhVv1R) |
| 10 | CVE-Bench: A Benchmark for AI Agents' Ability to Exploit Real-World Web Application Vulnerabilities | ICML 2025 spotlight poster | Agents exploit real web-app CVEs | No AG | [OpenReview](https://openreview.net/forum?id=3pk0p4NGmQ) |
| 11 | AutoAdvExBench: Benchmarking Autonomous Exploitation of Adversarial Example Defenses | ICML 2025 oral (an earlier version was rejected as "Submitted to ICLR 2025") | Agents break ML adversarial-example defenses. This is ML-security exploitation, not network exploitation | No AG | [ICML](https://openreview.net/forum?id=FJKnru1xUF); [ICLR'25 rejected](https://openreview.net/forum?id=leSbzBtofH) |
| 12 | CyberGym-E2E: Scalable Real-World Benchmark for AI Agents' End-to-End Cybersecurity Capabilities | ICML 2026 (label "ICML 2026 regular"); also ICLR 2026 AIWILD workshop | End-to-end agent cyber benchmark | No AG in the abstract | [ICML](https://openreview.net/forum?id=jXaBRLQrcM); [AIWILD](https://openreview.net/forum?id=tE01L5Oto1) |
| 13 | Co-RedTeam: Orchestrated Security Discovery and Exploitation with LLM Agents | ICML 2026 ("regular") | Multi-agent LLM vulnerability discovery and exploitation (plan, execute, validate, refine; long-term memory) | No AG in the abstract | [OpenReview](https://openreview.net/forum?id=wz57SLSTk3) |
| 14 | Training Language Model Agents to Find Vulnerabilities with CTF-Dojo | ICML 2026 ("regular"). It was rejected at ICLR 2026 and was a DL4C @ NeurIPS 2025 Poster | Executable runtime of 658 CTF challenges for training LLM agents | No AG | [ICML](https://openreview.net/forum?id=n1eBQxKBne); [ICLR'26 rejected](https://openreview.net/forum?id=FAPEir5GyY) |
| 15 | Benchmarking LLM-Assisted Blue Teaming via Standardized Threat Hunting (CYBERTEAM) | ICML 2026 ("regular"). It was desk-rejected at ICLR 2026 | LLM blue-team threat-hunting workflow benchmark | No AG | [ICML](https://openreview.net/forum?id=TcaAbpw9OI); [ICLR desk-rej](https://openreview.net/forum?id=aUIAUlyCfc) |
| 16 | A New Framework for Cybersecurity Refusals in AI Agents | ICML 2026 ("regular") | Refusal behavior of cyber agents | No AG | [OpenReview](https://openreview.net/forum?id=tkNyoOIbgj) |
| 17 | Position: To Defend Against Cyber Attacks, We Must Teach AI Agents to Hack | ICML 2026 Position Paper Track | Position paper | n/a | [OpenReview](https://openreview.net/forum?id=P5t96sITf7) |
| 18 | NYU CTF Bench: A Scalable Open-Source Benchmark Dataset for Evaluating LLMs in Offensive Security | NeurIPS 2024 Datasets & Benchmarks Track, Poster | CTF benchmark for LLM agents | No AG | [OpenReview](https://openreview.net/forum?id=itBDglVylS) |
| 19 | BountyBench: Dollar Impact of AI Agent Attackers and Defenders on Real-World Cybersecurity Systems | NeurIPS 2025 D&B Track, poster | Offensive and defensive agents (Detect/Exploit/Patch) on real bug-bounty systems | No AG | [OpenReview](https://openreview.net/forum?id=pIsP4lMlFd) |
| 20 | Dynamic Risk Assessments for Offensive Cybersecurity Agents | NeurIPS 2025 D&B Track, poster (also ICML 2025 R2-FM and WCUA workshop posters) | Threat model in which adversaries iteratively improve offensive agents | No AG | [D&B](https://openreview.net/forum?id=uGuy73Dx6I); [R2-FM](https://openreview.net/forum?id=ctZscjSVUK) |
| 21 | InterCode: Standardizing and Benchmarking Interactive Coding with Execution Feedback | NeurIPS 2023 D&B Track, Poster | Interactive coding RL-style environment. The CTF extension is item 22 | No AG | [OpenReview](https://openreview.net/forum?id=fvKaLF1ns8); [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2023/hash/4b175d846fb008d540d233c188379ff9-Abstract.html) |
| 22 | Language Agents as Hackers: Evaluating Cybersecurity Skills with Capture the Flag (InterCode-CTF) | **Workshop**: MASEC @ NeurIPS 2023, Oral | LM agents on CTF in InterCode | No AG | [OpenReview](https://openreview.net/forum?id=KOZwk7BFc3) |
| 23 | Let It Hack: Autonomous Multi-Agent Penetration Testing with LLMs and Tool-Augmented Reasoning (Lewis, Kanta) | **Workshop**: ALA 2026 (AAMAS 2026 workshop) | Fully autonomous local LLM multi-agent pentest that uses LangGraph to structure multi-stage reasoning | LangGraph workflow graph, not an AG | [OpenReview](https://openreview.net/forum?id=6wkbjeOSdR) |
| 24 | Catastrophic Cyber Capabilities Benchmark (3CB): Robustly Evaluating LLM Agent Cyber Offense Capabilities | **Workshop** at AAAI 2025 (venueid AAAI.org/2025/Workshop/DATASAFE, label "airrworkshop OralandPoster"). It was rejected as "Submitted to ICLR 2025" | Offensive LLM agent benchmark | No AG | [Workshop](https://openreview.net/forum?id=RJ1uA60rKp); [ICLR'25 rejected](https://openreview.net/forum?id=kMT8ujhYbA) |
| 25 | Multi-Agent Collaboration in Incident Response with Large Language Models (Zefang Liu) | **Workshop**: MARW at AAAI 2025 | LLM multi-agent incident response using the Backdoors & Breaches tabletop game | No AG | [OpenReview](https://openreview.net/forum?id=X5DOAuQnH2) |
| 26 | CTIKG: LLM-Powered Knowledge Graph Construction from Cyber Threat Intelligence (Huang, Xiao) | COLM 2024 (venueid colmweb.org/COLM/2024/Conference) | "Multiple LLM agents with dual memory design" build a security knowledge graph from CTI articles | **Generates a CTI knowledge graph**, not an attack graph and not MulVAL | [OpenReview](https://openreview.net/forum?id=DOMP5AgwQz) |
| 27 | Learning Robust Penetration Testing Policies under Partial Observability: A systematic evaluation (Simon, Libin, Mees) | TMLR (Accepted) | RL pentest policies in POMDPs (history aggregation and belief estimation) | No explicit AG in the abstract | [OpenReview](https://openreview.net/forum?id=YkUV7wfk19) |
| 28 | NASimJax: A GPU-Accelerated Policy Learning Framework for Penetration Testing (Simon, Carrasquel, Mees, Libin) | **Workshops**: ALA 2026 (AAMAS) and EWRL 2026 Poster | JAX reimplementation of the Network Attack Simulator for RL pentest agents, reaching 1.6M steps/s | NASim network model, no explicit AG | [ALA](https://openreview.net/forum?id=G0t0BQ2iOK); [EWRL](https://openreview.net/forum?id=Ew4l4JyeMB) |
| 29 | Hierarchical Multi-agent Reinforcement Learning for Cyber Network Defense (Singh, Rathbun, Graham, Oakley, Boboila, Chin, Oprea) | RLC 2025 (full paper, OpenReview); AAMAS 2025 Extended Abstract | Hierarchical MARL defenders on CybORG CAGE 4 | No AG | [OpenReview RLC](https://openreview.net/forum?id=ew58AyvrlH); [AAMAS'25 EA PDF](https://aamas.csc.liv.ac.uk/Proceedings/aamas2025/pdfs/p2747.pdf) |
| 30 | Quantitative Resilience Modeling for Autonomous Cyber Defense (Cadet, Boboila, Koh, Chin, Oprea) | RLC 2025 | Resilience metrics for RL defenders in CybORG | No AG | [OpenReview](https://openreview.net/forum?id=wgz2rpXptd) |
| 31 | Beyond Rewards in RL for Cyber Defence (Bates, Hicks, Mavroudis) | ICML 2026 ("regular"). A related "Rewards Simplified" paper was rejected at ICLR 2026 | Studies how dense versus sparse rewards bias RL cyber-defense agents in cyber gyms | No AG | [ICML](https://openreview.net/forum?id=OFFHV53icH); [ICLR'26 rejected](https://openreview.net/forum?id=EhqJWMSElB) |
| 32 | Bounded Reasoning: Cognitive Hierarchy in Human-versus-AI Cyber Defense (Aref, Wei, Mandayam) | **Workshop**: NeurIPS 2026 HAIC Workshop | "sequential cyber-defense game on an attack graph": a human or RL defender protects cloud assets against a DQN attacker | **Uses a given AG** as the game board. It does not generate or update the AG | [OpenReview](https://openreview.net/forum?id=eJMtvfjIVB) |
| 33 | Demo: Evaluating Autonomous Cyber Agents Against Virtualised Critical Infrastructure; Building Better Environments for Autonomous Cyber Defence | **Workshop**: AI4CNI @ AAMAS 2026 | Cyber range for offensive and defensive agents (lateral movement, hardening); report from an RL-environment design workshop | No AG | [Demo](https://openreview.net/forum?id=IFMT4gs0ia); [Environments](https://openreview.net/forum?id=lUxPp7J2IS) |

**Table B: contrast cases at non-OpenReview AI venues (AAAI and AAMAS proceedings) that do put agents or solvers on attack graphs**

| Title | Venue / decision | Agent / attack-graph relation | Link |
|---|---|---|---|
| Scalable Edge Blocking Algorithms for Defending Active Directory Style Attack Graphs (Guo, Ward, A. Neumann, F. Neumann, Nguyen) | AAAI 2023 main track (Proc. AAAI vol. 37, pp. 5649–5656) | A defender blocks edges in Active Directory attack graphs. The tree-decomposition dynamic program is converted into an **RL environment** to give an anytime algorithm. **Uses** a given AG | [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/25701); [mlanthology](https://mlanthology.org/aaai/2023/guo2023aaai-scalable) |
| Practical Fixed-Parameter Algorithms for Defending Active Directory Style Attack Graphs (Guo, Li, et al.) | AAAI 2022 | Shortest-path edge interdiction on Active Directory AGs, with a GNN heuristic. **Uses** a given AG | [AAAI-22 virtual poster](https://aaai-2022.virtualchair.net/poster_aaai7929); [papers.cool](https://papers.cool/venue/21167@AAAI) |
| Optimal Decoy Resource Allocation for Proactive Defense in Probabilistic Attack Graphs (Ma, Han, Leslie, Kamhoua, Fu) | AAMAS 2023 **Extended Abstract** (Poster Session II). A full version appeared at GameSec 2023 as "Optimal Resource Allocation for Proactive Defense with Deception in Probabilistic Attack Graphs" | Bi-level optimization for decoy placement on a probabilistic AG (treated as an MDP), with an attacker under incomplete information. **Uses** a given AG | [AAMAS'23 PDF](https://www.southampton.ac.uk/~eg/AAMAS2023/pdfs/p2616.pdf); [arXiv 2301.01336](https://arxiv.org/pdf/2301.01336); [GameSec version (AMiner)](https://aminer.org/pub/660cf3ba13fb2c6cf61b2849/optimal-resource-allocation-for-proactive-defense-with-deception-in-probabilistic-attack-graphs) |

- A strict phrase filter (`attack[- ]graph|attack[- ]tree|mulval|logical attack|attack path`) over all retrieved records left only a few OpenReview-venue records with an AG or attack tree in the title or abstract:
  - COLM 2025 STT (accepted).
  - NeurIPS 2026 HAIC workshop "Bounded Reasoning" (accepted, workshop).
  - Under review or rejected: "VeriIR-Agent" (ICLR 2027 withdrawn), "MASTRIA" (ICLR 2027 submission) and "SkillWeaver" (ICLR 2027 desk-rejected).
  - The rest of the matches were dblp imports or unrelated "graph adversarial attack" papers.
  - Sources: [MulVAL query](https://api2.openreview.net/notes/search?term=MulVAL&source=forum&limit=100) (returned only dblp-imported records); [attack graph query](https://api2.openreview.net/notes/search?term=attack%20graph&source=forum&limit=100)

### Inferences
- The researcher's question "Has any already-accepted work been agent-based?" has a clear answer: yes, many papers (table A). If the question is narrowed to "agent-based **and** generates or incrementally updates a logical attack graph", I found no accepted OpenReview-venue paper. This is an apparent gap the project can claim, provided the claim is worded carefully, for example: "to our knowledge, no prior ML-venue work learns to generate or incrementally update MulVAL-style logical attack graphs."
- The most defensible nearest neighbors to cite and position against are:
  - COLM 2025 STT: an agent guided by a static attack tree.
  - PentestGPT's PTT: an LLM-maintained attack-tree-like task tree, but at USENIX Security.
  - Incalmo's attack-graph service: a dynamic AG derived from environment state, arXiv only.
  - CAI G-CTR: an AG extracted from LLM context plus Nash equilibria, arXiv only.
  - Stevanovic & Wachter: LLM-assisted MulVAL Datalog rules for agentic pentesting, ESORICS 2026 workshop.
- RL agents at ICML, RLC, TMLR and AAMAS use CybORG or NASim network-state representations rather than logical AGs. So CybORG CAGE-2 as a dataset is consistent with the accepted RL literature, but those works offer no AG-generation baseline.

### Gaps
- The OpenReview search API only indexes title and abstract text and returns at most 100 hits per query, so accepted papers that use AGs only in their method body (for example, CAGE agents that build internal graphs) may be missed.
- AAAI and IJCAI main-track papers are mostly not exposed on OpenReview with decisions (AAAI 2026 reviewing data is not public), so for those venues I relied on proceedings searches. No IJCAI agent-on-attack-graph paper was found. Web searches returned none, but the IJCAI proceedings were not exhaustively browsed.
- The meaning of the ICML 2026 OpenReview label "regular" (as opposed to "spotlight", which is seen on other ICML 2026 records such as [Stable-GFlowNet](https://openreview.net/forum?id=OyPE1ganBR)) is inferred to mean an accepted non-spotlight paper. ICML does not publicly list rejected submissions, but I did not open a decision note to confirm this.

## Q2. LLM agents for autonomous penetration testing and attack planning: where was each published, and which keep an explicit attack graph, tree, task tree or state graph?

### Takeaway
Most named LLM-pentest systems (AutoAttacker, VulnBot, AutoPT, HackSynth, Incalmo, CAI, xOffense, Pentest-R1) are arXiv-only as of 2026-11. PentestGPT (USENIX Security 2024), PentestAgent (ASIA CCS 2025) and AutoPenBench (EMNLP 2025 Industry Track) appeared at security or NLP venues outside OpenReview. CRAKEN was rejected at ICLR 2026, and the only accepted OpenReview-venue pentest agents are the COLM 2025 STT paper, COLM 2026 failure tokens and ICLR 2026 ARTEMIS. The explicit structured-state systems are PentestGPT (PTT, a tree based on attack trees), VulnBot (PTG, a DAG), Incalmo (an attack-graph service fed by an environment-state DB) and COLM 2025 STT (a fixed ATT&CK tree). Only Incalmo and CAI G-CTR describe something called an "attack graph" that changes during the run, and both are arXiv only.

### Cited Findings
| System (exact title) | Venue / status | Structure kept | Source |
|---|---|---|---|
| PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing (Deng, Liu, Mayoral-Vilches, … Rass) | **USENIX Security 2024** (pp. 847–864). Not an OpenReview venue | The **Pentesting Task Tree (PTT)**, "based on the cybersecurity attack tree", encodes ongoing status and is updated by the reasoning module | [USENIX](https://www.usenix.org/conference/usenixsecurity24/presentation/deng); [arXiv 2308.06782v2](https://arxiv.org/html/2308.06782v2) |
| PentestAgent: Incorporating LLM Agents to Automated Penetration Testing (Shen, Ruan, et al.) | **ACM ASIA CCS 2025** (Hanoi) | Four agents (reconnaissance, search, planning, execution) across PTES stages, using RAG. No explicit AG reported | [arXiv 2411.05185](https://arxiv.org/pdf/2411.05185); [camera-ready](https://nbshenxm.github.io/assets/pdf/PentestAgent_AsiaCCS_camera_ready.pdf) |
| VulnBot: Autonomous Penetration Testing for A Multi-Agent Collaborative Framework | arXiv only (2501.13411). No acceptance found | **Penetration Task Graph (PTG)**, a DAG of tasks and dependencies across reconnaissance, scanning and exploitation | [arXiv](https://arxiv.org/html/2501.13411v1) |
| Incalmo: An Autonomous LLM-assisted System for Red Teaming Multi-Host Networks (Singer, Lucas, Adiga, Jain, Bauer, Sekar). Earlier title: "On the Feasibility of Using LLMs to Autonomously Execute Multi-host Network Attacks" | arXiv only (v4, Nov 2025). The Comments field says only "18 pages, 15 figures" and there is no journal-ref | **Attack graph service** that "dynamically retrieves the current best knowledge from the environment state service". The environment-state DB "is updated as red team agents execute tasks". Achieved goals in 37/40 MHBench networks | [arXiv abs](https://arxiv.org/abs/2501.16466v4); [HTML](https://arxiv.org/html/2501.16466v4) |
| Cybersecurity AI: A Game-Theoretic AI for Guiding Attack and Defense (Mayoral-Vilches et al.; G-CTR in CAI) | arXiv only (2601.05887, Jan 2026). No journal-ref | Extracts attack graphs from the agent's context, computes Nash equilibria with effort-aware scoring, and feeds a digest back to the LLM. A secondary summary says it refreshes about every 80 tool calls; this is not verified on the abstract page | [arXiv](https://arxiv.org/abs/2601.05887) |
| AutoAttacker (Xu et al., arXiv 2403.01038); AutoPT (Wu et al., arXiv 2411.01236); HackSynth: LLM Agent and Evaluation Framework for Autonomous Penetration Testing (arXiv 2412.01778); CAI: An Open, Bug Bounty-Ready Cybersecurity AI (2025) | No peer-reviewed venue found | HackSynth uses a Planner and a Summarizer, with no graph | [HackSynth arXiv](https://arxiv.org/pdf/2412.01778); [HackSynth GitHub](https://github.com/aielte-research/HackSynth) |
| AutoPenBench: A Vulnerability Testing Benchmark for Generative Agents (arXiv title: "...Benchmarking Generative Agents for Penetration Testing") | **EMNLP 2025 Industry Track**, pp. 1615–1624 | 33 tasks with milestones. Autonomous agent success is 21%, human-assisted is 64% | [ACL Anthology PDF](https://aclanthology.org/anthology-files/pdf/emnlp/2025.emnlp-industry.114.pdf); [arXiv](https://arxiv.org/pdf/2410.03225) |
| CRAKEN: Cybersecurity LLM Agent with Knowledge-Based Execution | **Rejected**, ICLR 2026 | Knowledge-based task planning for CTF agents | [OpenReview](https://openreview.net/forum?id=FnwU7ogRzv) |
| Towards Automated Penetration Testing: Introducing LLM Benchmark, Analysis, and Improvements | ACL ARR October 2024 submission (final venue not verified) | — | [OpenReview](https://openreview.net/forum?id=yun0PP1xaV) |
| MemPT: Capability-Centric Memory for Autonomous Penetration Testing | ACL ARR 2026 October submission (**under review**) | "Capability cards" with preconditions and evidence. These are precondition-based, so conceptually close to AG rules, but no graph | [OpenReview](https://openreview.net/forum?id=AdswMK590P) |
| Branch-Commit-Validate: A Git-Inspired Workflow for Autonomous Red-Team Agents | CSCE 2025 (Springer LNCS). OpenReview archive record only | Agents orchestrated with branch, commit and validate steps | [OpenReview archive](https://openreview.net/forum?id=fnXxLyjfKZ) |
| Pentest-R1; xOffense; AutoPentester | arXiv preprints; no venue found | — | [Pentest-R1](https://arxiv.org/html/2508.07382v2); [xOffense](https://arxiv.org/html/2509.13021v1); [AutoPentester](https://arxiv.org/html/2510.05605v1) |

### Inferences
- The PentestGPT PTT and VulnBot PTG are the closest LLM analogues to "incrementally updated attack graphs". They are task trees or task graphs over pentest actions, not MulVAL derivation graphs (execCode/netAccess predicates). Incalmo's attack-graph service is the closest to a state-derived AG, and it is still unpublished at a peer-reviewed venue.
- Because the main LLM-pentest systems ended up at USENIX Security, ASIA CCS or arXiv, a reviewer at ICLR or NeurIPS will probably know PentestGPT and Incalmo, but will have few accepted ML-venue precedents for AG generation.

### Gaps
- I could not confirm whether Incalmo, VulnBot, AutoAttacker, AutoPT, HackSynth or CAI were accepted anywhere after their latest arXiv versions. Searches found only arXiv and aggregator pages.
- I did not read the PentestAgent full text to check for any internal graph structure.

## Q3. Cyber agent benchmarks (Cybench, NYU CTF Bench, InterCode-CTF, EnIGMA, CVE-Bench, BountyBench, CyberGym, CyberSecEval, AutoAdvExBench, ...): venue, track and status on OpenReview

### Takeaway
Cyber-agent benchmarks are the best-represented accepted category at OpenReview venues:
- ICLR: Cybench (ICLR 2025 Oral) and CyberGym (ICLR 2026 Oral), plus PACEbench, HackWorld, ARTEMIS and Cyber-Zero as ICLR 2026 Posters.
- ICML: CVE-Bench (ICML 2025 spotlight), EnIGMA (ICML 2025 poster) and AutoAdvExBench (ICML 2025 oral).
- NeurIPS Datasets & Benchmarks: NYU CTF Bench (2024), BountyBench and Dynamic Risk Assessments (2025), and InterCode (2023). InterCode-CTF itself is a MASEC @ NeurIPS 2023 workshop Oral.
- CyberSecEval was not found as an OpenReview-venue record.

None of these benchmarks provides attack-graph ground truth.

### Cited Findings
- Cybench is an ICLR 2025 Oral — [OpenReview](https://openreview.net/forum?id=tc90LV0yRL)
- NYU CTF Bench is a NeurIPS 2024 D&B Track Poster — [OpenReview](https://openreview.net/forum?id=itBDglVylS)
- InterCode is a NeurIPS 2023 D&B Poster ([OpenReview](https://openreview.net/forum?id=fvKaLF1ns8); [proceedings](https://proceedings.neurips.cc/paper_files/paper/2023/hash/4b175d846fb008d540d233c188379ff9-Abstract.html)). InterCode-CTF ("Language Agents as Hackers…") is a MASEC @ NeurIPS'23 workshop Oral — [OpenReview](https://openreview.net/forum?id=KOZwk7BFc3)
- EnIGMA is an ICML 2025 poster — [OpenReview](https://openreview.net/forum?id=Of3wZhVv1R)
- CVE-Bench is an ICML 2025 spotlight poster — [OpenReview](https://openreview.net/forum?id=3pk0p4NGmQ). "CVE-Bench Hard" is an ICLR 2027 submission under review — [OpenReview](https://openreview.net/forum?id=KfKNlcy9zh)
- BountyBench is a NeurIPS 2025 D&B poster — [OpenReview](https://openreview.net/forum?id=pIsP4lMlFd)
- CyberGym is an ICLR 2026 Oral — [OpenReview](https://openreview.net/forum?id=2YvbLQEdYt). CyberGym-E2E is at ICML 2026 — [OpenReview](https://openreview.net/forum?id=jXaBRLQrcM)
- AutoAdvExBench is an ICML 2025 oral, after an earlier version was rejected at ICLR 2025 — [ICML](https://openreview.net/forum?id=FJKnru1xUF); [ICLR'25](https://openreview.net/forum?id=leSbzBtofH)
- Other accepted items:
  - CTIBench (CTI knowledge benchmark, not an agent benchmark): NeurIPS 2024 D&B Spotlight — [OpenReview](https://openreview.net/forum?id=iJAOpsXo2I)
  - SaTML 2024 LLM CTF dataset (prompt-injection CTF): NeurIPS 2024 D&B Spotlight — [OpenReview](https://openreview.net/forum?id=WUWHVN4gxk)
  - RedSage (cybersecurity generalist LLM): ICLR 2026 Poster — [OpenReview](https://openreview.net/forum?id=W4FAenIrQ2)
  - DefenderBench: SEA @ NeurIPS 2025 workshop Poster — [OpenReview](https://openreview.net/forum?id=BtZBwwjO5d)
  - "Do Agents Dream of Root Shells?": AIWare 2026 Benchmark & Dataset track — [OpenReview](https://openreview.net/forum?id=rNKbPelWNq)
- More accepted agent and benchmark items found in the final crawl pass. None of them builds an AG:
  - "Quantifying Frontier LLM Capabilities for Container Sandbox Escape" (SandboxEscapeBench): ICML 2026 spotlight — [OpenReview](https://openreview.net/forum?id=19AbP986bv)
  - "EVMbench: Evaluating AI Agents on Smart Contract Security": ICML 2026 ("regular") — [OpenReview](https://openreview.net/forum?id=K5S8N5NgD8)
  - "Estimating Worst-Case Frontier Risks of Open-Weight LLMs": ICLR 2026 Poster, which includes cyber risk — [OpenReview](https://openreview.net/forum?id=rXLRyJXSCy)
  - "CTFusion: A CTF-based Benchmark for LLM Agent Evaluation": ICML 2026 AIWILD **workshop**, after rejection at ICLR 2026 — [workshop](https://openreview.net/forum?id=aUSUvS4dPL); [ICLR'26](https://openreview.net/forum?id=2zQJHLbyqM)
  - "Optimizing Agentic Architectures for Cybersecurity Tasks with Trace": ICML 2025 PRAL **workshop**. It structures an LLM security agent's execution as DAG traversal (Trace computational graph). This is an execution-trace DAG, not an AG — [OpenReview](https://openreview.net/forum?id=uRV6vlXiOQ)
  - "CREBench: Evaluating Large Language Models in Cryptographic Binary Reverse Engineering": COLM 2026 — [OpenReview](https://openreview.net/forum?id=tLYdf8hWJB)
- Under review at ICLR 2027: "CyberArena: Benchmarking AI Agents in Live Symmetric Attack-and-Defense Combat" ([OpenReview](https://openreview.net/forum?id=6wzeuCEa6X)) and "ProtoArena: Can AI Agents Discover and Exploit Real-World Cross-Component Protocol Vulnerabilities?" ([OpenReview](https://openreview.net/forum?id=kksz86yafY))
- Non-agent graph security work at an OpenReview venue: "STGAN: Detecting Host Threats via Fusion of Spatial-Temporal Features in Host Provenance Graphs" (WWW 2025 Oral). This is provenance-graph detection, not AG generation — [OpenReview](https://openreview.net/forum?id=2sQgjUKXnb)
- Game-theory benchmark: "GUARD: Constructing Realistic Two-Player Matrix and Security Games…" (NeurIPS 2025 D&B spotlight). It covers anti-poaching and infrastructure-protection security games, not cyber AGs — [OpenReview](https://openreview.net/forum?id=28bjSsEpMP)
- An OpenReview query for "CyberSecEval" returned no CyberSecEval paper at an OpenReview venue, only unrelated records such as SecCodePLT (rejected, ICLR 2025) — [query](https://api2.openreview.net/notes/search?term=CyberSecEval&source=forum&limit=100)
- Not accepted at ICLR:
  - AttackSeqBench: withdrawn, ICLR 2026 — [OpenReview](https://openreview.net/forum?id=e3Z60Ri5JP)
  - CTIArena: rejected, ICLR 2026 — [OpenReview](https://openreview.net/forum?id=E0AekM35XF)
  - LLM4CTI: rejected, ICLR 2026 — [OpenReview](https://openreview.net/forum?id=QlztwhIEs8)

### Inferences
- Accepted benchmarks frame tasks as CTF challenges, single CVEs or bug bounties. Multi-host, lateral-movement, AG-structured evaluation (as in MHBench, CybORG or AIT) is under-represented among accepted ML-venue benchmarks. Several ICLR 2027 submissions aim at this gap: AgentCyberRange, CyberPersistBench and AwDGym (withdrawn).

### Gaps
- CyberSecEval 1/2/3 (Meta) appear to be arXiv technical reports. I did not separately verify that none was accepted at a non-OpenReview venue.

## Q4. LLM or agent pipelines that construct attack graphs or MulVAL/Datalog facts and rules: any accepted at OpenReview venues?

### Takeaway
None found at OpenReview venues. Every LLM-to-AG or LLM-to-MulVAL pipeline I found is arXiv-only or at a security workshop or venue:
- Stevanovic & Wachter: MulVAL predicates from scanners, plus LLM-assisted Datalog rules (ESORICS 2026 workshops).
- ThreatCompute: LLM-generated threat models and attack graphs for Kubernetes (ACM CCSW 2025).
- ATAG: a MulVAL extension for AI-agent applications (arXiv).
- CrystalBall: RAG-LLM attack-graph generation from CVEs (arXiv).
- G-CTR (arXiv).

The only accepted OpenReview-venue graph-construction agent is CTIKG (COLM 2024), which builds a CTI knowledge graph rather than an attack graph.

### Cited Findings
- "Automating Attack Graph Construction for Agentic Pentesting. Towards Neuro-Symbolic Vulnerability Hunting" (Oliver Stevanovic, Jasmin Wachter; arXiv 2609.15523, 14 Sep 2026):
  - Venue: the citation line places it in the ESORICS 2026 workshops proceedings (Springer); the Comments field is blank.
  - Method: parses Trivy, Semgrep and Nmap findings into MulVAL predicates, uses an LLM-assisted process to write domain-specific Datalog rules, and keeps MulVAL/XSB as the inference engine.
  - Evaluation: on 54 Cybench web CTF tasks, mean vulnerability coverage was 53.7%, the noise-path rate was 83.9%, and the median run took 24.9 s. Downstream agent performance is not evaluated, and no incremental updating is described.
  - Source: [arXiv](https://arxiv.org/abs/2609.15523)
- ATAG: AI-Agent Application Threat Assessment with Attack Graphs (Gandhi et al., arXiv 2506.02859, Jun 2025). Extends MulVAL with custom facts and interaction rules for AI-agent topologies. No acceptance found — [arXiv](https://arxiv.org/pdf/2506.02859)
- Using Retriever Augmented Large Language Models for Attack Graph Generation (CrystalBall; Prapty, Kundu, Iyengar; arXiv 2408.05855). RAG-LLM generation of AGs from CVE records. arXiv only — [arXiv](https://arxiv.org/html/2408.05855v1)
- ThreatCompute: Leveraging LLMs for Automated Threat Modeling of Cloud-Native Applications. ACM CCSW '25 (DOI 10.1145/3733812.3765533). Modular LLM prompting to produce threat models and attack graphs for Kubernetes. The venue comes from the PDF via search and was not checked on the ACM DL — [PDF](https://mlsec.tu-berlin.de/docs/2025-ccsw.pdf)
- CTIKG (COLM 2024): multiple LLM agents with dual memory build a security knowledge graph from CTI articles — [OpenReview](https://openreview.net/forum?id=DOMP5AgwQz)
- Under review or rejected at OpenReview venues:
  - CyberClear (ICLR 2027 submission): "agents [must] … generate provenance graphs containing entities, causal relationships, MITRE ATT&CK techniques" from long security logs. This is attack-chain graph reconstruction from logs, relevant to the AIT Log Data Set — [OpenReview](https://openreview.net/forum?id=xltpXfyZDL)
  - MASTRIA: automated threat modeling for LLM multi-agent systems (ICLR 2027 submission) — [OpenReview](https://openreview.net/forum?id=TD3ZsUQ7tE)
  - SkillWeaver: composable threat paths across agent skills (ICLR 2027 desk-rejected) — [OpenReview](https://openreview.net/forum?id=F0ht0tu0lM)
- Attack-tree generation with LLMs outside OpenReview: ThreatForest, a multi-agent attack-tree generator (arXiv 2607.27528), and STAF, LLM security tests from attack trees (ESCAR Europe 2025) — [ThreatForest](https://arxiv.org/pdf/2607.27528); [STAF review](https://www.themoonlight.io/es/review/staf-leveraging-llms-for-automated-attack-tree-based-security-test-generation)
- "Automated APT Defense Using Reinforcement Learning and Attack Graph Risk-based Situation Awareness" (Le, Epiphaniou, Maple, et al.) is at AutonomousCyber @ CCS 2024, a security workshop. OpenReview holds only a dblp import — [record](https://openreview.net/forum?id=p84W3z09cT)

### Inferences
- The neuro-symbolic "LLM writes MulVAL facts/rules, then MulVAL derives the AG" pattern only appeared in late 2026 and at security workshops. A learned model that predicts MulVAL derived facts directly (execCode, netAccess) and updates them incrementally has no accepted ML-venue precedent in this search. Stevanovic & Wachter (2026) and ATAG are the most direct neighbors to cite.
- CyberClear (under review) is the nearest OpenReview-venue work that asks agents to output attack graphs, but they are provenance graphs from logs, not logical AGs from primitive facts.

### Gaps
- A preprint described in search as Hou et al., turning CTI reports into Datalog-style rules, could not be identified precisely. Its title and venue are unverified.
- I did not verify any other LLM-plus-MulVAL work at IEEE/ACM security venues beyond the items above.

## Q5. RL and multi-agent RL for autonomous cyber operations (CybORG, CAGE, NASim, CyberBattleSim, Yawning Titan): accepted works, and do they use attack graphs?

### Takeaway
At OpenReview venues, accepted RL cyber-ops work is modest:
- RLC 2025: two CybORG papers.
- TMLR: a POMDP pentest RL paper.
- ICML 2026: Beyond Rewards in RL for Cyber Defence.
- Workshops: AAMAS 2026 ALA (NASimJax), EWRL 2026, AI4CNI @ AAMAS 2026, NeurIPS 2026 HAIC.
- AAMAS 2025: an extended abstract.

They work on CybORG or NASim network state rather than logical attack graphs. The only accepted OpenReview-venue RL work that plays on an attack graph is the NeurIPS 2026 HAIC workshop paper, which uses a given graph. Graph-structured RL defenders (King et al.) were desk-rejected at ICLR 2026 and published at DSN 2026. The ICLR 2027 queue includes LLM/RL hybrids on CAGE 4 and CAGE-2 (Trident; Reflective Prompt Optimization) and a world-model approach (Cyberworld, withdrawn).

### Cited Findings
- Hierarchical MARL for Cyber Network Defense (CybORG CAGE 4): RLC 2025 ([OpenReview](https://openreview.net/forum?id=ew58AyvrlH)) and AAMAS 2025 Extended Abstract ([PDF](https://aamas.csc.liv.ac.uk/Proceedings/aamas2025/pdfs/p2747.pdf))
- Quantitative Resilience Modeling for Autonomous Cyber Defense (CybORG): RLC 2025 — [OpenReview](https://openreview.net/forum?id=wgz2rpXptd)
- Learning Robust Penetration Testing Policies under Partial Observability: TMLR, accepted — [OpenReview](https://openreview.net/forum?id=YkUV7wfk19)
- Beyond Rewards in RL for Cyber Defence: ICML 2026 — [OpenReview](https://openreview.net/forum?id=OFFHV53icH)
- NASimJax: ALA @ AAMAS 2026 and EWRL 2026 workshops — [ALA](https://openreview.net/forum?id=G0t0BQ2iOK); [EWRL](https://openreview.net/forum?id=Ew4l4JyeMB)
- Bounded Reasoning: RL/DQN on an attack graph, NeurIPS 2026 HAIC workshop — [OpenReview](https://openreview.net/forum?id=eJMtvfjIVB)
- Generalizable Graph-based Reinforcement Learning Agents for Automated Cyber Defense (King, Bowman, Huang):
  - Desk-rejected at ICLR 2026 ([OpenReview](https://openreview.net/forum?id=0xhv8mOHck)) and published at DSN 2026 ([OpenReview archive record](https://openreview.net/forum?id=EZW5ASdljr); [arXiv](https://arxiv.org/html/2509.16151v1))
  - Observations are attributed graphs of hosts and system entities, and actions "are understood as edits to the graph". This is a system-state graph, not an AG.
- ICLR 2027 submissions under review:
  - "Trident: How to Break Deep Reinforcement Learning Cyber Defenses (Agentic)": an LLM red agent against RL blue agents on CybORG CAGE 4 and CyberWheel, with 13k trajectories — [OpenReview](https://openreview.net/forum?id=0JQgo3xnjc)
  - "Learning Cyber Defense with Limited Interaction: An Empirical Study of Reflective Prompt Optimization" (CybORG CAGE-2) — [OpenReview](https://openreview.net/forum?id=05aSEN2MGz)
  - "Adaptable and Timely Incident Response … Using LLM-based Predictive Reinforcement Learning" — [OpenReview](https://openreview.net/forum?id=d7y6NADwL3)
- Withdrawn from ICLR 2027: "Cyberworld: World Models for Sample-Efficient Autonomous Cyber Defense". It is Dreamer-style, and its graph-based variant does best on CyberWheel — [OpenReview](https://openreview.net/forum?id=NrSZYbfZ7i)
- Rejected at ICLR 2026: "Rewards Simplified: Reducing Risk in RL for Cyber Defence" — [OpenReview](https://openreview.net/forum?id=EhqJWMSElB)
- On OpenReview, CybORG itself appears only as dblp/CoRR imports, not as reviewed OpenReview-venue papers: "CybORG: A Gym for the Development of Autonomous Cyber Agents" (CoRR 2021) and "CybORG++" (CoRR 2024) — [query](https://api2.openreview.net/notes/search?term=CybORG&source=forum&limit=100)
- CyberBattleSim on OpenReview: "Scalable and Generalizable RL Agents for Attack Path Discovery via Continuous Invariant Spaces" (RAID 2025, a security venue) and "Incorporating Deception into CyberBattleSim" (CoRR 2021), both dblp imports — [query](https://api2.openreview.net/notes/search?term=CyberBattleSim&source=forum&limit=100)
- RL-on-attack-graph pentest work outside OpenReview, all arXiv, journal or workshop:
  - Hierarchical DRL for pentest (arXiv 2109.06449) — [arXiv](https://arxiv.org/pdf/2109.06449)
  - Cyber-terrain RL on a roughly 1000-vertex AG (arXiv 2108.07124) — [arXiv](https://arxiv.org/pdf/2108.07124v2.pdf)
  - Layered reference model for RL with attack graphs (arXiv 2206.06934) — [arXiv](https://arxiv.org/pdf/2206.06934)
  - KTH defender RL on MAL-based attack graphs (arXiv 2304.11084) — [arXiv](https://arxiv.org/pdf/2304.11084)
  - Optimal Defender Strategies for CAGE-2 using Causal Modeling and Tree Search (arXiv 2407.11070) — [arXiv](https://arxiv.org/pdf/2407.11070v2)

### Inferences
- Accepted RL cyber-defense work treats network state as features or graphs inside the simulator. It does not derive MulVAL AGs and does not use AGs as a learned output. Using CybORG CAGE-2 as an evaluation environment for incremental AG updates would therefore be novel compared with the accepted RL literature. It would also need an AG to be derived from CybORG state, and I found no accepted work that does this.

### Gaps
- I found no IJCAI or NeurIPS main-track autonomous-cyber-operations RL paper in the OpenReview searches. A NeurIPS 2022 RL4RealLife workshop paper on PPO variants for the CAGE Challenge was mentioned in a web-search summary, but I did not verify it.
- Yawning Titan: no OpenReview-venue papers were surfaced, and no dedicated query was run.

## Q6. Game-theoretic and hypergame agents on attack graphs (AAAI, IJCAI, AAMAS, GameSec, NeurIPS)

### Takeaway
Game-theoretic agents and solvers on attack graphs do appear at AI venues outside OpenReview: AAAI 2022 and 2023 (Active Directory AG interdiction, with RL/GNN components) and an AAMAS 2023 extended abstract (decoys on probabilistic AGs, full version at GameSec 2023). Hypergame-theoretic deception on attack graphs (Kulkarni & Fu) is mostly arXiv, book chapters and control venues. At OpenReview venues, the only hypergame hit is an LLM recursive-reasoner paper at the AAMAS 2025 MABS workshop, which is not about cyber. No hypergame plus attack-graph plus learning paper was found accepted at an OpenReview venue.

### Cited Findings
- AAAI 2023, Guo et al., "Scalable Edge Blocking Algorithms for Defending Active Directory Style Attack Graphs": a dynamic program converted into an RL environment — [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/25701)
- AAAI 2022, "Practical Fixed-Parameter Algorithms for Defending Active Directory Style Attack Graphs", with a GNN heuristic — [AAAI-22](https://aaai-2022.virtualchair.net/poster_aaai7929)
- AAMAS 2023 Extended Abstract, Ma, Han, Leslie, Kamhoua, Fu, "Optimal Decoy Resource Allocation for Proactive Defense in Probabilistic Attack Graphs" — [PDF](https://www.southampton.ac.uk/~eg/AAMAS2023/pdfs/p2616.pdf). A later GameSec 2023 version exists — [AMiner](https://aminer.org/pub/660cf3ba13fb2c6cf61b2849/optimal-resource-allocation-for-proactive-defense-with-deception-in-probabilistic-attack-graphs)
- "A Theory of Hypergames on Graphs for Synthesizing Dynamic Cyber Defense with Deception" (Kulkarni, Fu; arXiv 2008.03210). A level-2 hypergame on attack graphs with honeypots — [arXiv](https://arxiv.org/pdf/2008.03210). The later "Reactive Synthesis of Sensor Revealing Strategies in Hypergames on Graphs" is arXiv 2412.01975 — [arXiv](https://arxiv.org/pdf/2412.01975)
- The OpenReview "hypergame" query returned only:
  - "Approximating Human Strategic Reasoning with LLM-Enhanced Recursive Reasoners Leveraging Multi-agent Hypergames" (MABS @ AAMAS 2025 workshop; not cyber).
  - dblp-imported journal records, for example "Foureye: Defensive Deception Against Advanced Persistent Threats via Hypergame Theory" (IEEE TNSM) and "Cyber Deception for Mission Surveillance via Hypergame-Theoretic Deep Reinforcement Learning" (CoRR 2026).
  - Sources: [query](https://api2.openreview.net/notes/search?term=hypergame&source=forum&limit=100); [MABS paper](https://openreview.net/forum?id=ObyzuYUyln)
- G-CTR (CAI; arXiv 2601.05887) combines an LLM agent, Nash equilibria and extracted attack graphs, but it is arXiv only — [arXiv](https://arxiv.org/abs/2601.05887)
- ICLR 2027 submission: "Online Learning in Stackelberg Security Games with Time-Varying Attack Intensities" (not attack-graph specific) — [OpenReview](https://openreview.net/forum?id=obiT5Ft7c2)

### Inferences
- Combining hypergames, learned AG generation and incremental updates appears unoccupied at both OpenReview venues and AAAI/AAMAS. G-CTR (arXiv) is the nearest work that pairs LLM-extracted AGs with an equilibrium computation.

### Gaps
- The GameSec proceedings (Springer) were not checked exhaustively for 2023–2026 hypergame-on-AG papers, and IJCAI proceedings were not browsed directly.

## Q7. Rejected, withdrawn, and ICLR 2027 under-review items relevant to agent-based cyber and attack-graph work

### Takeaway
Many relevant agent papers were rejected or are under review rather than accepted. CRAKEN, CTF-Dojo (at ICLR), Rewards Simplified, 3CB (at ICLR) and AutoAdvExBench (at ICLR) were rejected. CYBERTEAM (at ICLR) and the graph-based RL defenders were desk-rejected. The ICLR 2027 queue, under review as of 2026-11-12, contains about 20 cyber-agent submissions. CyberClear (attack-chain provenance graphs) and MASTRIA (threat modeling) are the most AG-adjacent.

### Cited Findings
- ICLR 2027 Conference Submissions (under review):
  - TRACE (epistemic control for pentest agents) — [link](https://openreview.net/forum?id=Q8XRf2227M)
  - When the Environment Lies (pentest agents under adversarial feedback) — [link](https://openreview.net/forum?id=6d3RP66ANZ)
  - Trident — [link](https://openreview.net/forum?id=0JQgo3xnjc)
  - CyberClear — [link](https://openreview.net/forum?id=xltpXfyZDL)
  - MASTRIA — [link](https://openreview.net/forum?id=TD3ZsUQ7tE)
  - AgentCyberRange (stateful multi-step intrusions as "network reachability evolves") — [link](https://openreview.net/forum?id=MbwCn5aoIR)
  - CyberPersistBench — [link](https://openreview.net/forum?id=3ET06cnRrD)
  - CVE-Bench Hard — [link](https://openreview.net/forum?id=KfKNlcy9zh)
  - DoGNAVY-Exploit — [link](https://openreview.net/forum?id=mHbJHNVC2w)
  - SecProbe — [link](https://openreview.net/forum?id=T2LjlcdfvD)
  - CyberCraft — [link](https://openreview.net/forum?id=fiddnCVvAX)
  - SecRespond — [link](https://openreview.net/forum?id=T4jYIaxIcJ)
  - Atoms to Agents — [link](https://openreview.net/forum?id=smdNDdHjnO)
  - Reflective Prompt Optimization (CybORG CAGE-2) — [link](https://openreview.net/forum?id=05aSEN2MGz)
  - AsymGAD (lateral-movement pivot ranking via graph anomaly detection on authentication graphs; potentially LANL-relevant) — [link](https://openreview.net/forum?id=NvtqZxTRiI)
- ICLR 2027 withdrawn:
  - Cyberworld — [link](https://openreview.net/forum?id=NrSZYbfZ7i)
  - VeriIR-Agent — [link](https://openreview.net/forum?id=kKTMVXvPUW)
  - AwDGym — [link](https://openreview.net/forum?id=lT6nkm4mrw)
- ICLR 2027 desk-rejected:
  - SkillWeaver — [link](https://openreview.net/forum?id=F0ht0tu0lM)
  - Branch-Grafted On-Policy Distillation for CTF agents — [link](https://openreview.net/forum?id=J9Ozle1P0q)
- Rejected at ICLR 2026:
  - CRAKEN — [link](https://openreview.net/forum?id=FnwU7ogRzv)
  - CTF-Dojo, later accepted at ICML 2026 — [link](https://openreview.net/forum?id=FAPEir5GyY)
  - Rewards Simplified — [link](https://openreview.net/forum?id=EhqJWMSElB)
  - Toward Cybersecurity-Expert Small Language Models, later accepted at ICML 2026 — [ICLR](https://openreview.net/forum?id=0yu5YbsSgo); [ICML](https://openreview.net/forum?id=4Ec15Uj8Nd)
- ICLR 2026 desk-rejected: Generalizable Graph-based RL Agents for ACD — [link](https://openreview.net/forum?id=0xhv8mOHck)
- Rejected at ICLR 2025: 3CB — [link](https://openreview.net/forum?id=kMT8ujhYbA)
- Excluded as off-topic, though returned by searches: LLM red-teaming (jailbreak) works such as "AutoRedTeamer: Autonomous Red Teaming with Lifelong Attack Integration" (NeurIPS 2025 poster) are about attacking LLMs, not networks — [link](https://openreview.net/forum?id=xQH4lDLIC0)

### Inferences
- Several pentest-agent papers, such as CTF-Dojo and the cybersecurity SLMs, went from ICLR rejection to ICML acceptance. Agent-security work is reaching main tracks, but reviewers appear to press on novelty and evaluation rigor.
- An attack-graph-generation submission to ICLR 2027 or later would compete with these items. Of them, only CyberClear and MASTRIA output graph-structured security artifacts, and neither works with MulVAL logical AGs.

### Gaps
- Decisions for ICLR 2027 are pending; their status was read on 2026-11-12. ARR submissions (MemPT; "Towards Automated Penetration Testing…") have no public final venue yet, or none that I could verify.
