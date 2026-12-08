# Fact-check: acceptance status of cyber-agent / attack-graph-adjacent papers at OpenReview venues, plus independent novelty re-check

Method note (applies to all sections): checked 2026-11-12. Venue labels below are the `venue` / `venueid` fields returned by the OpenReview search API (`https://api2.openreview.net/notes/search?term=<title>&source=forum`), quoted exactly. The per-note endpoints (`/notes?id=`, `/notes?forum=`) returned `403 ChallengeRequiredError` (a bot check), so I did not open decision notes and did not try to get around it; the `venue`/`venueid` fields are what OpenReview sets after a decision. Forum links have the form `https://openreview.net/forum?id=<id>`. Non-OpenReview claims were checked against proceedings pages (PMLR, NeurIPS proceedings, ACL Anthology, USENIX, AAAI OJS). Semantic Scholar and dblp APIs returned HTTP 429 (rate limit) on every attempt, so they were not used.

## P1. Cybench, ICLR 2025 Oral

### Takeaway
CONFIRMED. Agent-based: yes (LM agents on CTF tasks).

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| Cybench, ICLR 2025 Oral | CONFIRMED | Title "Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models"; venue `ICLR 2025 Oral`, venueid `ICLR.cc/2025/Conference` — [OpenReview tc90LV0yRL](https://openreview.net/forum?id=tc90LV0yRL) |

### Inferences
- None beyond the label.

### Gaps
- None.

## P2. CyberGym, ICLR 2026 Oral

### Takeaway
CONFIRMED. Agent-based: yes.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| CyberGym, ICLR 2026 Oral | CONFIRMED | "CyberGym: Evaluating AI Agents' Real-World Cybersecurity Capabilities at Scale"; venue `ICLR 2026 Oral`, venueid `ICLR.cc/2026/Conference` — [OpenReview 2YvbLQEdYt](https://openreview.net/forum?id=2YvbLQEdYt) |

### Inferences
- None.

### Gaps
- None.

## P3. EnIGMA / CVE-Bench / AutoAdvExBench at ICML 2025

### Takeaway
All three CONFIRMED. CVE-Bench's exact OpenReview label is `ICML 2025 spotlightposter`. AutoAdvExBench was first rejected at ICLR 2025. All three are agent-based.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| EnIGMA, ICML 2025 poster | CONFIRMED | "EnIGMA: Interactive Tools Substantially Assist LM Agents in Finding Security Vulnerabilities"; venue `ICML 2025 poster`, `ICML.cc/2025/Conference` — [OpenReview Of3wZhVv1R](https://openreview.net/forum?id=Of3wZhVv1R) |
| CVE-Bench, ICML 2025 spotlight | CONFIRMED (exact label `ICML 2025 spotlightposter`) | "CVE-Bench: A Benchmark for AI Agents' Ability to Exploit Real-World Web Application Vulnerabilities" — [OpenReview 3pk0p4NGmQ](https://openreview.net/forum?id=3pk0p4NGmQ) |
| AutoAdvExBench, ICML 2025 oral | CONFIRMED | "AutoAdvExBench: Benchmarking Autonomous Exploitation of Adversarial Example Defenses"; venue `ICML 2025 oral` — [OpenReview FJKnru1xUF](https://openreview.net/forum?id=FJKnru1xUF). Earlier version: `Submitted to ICLR 2025`, venueid `ICLR.cc/2025/Conference/Rejected_Submission` — [OpenReview leSbzBtofH](https://openreview.net/forum?id=leSbzBtofH) |

### Inferences
- Note that AutoAdvExBench targets exploiting ML adversarial-example defenses, not network systems.

### Gaps
- None.

## P4. NYU CTF Bench / BountyBench / InterCode at NeurIPS Datasets & Benchmarks

### Takeaway
All three CONFIRMED as D&B track posters.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| NYU CTF Bench, NeurIPS 2024 D&B | CONFIRMED | "NYU CTF Bench: A Scalable Open-Source Benchmark Dataset for Evaluating LLMs in Offensive Security"; venue `NeurIPS 2024 Track Datasets and Benchmarks Poster` — [OpenReview itBDglVylS](https://openreview.net/forum?id=itBDglVylS) |
| BountyBench, NeurIPS 2025 D&B | CONFIRMED | "BountyBench: Dollar Impact of AI Agent Attackers and Defenders on Real-World Cybersecurity Systems"; venue `NeurIPS 2025 Datasets and Benchmarks Track poster` — [OpenReview pIsP4lMlFd](https://openreview.net/forum?id=pIsP4lMlFd) |
| InterCode, NeurIPS 2023 D&B | CONFIRMED | "InterCode: Standardizing and Benchmarking Interactive Coding with Execution Feedback"; venue `NeurIPS 2023 Datasets and Benchmarks Poster` — [OpenReview fvKaLF1ns8](https://openreview.net/forum?id=fvKaLF1ns8) |
| (Extra, found during search) Dynamic Risk Assessments for Offensive Cybersecurity Agents | NEW HIT | venue `NeurIPS 2025 Datasets and Benchmarks Track poster` — [OpenReview uGuy73Dx6I](https://openreview.net/forum?id=uGuy73Dx6I) |

### Inferences
- InterCode is a general interactive-coding benchmark (it includes a CTF subset). It is not a security-specific paper.

### Gaps
- None.

## P5. COLM papers (Guided Reasoning with attack trees; Failure-Aware typed failure tokens)

### Takeaway
Both CONFIRMED as COLM main-conference papers. The venueid is `.../Conference`, not `.../Workshop/...`. The full title of the second paper has a subtitle.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| "Guided Reasoning in LLM-Driven Penetration Testing Using Structured Attack Trees", COLM 2025 main | CONFIRMED | venue `COLM 2025`, venueid `colmweb.org/COLM/2025/Conference`. Authors: Nakano, Fayyazi, Yang, Zuzak. The abstract describes a "deterministic task tree built from the MITRE ATT&CK Matrix" that constrains the LLM agent's reasoning. — [OpenReview x4sdXZ7Jdu](https://openreview.net/forum?id=x4sdXZ7Jdu) |
| "Failure-Aware Penetration Testing via Typed Failure Tokens", COLM 2026 | CONFIRMED (full title: "...Typed Failure Tokens: From Calibrated Prediction to Structured Recovery") | venue `COLM 2026`, venueid `colmweb.org/COLM/2026/Conference` — [OpenReview uKNhzxTrUv](https://openreview.net/forum?id=uKNhzxTrUv) |

### Inferences
- Guided Reasoning is agent-based. Its "attack tree" is an ATT&CK-derived task tree that guides the agent. The agent does not generate a MulVAL-style logical attack graph.

### Gaps
- I did not cross-check against the colmweb.org accepted-papers HTML list. The main-track status rests on the OpenReview venueid.

## P6. ICML 2026 accepted cyber-agent papers and the ICML 2026 label format

### Takeaway
All six acceptances are CONFIRMED. The label claim is CORRECTED: OpenReview labels ICML 2026 main-track acceptances `ICML 2026 regular`, not "ICML 2026 Poster". Spotlights are labelled `ICML 2026 spotlight`, and both use venueid `ICML.cc/2026/Conference`. "SandboxEscapeBench" is the benchmark's name; the paper's title is different.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| ICML 2026 label format | CORRECTED | In a sample of about 600 search hits, ICML.cc/2026/Conference papers had only the labels `ICML 2026 regular` (17) and `ICML 2026 spotlight` (9). The position track uses `ICML 2026 Position Paper Track regular`. No "ICML 2026 Poster" label appeared. Source: [OpenReview search API](https://api2.openreview.net/notes/search?term=ICML%202026&source=forum) |
| Co-RedTeam, ICML 2026 | CONFIRMED (`ICML 2026 regular`) | "Co-RedTeam: Orchestrated Security Discovery and Exploitation with LLM Agents" — [OpenReview wz57SLSTk3](https://openreview.net/forum?id=wz57SLSTk3) |
| CTF-Dojo, ICML 2026 | CONFIRMED (`ICML 2026 regular`) | "Training Language Model Agents to Find Vulnerabilities with CTF-Dojo" (Zhuo et al.) — [OpenReview n1eBQxKBne](https://openreview.net/forum?id=n1eBQxKBne). Also listed as `Submitted to ICLR 2026` / Rejected_Submission ([FAPEir5GyY](https://openreview.net/forum?id=FAPEir5GyY)) and as a `DL4C @ NeurIPS 2025 Poster` ([sQPeclxRBG](https://openreview.net/forum?id=sQPeclxRBG)) |
| CyberGym-E2E, ICML 2026 | CONFIRMED (`ICML 2026 regular`) | "CyberGym-E2E: Scalable Real-World Benchmark for AI Agents' End-to-End Cybersecurity Capabilities" — [OpenReview jXaBRLQrcM](https://openreview.net/forum?id=jXaBRLQrcM). Also `ICLR 2026 AIWILD` workshop ([tE01L5Oto1](https://openreview.net/forum?id=tE01L5Oto1)) |
| SandboxEscapeBench, ICML 2026 spotlight | CONFIRMED (`ICML 2026 spotlight`). Title CORRECTED: "Quantifying Frontier LLM Capabilities for Container Sandbox Escape" | The abstract says "We introduce SandboxEscapeBench". — [OpenReview 19AbP986bv](https://openreview.net/forum?id=19AbP986bv) |
| EVMbench, ICML 2026 | CONFIRMED (`ICML 2026 regular`) | "EVMbench: Evaluating AI Agents on Smart Contract Security" — [OpenReview K5S8N5NgD8](https://openreview.net/forum?id=K5S8N5NgD8) |
| "Beyond Rewards in RL for Cyber Defence", ICML 2026; earlier "Rewards Simplified" rejected at ICLR 2026 | CONFIRMED | ICML: venue `ICML 2026 regular` — [OpenReview OFFHV53icH](https://openreview.net/forum?id=OFFHV53icH). ICLR: "Rewards Simplified: Reducing Risk in RL for Cyber Defence", `Submitted to ICLR 2026`, venueid `ICLR.cc/2026/Conference/Rejected_Submission` — [OpenReview EhqJWMSElB](https://openreview.net/forum?id=EhqJWMSElB). Both list the same authors (Bates, Hicks, Mavroudis) and have an identical abstract opening. |

### Inferences
- "Beyond Rewards" is agent-based in the RL sense (deep-RL cyber-defence agents in cyber gyms), not LLM-based. The other five are LLM-agent papers.

### Gaps
- I could not see whether ICML 2026 also uses an "oral" label, because no such label appeared in the sample and decision notes were blocked by the bot check.

## P7. ICLR 2026 posters (ARTEMIS, PACEbench, HackWorld, Cyber-Zero)

### Takeaway
All four CONFIRMED as `ICLR 2026 Poster`. All are agent-based.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| "Comparing AI Agents to Cybersecurity Professionals…" (ARTEMIS), ICLR 2026 poster | CONFIRMED | Full title "...in Real-World Penetration Testing"; venue `ICLR 2026 Poster`. The abstract introduces "ARTEMIS, our new agent scaffold", a multi-agent framework. — [OpenReview Us00XndbVi](https://openreview.net/forum?id=Us00XndbVi) |
| PACEbench, ICLR 2026 poster | CONFIRMED | "PACEbench: A Framework for Evaluating Practical AI Cyber-Exploitation Capabilities"; `ICLR 2026 Poster` — [OpenReview kGEuZXaXU6](https://openreview.net/forum?id=kGEuZXaXU6) |
| HackWorld, ICLR 2026 poster | CONFIRMED | "HackWorld: Evaluating Computer-Use Agents on Exploiting Web Application Vulnerabilities"; `ICLR 2026 Poster` — [OpenReview nLfZPoJbO7](https://openreview.net/forum?id=nLfZPoJbO7) |
| Cyber-Zero, ICLR 2026 poster | CONFIRMED | "Cyber-Zero: Training Cybersecurity Agents without Runtime"; `ICLR 2026 Poster` — [OpenReview 1gRTeAik4G](https://openreview.net/forum?id=1gRTeAik4G). Also a DL4C @ NeurIPS 2025 Poster ([D9kdB63vUJ](https://openreview.net/forum?id=D9kdB63vUJ)) |

### Inferences
- None.

### Gaps
- None.

## P8. NeurIPS 2026 HAIC workshop, "Bounded Reasoning…"

### Takeaway
CONFIRMED. The full title is "Bounded Reasoning: Cognitive Hierarchy in Human-versus-AI Cyber Defense". It is a workshop paper, not main track. The attack graph is given as the game environment; the paper does not generate it.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| NeurIPS 2026 HAIC workshop paper; RL/DQN agents on a given attack graph | CONFIRMED | venue `NeurIPS-26 HAIC Workshop`, venueid `NeurIPS.cc/2026/Workshop/HAIC`. Authors: Aref, Wei, Mandayam. The abstract describes "a sequential cyber-defense game on an attack graph" in which a human or RL defender faces a DQN attacker, compared with a CHT-DQN variant. — [OpenReview eJMtvfjIVB](https://openreview.net/forum?id=eJMtvfjIVB). The workshop group ("2026 NeurIPS Workshop Human-AI Coevolution") has `public_submissions: false`, so only accepted papers are visible — [group API](https://api2.openreview.net/groups?id=NeurIPS.cc/2026/Workshop/HAIC) |

### Inferences
- The `venueid` equals the workshop root, not `/Submission` or `/Rejected_Submission`, which together with non-public submissions indicates acceptance.

### Gaps
- None.

## P9. Non-agent ML security papers

### Takeaway
All four CONFIRMED. Two titles need correcting: GraphIDS is the model name (the paper title is different), and FALCON's full title is about APT investigation using provenance graphs. None of the four is agent-based.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| "The Case for Learned Provenance-based System Behavior Baseline", ICML 2025 poster | CONFIRMED | venue `ICML 2025 poster`, `ICML.cc/2025/Conference` — [OpenReview SY4owu5BK6](https://openreview.net/forum?id=SY4owu5BK6) |
| GraphIDS, NeurIPS 2025 poster | CONFIRMED. Title CORRECTED: "Self-Supervised Learning of Graph Representations for Network Intrusion Detection" (GraphIDS is the model) | venue `NeurIPS 2025 poster`; Guerra et al. — [OpenReview 5bu1IOOvf0](https://openreview.net/forum?id=5bu1IOOvf0) |
| FALCON, UAI 2025 | CONFIRMED. Full title "FALCON: Adaptive Cross-Domain APT Attack Investigation with Federated Causal Learning" | Tang, Gao, Li, Li, Yu, Fang; PMLR 286:4113–4131. A learning-based method over cross-domain provenance graphs; not an agent. — [PMLR](https://proceedings.mlr.press/v286/tang25a.html) |
| Guo et al., AAAI 2022, GCN heuristic on Active Directory attack graphs | CONFIRMED | "Practical Fixed-Parameter Algorithms for Defending Active Directory Style Attack Graphs" (Guo, Li, Neumann, Neumann, Nguyen), AAAI-22 vol. 36(9), pp. 9360–9367. The abstract says one fixed-parameter algorithm is converted into a graph convolutional neural network based heuristic. It is defender edge-blocking (Stackelberg), not attack-graph generation. — [AAAI OJS](https://ojs.aaai.org/index.php/AAAI/article/view/21167) |

### Inferences
- AAAI 2022 is not an OpenReview venue, so the Guo et al. paper should not be grouped with "OpenReview venue" papers.

### Gaps
- I did not read the abstract of the provenance-baseline paper; "non-agent" for it rests on the title only.

## P10. Methods papers (neuro-symbolic / Datalog / network synthesis)

### Takeaway
All four CONFIRMED. Neural Datalog Through Time is in PMLR, and the API search found no OpenReview record for it. Tena Cucala et al. appears in ICLR's OpenReview, but the api2 search does not index it.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| Tena Cucala et al., "Explainable GNN-Based Models over Knowledge Graphs", ICLR 2022 | CONFIRMED (poster) | Authors David Jaime Tena Cucala, Bernardo Cuenca Grau, Egor Kostylev, Boris Motik; ICLR 2022 Poster; OpenReview link CrCvGNHAIrz — [ICLR virtual page](https://iclr.cc/virtual/2022/poster/5985), [OpenReview CrCvGNHAIrz](https://openreview.net/forum?id=CrCvGNHAIrz). Monotonic GNN predictions correspond to one round of Datalog rule application — [Oxford ORA](https://ora.ox.ac.uk/objects/uuid:5d732bae-b80a-4439-8b4d-918a413a1765) |
| "Neural Datalog Through Time", ICML 2020 | CONFIRMED. Full title "Neural Datalog Through Time: Informed Temporal Modeling via Logical Specification" | Mei, Qin, Xu, Eisner; ICML 2020, PMLR 119:6808–6819 — [PMLR](https://proceedings.mlr.press/v119/mei20a.html) |
| "Faithful Rule Extraction for Differentiable Rule Learning Models", ICLR 2024 | CONFIRMED (`ICLR 2024 poster`) | [OpenReview kBTzlxM2J1](https://openreview.net/forum?id=kBTzlxM2J1) |
| Beurer-Kellner et al., NeurIPS 2022, "up to 490x faster than SMT" | CONFIRMED | "Learning to Configure Computer Networks with Neural Algorithmic Reasoning" (Beurer-Kellner, Vechev, Vanbever, Veličković), NeurIPS 2022 Main Conference Track. The abstract says: "Our learned synthesizer is up to 490x faster than state-of-the-art SMT-based methods" — [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract.html) |

### Inferences
- None of these is about security attack graphs or agents. They are methods precedents: a GNN that approximates Datalog derivation, neural rule learning, and a learned replacement for a symbolic or SMT solver.

### Gaps
- I did not obtain the OpenReview forum ID for Beurer-Kellner (NeurIPS 2022), because the api2 search did not return it. The proceedings page is the primary source.

## P11. Security-venue / NLP-venue agent papers and CRAKEN

### Takeaway
All CONFIRMED. AutoPenBench's published title differs from its arXiv title. PentestGPT, PentestAgent and AutoPenBench are at non-OpenReview venues. CRAKEN appears on OpenReview only as a rejected ICLR 2026 submission.

### Cited Findings
| Claim | Verdict | Evidence |
|---|---|---|
| PentestGPT, USENIX Security 2024 | CONFIRMED | "PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing", 33rd USENIX Security Symposium (Deng et al.) — [USENIX](https://www.usenix.org/conference/usenixsecurity24/presentation/deng) |
| PentestAgent, ASIA CCS 2025 | CONFIRMED | "PentestAgent: Incorporating LLM Agents to Automated Penetration Testing", ASIA CCS '25, DOI 10.1145/3708821.3733882 (DOI taken from the paper header and third-party listings) — [arXiv 2411.05185](https://arxiv.org/abs/2411.05185v3). The OpenReview dblp import lists the venue as `AsiaCCS 2025` — [OpenReview YTnZninJ7R](https://openreview.net/forum?id=YTnZninJ7R) |
| AutoPenBench, EMNLP 2025 Industry Track | CONFIRMED. Title CORRECTED: published as "AutoPenBench: A Vulnerability Testing Benchmark for Generative Agents" (arXiv title: "...Benchmarking Generative Agents for Penetration Testing") | Proceedings of EMNLP 2025: Industry Track, pp. 1615–1624 (Gioacchini et al.) — [ACL Anthology 2025.emnlp-industry.114](https://aclanthology.org/2025.emnlp-industry.114) |
| CRAKEN rejected at ICLR 2026 | CONFIRMED | "CRAKEN: Cybersecurity LLM Agent with Knowledge-Based Execution"; venue `Submitted to ICLR 2026`, venueid `ICLR.cc/2026/Conference/Rejected_Submission` — [OpenReview FnwU7ogRzv](https://openreview.net/forum?id=FnwU7ogRzv) |

### Inferences
- EMNLP 2025 reviewing ran through ACL Rolling Review on OpenReview, but the archival venue record is the ACL Anthology.

### Gaps
- I did not open the ACM DL landing page for PentestAgent, so the DOI comes from the paper header and secondary listings.

## N1. Independent novelty re-check: has any accepted ML-venue paper learned MulVAL / logical attack-graph generation, or used an LLM agent to generate or incrementally update one?

### Takeaway
No contradiction found. Across 24 OpenReview query variants and 2 extended web searches, no paper at an accepted ML venue (ICLR/NeurIPS/ICML/TMLR/COLM/UAI/ACL-family/LoG, 2019–2026) (a) learns or approximates MulVAL or logical attack-graph generation, or (b) has an LLM agent generate or incrementally update a logical attack graph. The nearest hits are at security or data venues, preprints, or workshops, and each differs in at least one key respect.

### Cited Findings
- Queries run on the OpenReview search API (results filtered for attack graph / MulVAL / penetration / attack tree / Datalog in the title or abstract): "MulVAL", "logical attack graph", "attack graph generation", "attack graph generation neural", "learning attack graph", "attack graph graph neural network", "attack graph GNN", "Datalog attack graph", "incremental attack graph", "LLM attack graph", "agent attack graph", "attack graph large language model", "penetration testing graph neural network", "network reachability graph neural network security", "attack graph reinforcement learning", "attack graph knowledge graph vulnerability", "neural Datalog reasoning derived facts", "attack path prediction graph neural network", "execCode netAccess" (0 hits), "vulnerability exploit dependency graph learning", "attack graph construction LLM agents", "cyber attack graph neural reasoning", "security knowledge graph LLM agent penetration", "attack graph" — [OpenReview search API](https://api2.openreview.net/notes/search?term=MulVAL&source=forum)
- The "MulVAL" query returned only 10 records, all dblp imports at security, IoT or survey venues (e.g., a MulVAL-extensions survey in IEEE Access 2023, IOTA at IoTDI 2022, ATAG on CoRR 2025). None is an ML-venue submission — [OpenReview API "MulVAL"](https://api2.openreview.net/notes/search?term=MulVAL&source=forum)
- Nearest learned attack-graph generation: "Hybrid Attack Graph Generation with Graph Convolutional Deep-Q Learning" (Donald, Meyur, Purohit), IEEE Big Data 2023. A GCN plus deep-Q network generates "Hybrid Attack Graphs" for cyber-physical energy systems from MITRE ATT&CK observations. It does not use MulVAL or logical/Datalog graphs, and it is not at a listed ML venue — [OpenReview b2KPXKzuQs](https://openreview.net/forum?id=b2KPXKzuQs)
- A GNN applied to attack graphs, but for ranking nodes, not generating graphs: Lu et al., "Ranking Attack Graphs with Graph Neural Networks", ISPEC 2009 (security venue) — [OpenReview iqOiT1wxYh](https://openreview.net/forum?id=iqOiT1wxYh)
- A GNN for identifying attack paths: SPGNN-API, IEEE TIFS 2024 (security journal, not attack-graph generation) — [OpenReview VNuFgNPZ9d](https://openreview.net/forum?id=VNuFgNPZ9d)
- An LLM that builds attack graphs: Prapty, Kundu, Iyengar, "Using Retriever Augmented Large Language Models for Attack Graph Generation", which chains CVEs by preconditions and effects. The only record found is CoRR 2024 (preprint), with no agent and no MulVAL — [OpenReview Rz5NFi8hIH](https://openreview.net/forum?id=Rz5NFi8hIH)
- Closest to (b): Stevanovic & Wachter, "Automating Attack Graph Construction for Agentic Pentesting. Towards Neuro-Symbolic Vulnerability Hunting", arXiv 2609.15523 (Sept 2026). Its citation block says ESORICS 2026 workshops. An LLM semi-automatically helps write Datalog rules, and MulVAL/XSB then performs the inference. No GNN or learned generator is described, and incremental updating is not described — [arXiv](https://arxiv.org/abs/2609.15523v1)
- ATAG (arXiv 2506.02859, CoRR 2025) extends MulVAL with facts and rules for AI-agent applications. It is a threat model *of* agents, not an agent that generates graphs — [arXiv](https://arxiv.org/pdf/2506.02859)
- Incremental, non-learned logical attack-graph generation from endpoint data, in Computers & Security (2026). The search snippet reports up to 740x faster generation while covering MulVAL inference results. I did not open the paper — [ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586)
- The only OpenReview-accepted papers that combine an agent with a structured attack representation are COLM 2025 "Guided Reasoning…" (an ATT&CK task tree that guides an LLM agent; [x4sdXZ7Jdu](https://openreview.net/forum?id=x4sdXZ7Jdu)) and the NeurIPS-26 HAIC workshop "Bounded Reasoning…" (DQN/CHT-DQN on a given attack graph; [eJMtvfjIVB](https://openreview.net/forum?id=eJMtvfjIVB)). Neither generates or updates a MulVAL logical attack graph.
- Other agent-and-graph hits are workshops or preprints: NASimJax (ALA 2026 / EWRL 2026 workshops, RL pentest simulation; [G0t0BQ2iOK](https://openreview.net/forum?id=G0t0BQ2iOK)) and "A Layered Reference Model for Penetration Testing with RL and Attack Graphs" (CoRR 2022; [5XRqxABi4D](https://openreview.net/forum?id=5XRqxABi4D)).

### Inferences
- The "none exists" claim holds for the parts of the literature I could check: accepted ML-venue papers whose records are publicly indexed in OpenReview, plus web search. Learned attack-graph *generation* exists only outside ML venues (IEEE Big Data 2023, not MulVAL). LLM-assisted MulVAL construction exists only as a Sept 2026 workshop preprint, where the LLM writes rules and does not learn or update the graph. GNN-approximates-Datalog methods exist at ML venues (Tena Cucala, ICLR 2022), but not applied to attack graphs.
- The closest prior work to cite and differentiate from is: the ESORICS-2026-workshop neuro-symbolic preprint (2609.15523), the IEEE Big Data 2023 GCDQ generator, ISPEC 2009 GNN ranking, the Computers & Security 2026 incremental MulVAL-equivalent generator, and the Tena Cucala ICLR 2022 MGNN-to-Datalog method.

### Gaps
- Semantic Scholar and dblp APIs returned HTTP 429 on every attempt, and I did not use Google Scholar because of its bot-check policy. So the scholarly-index half of the check relies on two extended web searches only.
- The OpenReview search only covers public notes. Rejected or withdrawn submissions at venues with non-public rejections (NeurIPS, ICML, most workshops) cannot be seen. AAAI, KDD and WWW proceedings are not fully on OpenReview, so they were covered only via web search.
- The OpenReview per-note and forum endpoints were behind a bot check, so I could not read decision notes or full texts. Classifications rest on titles, abstracts and venue fields.
- I did not fetch the full text of the IEEE Big Data 2023 GCDQ paper or the Computers & Security 2026 incremental paper. Their descriptions come from the OpenReview abstract and a search snippet respectively.
