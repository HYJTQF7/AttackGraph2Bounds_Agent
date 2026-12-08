# Scoping and venues for incremental logical attack graphs plus hypergame attacker/defender agents: one combined paper or two?

Research date: 2026-11-13.

Not repeated here because the earlier notes already verified it (`../../01_ML逻辑攻击图 OpenReview 相关工作调研/调研笔记/venue_landscape.md`, `verification_venues_priorwork.md`):
- OpenReview platform status per venue and year.
- CCF 7th-edition tiers of ICLR, NeurIPS, ICML, AAAI, KDD, WWW and IJCAI, and CORE ranks for those venues.
- Deadlines for ICLR-27, ICML-27, IJCAI-27, KDD-27, WWW-27 and AICS-27.
- The ThreatWeaver / Gao et al. (C&S 2026) link and its no-derivatives licence.
- Saha (CCS 2008) incremental MulVAL.
- Ma et al. (AAMAS 2023 extended abstract, later a GameSec 2023 full paper) and Kulkarni & Fu (hypergames on graphs). These are referenced below, not re-verified.

Tier lookups below come from the official CCF 2026 PDF, downloaded and run through text extraction this session: [CCF 7th-ed. PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F).

## Q1. Precedents: accepted papers that combine a system-state model (attack graph, emulation, digital twin) with a game-theoretic or agent layer. How were they scoped, how large were the evaluations, and were the parts published separately?

### Takeaway
The accepted precedents fall into two patterns. In neither did one paper claim both a new attack-graph or world-model engine and a new game or agent layer as co-equal headline contributions.
- **Pattern 1, "game layer on an off-the-shelf model".** The model comes from an existing tool, usually MulVAL, and only the game is new. Durkota et al. (IJCAI 2015, then C&S 2019) and Sengupta et al. (GameSec 2019) are examples. Their evaluations use small or synthetic networks, and the paper's weight sits on the model, the solution algorithm and scalability or sensitivity analysis.
- **Pattern 2, "infrastructure and agents split across papers".** The simulator, emulator or digital twin is published as its own system or tool paper, and the game or learning results appear in separate journal and conference papers. Examples are MulVAL itself, then later users; CybORG, then CAGE agents; and the Hammar & Stadler line, with digital-twin and system papers at NOMS and game or learning papers at CNSM, TNSM, GameSec and TIFS.
- Hypergame-specific cyber work (Foureye, HT-DRL, Kulkarni & Fu) is published at journal level (TNSM, CCF-C), in book chapters or on arXiv. It uses self-built simulations, not standard attack-graph tooling or CybORG.

### Cited Findings
**Pattern 1: a game layer on attack graphs from an existing tool**
- Durkota, Lisý, Bošanský, Kiekintveld, "Optimal Network Security Hardening Using Attack Graph Games", IJCAI-15 main track, pp. 526–531 — [IJCAI proceedings](https://ijcai.org/proceedings/2015/80)
  - Scoping. The paper states "five main contributions: (1) a novel game-theoretic model of security hardening based on attack graphs, (2) algorithms for analyzing these games, including fast methods based on MDPs for solving the attacker's planning problem, (3) a case study…, (4) empirical evaluation of the computational scalability and limitations of the algorithms, and (5) sensitivity analysis". The attack graph is an input, not a contribution: "Attack graphs for the experiments were generated with MulVAL [Ou et al., 2005] tool, augmented with additional cost and probability information."
  - Evaluation size. Small synthetic topologies (Main-i, Local-i, Local+i), run "on one core of Intel i7 3.5GHz processor with 10GB memory limit". The baselines are the GUIDO and SPUDD planners, and "the hardest network Local+8 was solved 5x faster than using SPUDD".
  - Assumptions are stated and then stress-tested. The attacker "knows the number of deployed" honeypots but not which hosts they are. For robustness, they "perturbed the generated attack graph" to model an imprecise defender view.
  - Source: [author PDF](https://www.cs.utep.edu/kiekintveld/papers/2015/klbp_attack_graphs.pdf), extracted locally.
- The same line was published again across venues:
  - "Approximate Solutions for Attack Graph Games with Imperfect Information" (GameSec 2015), a general-sum extensive-form Stackelberg formulation with approximations — [author page](https://www.cs.utep.edu/kiekintveld/papers/2015/dlbk_approximate_attack_graphs_GameSec.htm)
  - "Case Studies of Network Defense with Attack Graph Games", IEEE Intelligent Systems 31 (2016), DOI 10.1109/MIS.2016.74 — [Crossref query](https://api.crossref.org/works?query.bibliographic=Durkota+Hardening+networks+against+strategic+attackers+using+attack+graph+games&rows=2)
  - "Hardening networks against strategic attackers using attack graph games", Computers & Security 87 (2019), DOI 10.1016/j.cose.2019.101578 — [Crossref query](https://api.crossref.org/works?query.bibliographic=Durkota+Hardening+networks+against+strategic+attackers+using+attack+graph+games&rows=2)
  - Pattern: a short AI-conference paper, then a GameSec variant and a magazine case study, then a CCF-B security journal.
- Sengupta, Chowdhary, Huang, Kambhampati, "General Sum Markov Games for Strategic Detection of Advanced Persistent Threats Using Moving Target Defense in Cloud Networks", GameSec 2019, LNCS 11836, pp. 492–512 — [dblp bibtex](https://dblp1.uni-trier.de/rec/bibtex/conf/gamesec/SenguptaCHK19)
  - The companion preprint builds the game from "knowledge in attack graphs of a cloud network", with CVSS-based utilities, and uses sub-networks from the attack graph as game states — [arXiv 1812.09660](https://arxiv.org/pdf/1812.09660v2.pdf)
  - It was preceded by the conference paper "Adaptive MTD Security using Markov Game Modeling" (Chowdhary et al.) — [arXiv 1811.00651](https://arxiv.org/pdf/1811.00651)
- Hu, Beuran, Tan, "Automated Penetration Testing Using Deep Reinforcement Learning", IEEE EuroS&P Workshops 2020, DOI 10.1109/EuroSPW51379.2020.00010 — [Crossref](https://api.crossref.org/works?query.bibliographic=Automated+penetration+testing+using+deep+reinforcement+learning+Hu+Beuran+Tan&rows=2). An agent layer on MulVAL-derived structure, published at workshop level. The use of MulVAL is from the author's prior knowledge; it was not re-read this session.

**Pattern 2: infrastructure first or separate, agents and games later**
- MulVAL was published as a tool and analyzer: "MulVAL: A Logic-based Network Security Analyzer", 14th USENIX Security Symposium (2005) — [USENIX](https://www.usenix.org/conference/14th-usenix-security-symposium/mulval-logic-based-network-security-analyzer). Graph generation followed as a separate paper, "A scalable approach to attack graph generation", ACM CCS 2006, DOI 10.1145/1180405.1180446 — [Crossref](https://api.crossref.org/works?query.bibliographic=Ou+Boyer+McQueen+A+scalable+approach+to+attack+graph+generation&rows=2). Game and agent papers by other groups (above) later used it as an input.
- CybORG was a work-in-progress gym paper at a workshop: "CybORG: A Gym for the Development of Autonomous Cyber Agents", "IJCAI-21 1st International Workshop on Adaptive Cyber Defense", featuring "a simulation and emulation environment with a common interface" — [arXiv 2108.09118](https://arxiv.org/abs/2108.09118). Agent papers came later and separately: RLC 2025, AAMAS 2025 extended abstract and others, per the earlier notes (`agent_based_works.md` Q5).
- Hammar & Stadler (KTH), with digital twin, game and learning work spread across about seven papers (all Crossref-verified):
  - CNSM 2020, "Finding Effective Security Strategies through Reinforcement Learning and Self-Play" (DOI 10.23919/CNSM50824.2020.9269092)
  - NOMS 2022, "A System for Interactive Examination of Learned Security Policies" (DOI 10.1109/NOMS54207.2022.9789707), a separate system paper
  - NOMS 2023, "Digital Twins for Security Automation" (DOI 10.1109/NOMS56928.2023.10154288), a separate infrastructure paper
  - Sources: [Crossref query](https://api.crossref.org/works?query.bibliographic=Hammar+Stadler+digital+twins+for+security+automation&rows=3)
  - IEEE TNSM 21 (2024), pp. 1158–1177, "Learning Near-Optimal Intrusion Responses Against Dynamic Attackers" — [Crossref](https://api.crossref.org/works/10.1109/TNSM.2023.3293413); [arXiv 2301.06085](https://arxiv.org/abs/2301.06085). It models an "optimal stopping game" solved by Threshold Fictitious Self-Play. It uses two systems: a simulation system that learns strategies and an emulation system that "collects statistics that drive the simulation runs and is where learned strategies are evaluated".
  - GameSec 2023, "Scalable Learning of Intrusion Responses through Recursive Decomposition", evaluated in an emulation environment — [arXiv 2309.03292](https://arxiv.org/abs/2309.03292v2)
  - IEEE TIFS 20 (2025), pp. 4055–4070, "Adaptive Security Response Strategies Through Conjectural Online Learning" (Hammar, Li, Stadler, Zhu), DOI 10.1109/TIFS.2025.3558600 — [Crossref](https://api.crossref.org/works/10.1109/TIFS.2025.3558600). It models a "partially observed, non-stationary game" in which each player holds a possibly misspecified conjecture, with a Berk–Nash-style equilibrium, evaluated on a testbed — [arXiv 2402.12499](https://arxiv.org/abs/2402.12499). This is conceptually close to a hypergame, since players hold mismatched models of the game.
- Arp et al. note the same infrastructure-first logic for ML security in general: realistic-setting evaluation is required "whenever possible", and the infrastructure that makes it possible is costly — [USENIX Sec '22](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)

**Hypergame-specific cyber precedents**
- Wan, Cho, Zhu, Anwar, Kamhoua, Singh, "Foureye: Defensive Deception Against Advanced Persistent Threats via Hypergame Theory", IEEE TNSM 19(1):112–129 (2022), DOI 10.1109/TNSM.2021.3117698 — [Crossref](https://api.crossref.org/works/10.1109/TNSM.2021.3117698)
  - It models attacker and defender as holding different beliefs about the same game, over multi-stage APTs. It is simulation-based, with metrics of mean time to security failure and IDS false-positive rate — [arXiv 2101.02863](https://arxiv.org/pdf/2101.02863v2.pdf)
  - TNSM is CCF-C (computer networks journals, C list, #3) — [CCF PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)
- Same group, "Cyber Deception for Mission Surveillance via Hypergame-Theoretic Deep Reinforcement Learning" (HT-DRL), arXiv 2603.20981, 21 Mar 2026, with no venue listed — [arXiv](https://arxiv.org/abs/2603.20981). It embeds hypergame solutions into DRL for UAV honey drones and reports "up to two times better in mission performance". It is a precedent for "hypergame + learned agent" papers, but it uses a domain-specific simulator, not attack graphs.
- Crook, PhD thesis, Swansea University (2024), "Computable Analysis and Game Theory: From Foundations to Applications" — [Cronfa record](https://cronfa.swan.ac.uk/Record/cronfa67150)
  - It converts AND/OR attack graphs into hypergames and concludes that "Hyper Nash equilibria is not an ideal solution for these games", proposing a regret-minimisation solution concept.
  - It finds the overlap between hypergames and cybersecurity "small" and "limited".
- Kulkarni & Fu's hypergames-on-graphs work is a Wiley-IEEE book chapter plus arXiv papers (see earlier notes and [arXiv 2008.03210](https://arxiv.org/abs/2008.03210v1)).

### Inferences
- No accepted paper found claims both (i) a new incremental or learned attack-graph engine and (ii) a new hypergame or agent layer as co-equal contributions. Where both pieces exist, the model side either came from an existing tool (MulVAL) or was published as its own system paper (CybORG, Hammar's NOMS digital-twin paper).
- Evaluation sizes in the game-on-attack-graph line are modest: single-core runs on synthetic MulVAL topologies, or cloud test networks. These papers were accepted at IJCAI, GameSec and C&S on the strength of the model, the algorithm and its scalability or sensitivity, not on enterprise-scale data.
- The Hammar & Stadler sequence is the closest structural template for this project: an emulation or digital-twin substrate plus a game with misspecified beliefs. It shows a two-to-three-track strategy (system papers, game and learning papers, a journal synthesis) that reached TNSM and TIFS (CCF-A).
- Hypergame cyber papers have not yet appeared at CCF-A conferences in what was found. Their homes are TNSM (C), book chapters and arXiv. A hypergame agent paper therefore has open space, but it also has no established "accepted template" at AAAI or IJCAI.

### Gaps
- Full texts of Durkota C&S 2019, Sengupta GameSec 2019 and the Hammar NOMS 2023 paper were not read, so their exact evaluation sizes (hosts, nodes) are not recorded here.
- A Durkota AAMAS 2015 extended-abstract PDF ([aamas2015 p1773](https://aamas.csc.liv.ac.uk/Proceedings/aamas2015/aamas/p1773.pdf)) appeared in search results but was not opened, so its relation to the IJCAI paper is unverified.
- The venue of the Kulkarni & Fu "Deceptive Labeling" paper (possibly IEEE Control Systems Letters) was not confirmed.
- I found no precedent that pairs CybORG/CAGE with a hypergame formulation, and none that pairs MulVAL with hypergames in an accepted paper.

## Q2. Reviewer expectations and common criticisms: game-theoretic security papers, and combined system-plus-agent papers

### Takeaway
The documented criticisms are:
1. Lab-only or simulation-only evaluation without discussing practical limits.
2. Weak or missing baselines.
3. Inappropriate threat models.
4. Game models that ignore uncertainty and assume well-specified, rational and fully informed players.
5. For hypergames specifically, no consensus solution concept (Hyper Nash is criticised) and simplified theory in practice.
6. For autonomous cyber defense, scalability (the "curse of dimensionality") and agent exploitability.

Security venues add hard process expectations that matter for a combined paper: mandatory open-science artifacts at USENIX, and interactive rebuttals with revised manuscripts at S&P. I could not pull concrete OpenReview reviews because the API returned a bot challenge, which was not circumvented. The "two half papers" criticism is therefore supported here only by inference and policy, not by a quoted review.

### Cited Findings
**General ML-for-security pitfalls (widely cited by reviewers)**
- Arp et al., "Dos and Don'ts of Machine Learning in Computer Security", USENIX Security '22, Distinguished Paper — [USENIX](https://www.usenix.org/conference/usenixsecurity22/presentation/arp); [PDF](https://www.usenix.org/system/files/sec22-arp.pdf)
  - It identifies "ten common—yet subtle—pitfalls" and checks them against 30 top-venue papers.
  - "P9 – Lab-Only Evaluation. A learning-based system is solely evaluated in a laboratory setting, without discussing its practical limitations." Present in 47% of papers.
  - "P6 – Inappropriate Baseline. The evaluation is conducted without, or with limited, baseline methods." Present in 20%.
  - "P10 – Inappropriate Threat Model." Present in 17%.
  - The surveyed authors themselves agreed that "lab-only evaluations (92 %)" occur frequently in security papers.

**Game-theoretic security**
- Collins, Xu, Brown, arXiv 2401.13815. The v2 title is "Game-Theoretic Cybersecurity: the Good, the Bad and the Ugly"; v1 was listed as "SoK: Game-Theoretic Cybersecurity: Assumptions, Models, Gaps, and Bridges".
  - It applies a framework to "80 unique technical papers" and finds that "game-theoretic approaches are scarcely utilized" in practice and that "Game Theory largely fails to incorporate notions of uncertainty critical to the application being considered".
  - It offers guidance on which forms of uncertainty matter per application.
  - No venue is listed.
  - Sources: [arXiv](https://arxiv.org/abs/2401.13815); v1 title per [bohrium listing](https://bohrium.dp.tech/paper/arxiv/2401.13815)
- Zhu, Anwar, Wan, Cho, Kamhoua, Singh, "A Survey of Defensive Deception: Approaches Using Game Theory and Machine Learning", IEEE COMST 23 (2021), pp. 2460–2493 — [arXiv 2101.10121](https://arxiv.org/abs/2101.10121v1). It criticises a prior survey whose game-theoretic analysis was "confined to theory without addressing realistic network environments". (Paraphrased from the search snippet; its own limitations section was not read.)
- Durkota et al. (IJCAI 2015) is an example of addressing likely criticisms up front. Contribution (5) is "sensitivity analysis", and the authors perturb MulVAL-generated graphs to model an imprecise defender view. They acknowledge that the attacker's best response is NP-hard and report where exact methods run out of memory ("OoM") — [PDF](https://www.cs.utep.edu/kiekintveld/papers/2015/klbp_attack_graphs.pdf)

**Hypergames specifically**
- Trencsenyi, Mensfelt, Stathis, "A Survey on Hypergame Theory: Modelling Misaligned Perceptions and Nested Beliefs for Multi-Agent Systems", arXiv 2507.19593 (v3, Jul 2026; no venue) — [arXiv](https://arxiv.org/abs/2507.19593)
  - It reviews 49 studies (cybersecurity, robotics, social simulation, communications).
  - Findings: "prevalence of hierarchical and graph-based models in deceptive reasoning" and "the simplification of extensive theoretical frameworks in practical applications".
  - Gaps: "limited adoption of HNF-based models" and "lack of formal hypergame languages".
- Crook (2024): "Hyper Nash equilibria is not an ideal solution for these games" (attack-graph hypergames); proposes regret minimisation instead — [Cronfa](https://cronfa.swan.ac.uk/Record/cronfa67150)

**Autonomous cyber defense (agent layer in a simulator)**
- Palmer, Parry, Harrold, Willis, "Deep Reinforcement Learning for Autonomous Cyber Defence: A Survey", arXiv 2310.07745 (v3, Sep 2024; no venue) — [arXiv](https://arxiv.org/abs/2310.07745)
  - It names the "curse of dimensionality" (high-dimensional state and large multi-discrete action spaces) and the need to limit agent exploitability in adversarial settings.
  - It says applying DRL to the full ACD problem "remains an open challenge".
- On simulator realism: a 2026 paper notes that early CybORG DDQN results "were limited to small networks with a single subnet and few hosts" (search snippet of [arXiv 2605.17075](https://arxiv.org/pdf/2605.17075); not opened). The CybORG authors propose simulation-to-emulation transfer as the remedy — [arXiv 2108.09118](https://arxiv.org/abs/2108.09118)

**Venue process expectations that change the cost of a combined paper**
- USENIX Security '27: "all USENIX Security '27 submissions must include an Open Science Appendix"; acceptance is conditional on public artifact availability where artifacts can be made public — [USENIX Sec '27 CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers)
- IEEE S&P 2027:
  - Interactive rebuttal: an optional HotCRP comment with "new results or material that reviewers explicitly requested" must include a revised PDF, and "there will not be additional opportunities for reviewing revisions later in the process".
  - SoK papers without new insight "may be rejected without full review".
  - Theoretical papers are "strongly encouraged" to submit proofs as artifacts.
  - Source: [S&P 2027 CFP](https://sp2027.ieee-security.org/cfpapers.html)
- AAMAS 2027 judges papers on "originality, soundness, and clarity", and out-of-scope papers may be moved to another area or desk-rejected — [AAMAS 2027 main-track call](https://warwick.ac.uk/fac/sci/dcs/aamas2027/calls/call-for-main-track/)

**Prior-publication rules relevant to splitting**
- IEEE (applies to TIFS and TDSC): "IEEE recognizes that technical research is often published first as a conference article with preliminary findings". A later journal article is allowed if it has substantially more technical content, cites the conference version and explains the differences. Work "should not be submitted to any other publication while you await a peer review decision" — [IEEE Author Center, ethical requirements](https://journals.ieeeauthorcenter.ieee.org/become-an-ieee-journal-author/publishing-ethics/ethical-requirements/)
- The "30% new material" rule is not IEEE-wide policy. ComSoc says it is "not IEEE policy, nor is it ComSoc policy", while some IEEE journals (e.g., T-BIOM) apply about 30% — [ComSoc conference vs journal](https://comsoc.org/publications/journals/ieee-tcom/information-authors/conference-vs-journal-papers); [T-BIOM author instructions](https://ieee-biometrics.org/publications/t-biom/author-instructions/)
- ACM CCS (2026 rule): "Papers rejected from the first review cycle may not be submitted again (even in revised form) to the second review cycle" — [CCS 2026 CFP](https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html)

### Inferences
- For the hypergame layer, reviewers will likely probe four points:
  1. Where the belief or perception mismatch comes from. In this project it can be made concrete: the attacker's perceived attack graph versus the defender's true or deceptive graph. This makes the incremental attack graph an essential part of the agent paper, not an add-on.
  2. Which solution concept is used and how it is computed. Hyper Nash is contested (Crook); regret minimisation and Berk–Nash or conjectural equilibria (Hammar et al., TIFS 2025) are defensible alternatives.
  3. Uncertainty modelling (Collins et al.).
  4. Scalability beyond toy graphs (Palmer et al.; Durkota's OoM tables).
- For a combined system-plus-agent paper, the predictable criticism is that the main contribution is unclear: neither half has room for full baselines (Arp P6) and both halves are lab-only (Arp P9). Security venues make this worse, because USENIX artifact rules would require releasing both the attack-graph module and the agent stack. ThreatWeaver's licence forbids derivative versions (earlier notes C7), which constrains anything built by modifying it.
- The IEEE "evolve" policy and the GameSec-to-journal precedents (Durkota: IJCAI/GameSec to C&S; Hammar: GameSec/CNSM to TNSM/TIFS) make a split route procedurally safe, provided each paper has a distinct, citable contribution and the second explicitly cites and differentiates from the first.

### Gaps
- No concrete OpenReview review text was retrieved. `api2.openreview.net/notes?forum=…` redirected to `openreview.net/challenge` (a bot check), and per the constraints this was not bypassed. Reviews of ICLR-27 cyber-agent submissions (e.g., Trident, forum 0JQgo3xnjc; and the CAGE-2 reflective-prompt paper, 05aSEN2MGz) are public and can be read manually in a browser.
- I found no published source that uses the "two half papers" or "unclear main contribution" phrasing for combined system-plus-agent security papers. That criticism is inferred here, not quoted.
- The full limitations sections of Zhu et al. (COMST 2021) and Konsta et al. ("Survey: Automatic generation of attack trees and attack graphs", C&S 137, 2024, DOI 10.1016/j.cose.2023.103602; [arXiv 2302.14479](https://arxiv.org/abs/2302.14479v3)) were not read. Whether Konsta et al. explicitly flag a lack of benchmarks is unverified.

## Q3. Venues not covered earlier: game-theoretic and agent-based security (dates, platform, CCF tier)

### Takeaway
As of 2026-11-13, almost every relevant conference deadline for the next six weeks has passed:
- S&P 2027 cycle 2 abstract registration closed Nov 10; papers are due Nov 17.
- AAMAS 2027 closed Oct 8.
- SaTML 2027 closed Sep 29.
- NDSS 2027 closed Aug 19.
- GameSec 2026 is over.

The next realistic security or agent deadlines are:
- USENIX Security '27 cycle 2: Jan 26, 2027, with mandatory registration Jan 19.
- CCS 2027 cycle A: probably mid-January 2027, but the CFP is not yet posted.
- GameSec 2027: about June 2027, by pattern only.
- AAMAS 2028: about October 2027, by pattern only.
- AAAI-28: about late July 2027, by pattern only.

On CCF 7th-edition tiers:
- Journals: TIFS and TDSC are A; TOPS and Computers & Security are B; TNSM is C; IEEE Transactions on Games is C (AI).
- Conferences: AAMAS is B (AI conference #11).
- Not listed: GameSec and SaTML.

### Cited Findings
**CCF 7th edition (2026)** — [official PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F), extracted locally.
- 网络与信息安全 journals:
  - A: "1 TDSC IEEE Transactions on Dependable and Secure Computing"; "2 TIFS IEEE Transactions on Information Forensics and Security"; 3 Journal of Cryptology
  - B: "1 TOPS ACM Transactions on Privacy and Security"; "2 Computers & Security (Elsevier)"; 3 DCC; "4 JCS Journal of Computer Security"; "5 Cybersecurity"
  - C includes JISA (#7) and SCN (#8)
- 人工智能 conferences, B: "11 AAMAS International Joint Conference on Autonomous Agents and Multi-agent Systems" (IJCAI is B #14). 人工智能 journals, B: "2 AAMAS Autonomous Agents and Multi-Agent Systems" (Springer, i.e., JAAMAS).
- Computer networks journals, C: "3 TNSM IEEE Transactions on Network and Service Management". AI journals, C: "13 TG IEEE Transactions on Games".
- GameSec / "Decision and Game Theory for Security" / "Game Theory and AI for Security": 0 matches in the PDF text (not listed). SaTML: not listed (earlier notes).
- Scope rule (earlier notes C1): CCF counts only full or regular papers and excludes "Findings", short papers and workshops. "Findings of AAMAS" papers would therefore not count.

**CORE (ICORE2026)**: AAMAS = A — [CORE portal](https://portal.core.edu.au/conf-ranks/?search=AAMAS&by=all&source=ICORE2026&sort=arank&page=1). A search for "GameSec" in ICORE2026 returned no rows (unranked or not listed).

**Venue and timeline table** (status as of 2026-11-13; AoE unless noted)

| Venue | Next / current deadline | Notification | Event | Platform | CCF (7th ed.) | Source |
|---|---|---|---|---|---|---|
| **AAMAS 2027** main track | OpenReview author registration Sep 17; abstract Oct 1; paper **Oct 8, 2026 (closed)**; rebuttal Nov 20–24, 2026 | Dec 21, 2026; camera-ready Jan 25, 2027 | May 3–7, 2027 (Hanoi, Vietnam, per search summaries and site navigation; the call page does not name the city) | OpenReview | B (conf.) | [AAMAS 2027 main call](https://warwick.ac.uk/fac/sci/dcs/aamas2027/calls/call-for-main-track/); [first CfP repost](https://groups.google.com/g/rl-list/c/SUpWRVj3J5U) |
| AAMAS 2027: Findings of AAMAS (new) | Automatic for main-track papers not selected for the Proceedings, unless authors opt out; same length and format; CC-BY | — | — | OpenReview | Outside CCF scope ("Findings" excluded) | [AAMAS 2027 main call](https://warwick.ac.uk/fac/sci/dcs/aamas2027/calls/call-for-main-track/) |
| AAMAS 2027 AAAI Fast Track | **Dec 11, 2026**. Only AAAI-27 Phase-1 rejects whose human reviewer scores are all ≥5; requires the original paper, all AAAI reviews, the revised paper and a ≤2-page response | Feb 1, 2027; camera-ready Feb 11, 2027 | May 2027 | OpenReview | B | [AAAI fast-track call](https://warwick.ac.uk/fac/sci/dcs/aamas2027/calls/call-for-aaai-fast-track/) |
| AAMAS 2027 Blue Sky Ideas | Nov 12, 2026, per search summary (**not verified** on the official page; now passed) | — | — | — | Probably outside CCF scope (not a regular paper) | [Blue Sky call](https://warwick.ac.uk/fac/sci/dcs/aamas2027/calls/call-for-blue-sky-ideas/) |
| AAMAS 2028 | **Not announced**. Pattern: early October 2027 | — | — | OpenReview likely | B | inference from AAMAS 2027 |
| **GameSec 2026** (17th, "Conference on Game Theory and AI for Security") | Submission June 12, 2026 (the site also shows June 26 without a label) | July 31, 2026 per the official site (one search summary said July 24; **conflict**); camera-ready Aug 7, 2026 | Oct 26–28, 2026, Ann Arbor, MI (past) | OpenReview; max 20 pages including references and appendices; anonymization optional; full proceedings papers for orals, others posters | Not listed | [gamesec-conf.org](https://www.gamesec-conf.org/); [DMANET CfP repost](https://dmatheorynet.blogspot.com/2026/03/dmanet-call-for-papers-17th-conference.html) |
| GameSec 2025 (for acceptance norms) | — | 35 full + 3 short papers from 51 submissions (about 75%) | Athens, Oct 13–15, 2025 | Springer LNCS 16223/16224 | Not listed | [Springer description (via Schweitzer)](https://www.schweitzer-online.de/en/ebook/Baras/Game-Theory-AI-for-Security/9783032080646/A75132613/) |
| **GameSec 2027** | **Not announced** (no information found). Pattern: about mid-June 2027 deadline, conference about Oct 2027 | — | — | — | Not listed | search: no hits |
| **IEEE S&P 2027** | Cycle 2: abstract registration **Nov 10, 2026 (passed)**; paper **Nov 17, 2026** | Early reject Jan 18; reviews Feb 11; acceptance Mar 5, 2027 | May 17–20, 2027, Montréal | HotCRP | A | [S&P 2027 CFP](https://sp2027.ieee-security.org/cfpapers.html) |
| IEEE S&P 2028 | **Not announced**. Pattern: cycle 1 about early June 2027 (the 2027 cycle 1 paper deadline was June 11, 2026) | — | — | HotCRP | A | inference |
| **USENIX Security '27** | Cycle 2: registration **Jan 19, 2027**; paper **Jan 26, 2027**; artifacts Jan 29 | Early reject Mar 9; rebuttal Apr 8–15; notification May 6, 2027 | Aug 11–13, 2027, Denver | HotCRP; mandatory Open Science Appendix | A | [USENIX Sec '27 CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers) |
| **ACM CCS 2027** | **CFP "Coming Soon"**. Pattern from CCS 2026: cycle A paper Jan 14, cycle B Apr 29 (2026); cycle-A rejects barred from cycle B | — | Oct 11–15, 2027, Atlanta | HotCRP (2025/26) | A | [CCS 2027 site](https://www.sigsac.org/ccs/CCS2027/); [CCS 2026 CFP](https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html) |
| **NDSS 2027** | Summer May 6, 2026; Fall Aug 19, 2026 (**both closed**). Fall rebuttal Nov 19–21, 2026 | Fall final notification Dec 2 (2026); major-revision resubmission Jan 5, 2027 | Mar 22–26, 2027, Seoul | HotCRP | A | [NDSS 2027 CFP](https://www.ndss-symposium.org/ndss2027/submissions/call-for-papers/); [NDSS 2027 home](https://www.ndss-symposium.org/ndss2027/) |
| NDSS 2028 | **Not announced**. Pattern: about May and about Aug 2027 | — | — | HotCRP | A | inference |
| **IEEE SaTML 2027** | Abstract Sep 22; paper Sep 29, 2026 (**closed**) | Early reject Nov 4; decision Dec 16, 2026; revision notification Feb 1, 2027 | May 3–6, 2027, Reykjavik | HotCRP; research, SoK and position papers | Not listed | [satml.org](https://satml.org/) |
| **AAAI-28** | **No information found**. AAAI-27 pattern: abstract Jul 21, full paper Jul 28, 2026, so expect about late July 2027 | AAAI-27 final notification Nov 30, 2026 (pattern) | about Feb 2028 | OpenReview (AAAI-25 to -27) | A | [AAAI-27 page](https://aaai.org/conference/aaai/aaai-27/); search found nothing for AAAI-28 |
| IEEE TIFS / IEEE TDSC | Rolling | Review time: **not found** | — | ScholarOne (IEEE) | A / A | CCF PDF |
| ACM TOPS / Computers & Security | Rolling | Review time: **not found** (Elsevier insights page returned 403) | — | — | B / B | CCF PDF |
| IEEE TNSM (hypergame precedent venue) | Rolling | — | — | — | C | CCF PDF |
| JAAMAS (Springer) | Rolling | — | — | — | B (AI journal) | CCF PDF |

### Inferences
- **For a CCF-oriented career**, TIFS and TDSC (A) are the only CCF-A homes found that routinely publish game-theoretic intrusion-response work; Hammar et al. reached TIFS 2025. AAMAS is only B, and GameSec is unlisted. GameSec is still valuable for feedback and community, given its roughly 75% acceptance in 2025 and LNCS proceedings, but it is a prior archival publication that a later TIFS or TDSC paper must substantially extend.
- **Near-term options for the agent or hypergame paper** (Nov 2026 to Jan 2027): USENIX Security '27 cycle 2 (Jan 26; heavy artifact burden), CCS 2027 cycle A (expected mid-January; unconfirmed), IJCAI 2027 (Jan 11; CCF-B; earlier notes) and ICML 2027 (late January; earlier notes).
- **Mid-2027 options**: GameSec 2027 (about June, unconfirmed), S&P 2028 cycle 1 (about June, unconfirmed), AAAI-28 (about late July, unconfirmed) and AAMAS 2028 (about October, unconfirmed).
- AAMAS 2027's new "Findings" track gives a fallback for borderline papers, but those papers do not count under the CCF scope rule.

### Gaps
- Official review times for TIFS, TDSC, TOPS and C&S were not obtained. IEEE pages do not expose them in search results, and Elsevier's insights page was blocked with a 403. Third-party aggregators (e.g., journalmetrics.org) exist but were not used.
- No GameSec 2027 page or CFP exists yet. GameSec's CORE status beyond "no ICORE2026 row" was not checked in older CORE rounds.
- The AAMAS 2027 page limit was not retrieved: the submission-instructions URL guessed this session returned a 404.
- The AAMAS 2027 venue city (Hanoi) is from search summaries and site navigation, not from the main-call text.
- The CCS 2027 and AAAI-28 deadlines are unannounced; all "pattern" dates above are estimates.

## Q4. Comparing the options, with the minimal convincing evaluation for each: (A) one combined paper, (B) two papers (P1 the attack-graph module or benchmark, P2 the hypergame agents built on it), (C) agent/hypergame paper first on an exact incremental engine, with learning added later

### Takeaway
On the evidence, **B or C is better supported than A.**
- Accepted precedents either take the attack graph as a given input (Durkota, Sengupta) or publish the substrate separately (MulVAL, CybORG, Hammar).
- Reviewer pitfalls (lab-only evaluation, weak baselines, unmodelled uncertainty, contested hypergame solution concepts) each need page space that a combined paper cannot give both halves.

**C is the fastest route to an agent-layer paper**, and it follows the Durkota and Sengupta pattern. Its weakness is that an exact incremental MulVAL engine is not novel by itself (Saha, CCS 2008; ThreatWeaver), so in C the attack graph must be framed as infrastructure, and the novelty must sit in the hypergame model and the experiments.

**B maximises total output and fits the Hammar & Stadler template.** It requires P1 to stand alone, judged on fidelity, latency and incremental-update quality against MulVAL and ThreatWeaver, and P2 to cite P1 and add a distinct contribution.

**A is defensible only if the scientific claim is inherently joint.** An example claim: "attack-graph staleness or incremental updates change equilibrium behaviour, and learned approximation errors propagate into the hypergame in quantifiable ways". With that claim, ablations across the interface become the main contribution.

### Cited Findings
- Precedents for C, where the attack graph is an input and the game is the contribution:
  - Durkota IJCAI 2015: MulVAL-generated graphs on small synthetic networks, with contributions limited to the model, algorithms, case study, scalability and sensitivity — [PDF](https://www.cs.utep.edu/kiekintveld/papers/2015/klbp_attack_graphs.pdf)
  - Sengupta et al. GameSec 2019: Markov game states derived from a cloud attack graph — [arXiv 1812.09660](https://arxiv.org/pdf/1812.09660v2.pdf)
- Precedents for B, where the substrate is a separate paper:
  - MulVAL (USENIX Sec 2005), then CCS 2006 — [USENIX](https://www.usenix.org/conference/14th-usenix-security-symposium/mulval-logic-based-network-security-analyzer); [Crossref](https://api.crossref.org/works?query.bibliographic=Ou+Boyer+McQueen+A+scalable+approach+to+attack+graph+generation&rows=2)
  - CybORG workshop paper, then agent papers — [arXiv 2108.09118](https://arxiv.org/abs/2108.09118)
  - Hammar & Stadler: NOMS digital-twin and system papers, alongside TNSM, GameSec and TIFS game and learning papers — [Crossref TIFS](https://api.crossref.org/works/10.1109/TIFS.2025.3558600); [Crossref NOMS](https://api.crossref.org/works?query.bibliographic=Hammar+Stadler+digital+twins+for+security+automation&rows=3)
- Reviewer pressure points that every option must cover:
  - Arp P9 (lab-only, 47%), P6 (baselines, 20%), P10 (threat model, 17%) — [PDF](https://www.usenix.org/system/files/sec22-arp.pdf)
  - Uncertainty (Collins et al.) — [arXiv 2401.13815](https://arxiv.org/abs/2401.13815)
  - Hypergame solution-concept dispute (Crook) — [Cronfa](https://cronfa.swan.ac.uk/Record/cronfa67150)
  - Dimensionality and exploitability (Palmer et al.) — [arXiv 2310.07745](https://arxiv.org/abs/2310.07745)
- Process constraints:
  - USENIX Open Science Appendix and artifact-conditional acceptance — [USENIX Sec '27 CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers)
  - The IEEE conference-to-journal "evolve" rule — [IEEE Author Center](https://journals.ieeeauthorcenter.ieee.org/become-an-ieee-journal-author/publishing-ethics/ethical-requirements/)
  - CCS cycle-A-reject ban — [CCS 2026 CFP](https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html)
- A hypergame-plus-learning precedent exists only on arXiv (HT-DRL, 2026) and at TNSM (Foureye). There is no CCF-A conference precedent — [arXiv 2603.20981](https://arxiv.org/abs/2603.20981); [Crossref Foureye](https://api.crossref.org/works/10.1109/TNSM.2021.3117698)

### Inferences
**Option A: one combined paper (incremental attack graph plus hypergame agents)**
- Pros:
  - One story with a single artifact.
  - The genuinely joint claim may be novel: the attacker's perceived attack graph versus the defender's true or deceptive graph, updated incrementally per time window, defines the hypergame's perception layer.
  - Fits AAAI, IJCAI or AAMAS-style "AI for security" framing.
- Cons:
  - Page limits split the evaluation between two halves.
  - High risk of an "unclear main contribution" verdict.
  - At USENIX, CCS or S&P, both halves must be released as artifacts, and the ThreatWeaver licence blocks derivative releases.
  - A rejection costs both contributions at once.
- Minimal convincing evaluation:
  1. Attack-graph fidelity versus MulVAL or ThreatWeaver ground truth (derived-fact precision and recall), plus incremental-update latency versus full recomputation.
  2. Agent outcomes in CybORG CAGE-2 (attacker success, defender cost, time-to-compromise) versus non-hypergame baselines: a Nash or Stackelberg solver on the same graph, a standard RL agent, and CAGE-2 reference agents.
  3. Interface ablations, which carry the joint claim: no attack-graph context, a stale graph, an exact incremental graph, and a learned incremental graph, with the propagation of learned-graph error into utility.
  4. Sensitivity to perception mismatch and to scale (number of hosts).

**Option B: two papers**
- Pros:
  - Each paper has one clear contribution.
  - P1 can target ML venues (ICML, KDD, NeurIPS E&D; see earlier notes) or security venues, while P2 targets AAMAS, GameSec, AAAI or TIFS.
  - Total output roughly doubles.
  - It matches the Hammar & Stadler and CybORG sequences.
- Cons:
  - P2 depends on P1. Cite the P1 arXiv preprint and ship code, but expect reviewers to ask "is P1 accepted or reproducible?".
  - Risk of salami-slicing perceptions if P2's novelty is thin.
  - Two review cycles.
- Minimal evaluation for P1: fidelity and latency across AIT-LDS, LANL and CybORG time windows; baselines MulVAL full recompute, ThreatWeaver, and Saha-style exact incremental evaluation where reproducible; scaling curves; and error analysis on rule types.
- Minimal evaluation for P2: a hypergame model whose perception layer is grounded in the P1 graphs; a stated solution concept (Hyper Nash, plus a regret-minimisation or conjectural variant given Crook's and Hammar's critiques); CybORG CAGE-2 with baselines and ablations on perception mismatch; and exploitability or robustness tests (Palmer).

**Option C: agent/hypergame paper first, on an exact incremental engine**
- Pros:
  - Fastest route, with no learned-graph risk.
  - Mirrors the Durkota and Sengupta precedents, where the attack graph is a tool input.
  - The agent paper's claims do not depend on learned-model accuracy.
  - The learned module can later be a stand-alone ML paper whose downstream evaluation reuses the agent pipeline. This answers the "so what?" question for learned attack graphs.
- Cons:
  - The exact incremental engine is not itself publishable novelty (Saha, CCS 2008; ThreatWeaver; Sci. Rep. 2026, per earlier notes).
  - If the engine is built on ThreatWeaver, its licence restricts modification, so a clean-room or MulVAL/XSB-based engine is needed.
  - The later learned-graph paper must beat the exact engine on something real, such as latency at scale or robustness to missing or noisy facts. Otherwise reviewers will ask why learning is needed.
- Minimal evaluation: the same as P2 in option B, plus a brief engine-correctness check against MulVAL output, which demonstrates soundness rather than claiming a contribution.

**Venue mapping (inference)**
- The agent or hypergame paper (P2, or C):
  - CCF-A: TIFS/TDSC (journal; Hammar precedent), USENIX Sec '27 cycle 2 (Jan 26, 2027), CCS 2027 (expected mid-January 2027), AAAI-28 (expected late July 2027).
  - CCF-B: AAMAS 2028 (expected October 2027), IJCAI 2027 (Jan 11, 2027).
  - Feedback venue: GameSec 2027 (expected about June 2027; unlisted in CCF; archival LNCS).
- The attack-graph module (P1): the ML and data venues in the earlier notes (ICML 2027, KDD 2027 Cycle 2, NeurIPS 2027 E&D), or security venues (USENIX, CCS, NDSS, ACSAC), or C&S, TOPS or TDSC as journals.
- Rough calendar sketch:
  - Option C: agent paper to USENIX Sec '27 cycle 2 or CCS '27 cycle A (Jan 2027) or IJCAI 2027; learned-graph paper to NeurIPS 2027 or KDD 2027 Cycle 2.
  - Option B: P1 to ICML 2027 or KDD Cycle 2 (Jan–Feb 2027); P2 to GameSec 2027 or AAAI-28 (Jun–Jul 2027); journal synthesis to TIFS or TDSC.

### Gaps
- No empirical data was found on acceptance rates of combined versus split papers in this area. The comparison rests on precedent structure and documented reviewer pitfalls.
- Page limits for AAMAS 2027, USENIX, CCS and S&P were not re-verified this session, so the page-budget argument is qualitative.
- Whether a P1 arXiv preprint is acceptable support for a P2 submission depends on each venue's anonymity policy. For double-blind venues, citing your own preprint in the third person is usual but was not checked per venue.
