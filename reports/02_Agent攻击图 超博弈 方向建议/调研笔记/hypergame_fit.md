# Hypergame theory in cybersecurity, and whether "an attack graph that gives an attacker agent global context" fits it

Method note. Search date: 2026-11-13.
- I built a literature map from an OpenAlex title search for "hypergame|hypergames" (2008 onward, 93 records) — [query](https://api.openalex.org/works?filter=title.search:hypergame%7Chypergames,from_publication_date:2008-01-01&per-page=200).
- I added targeted OpenAlex DOI and title lookups to get venue, volume and abstract.
- Key texts I read in full or in part: the arXiv full text of Kulkarni & Fu's chapter (2008.03210), the Foureye arXiv text (2101.02863), Crook's 2024 PhD thesis (Swansea), the CybORG++ paper (2410.16324), the 2025–2026 hypergame survey (arXiv 2507.19593) and Trencsenyi's arXiv 2512.11942.
- dblp returned a bot-check page, so I did not use it and did not try to get around it.
- "Verified" below means a DOI or publisher record resolved, through OpenAlex metadata or the publisher or arXiv page, to the stated venue. I did not open IEEE Xplore or Springer landing pages directly, because Springer redirected to a login page. Items whose venue I could not confirm are marked **unverified**.
- This note does not repeat the hypergame section of `agent_based_works.md`.

## Q1. Core theory: what is each player's "perceived game", and what role do misperception and information asymmetry play?

### Takeaway
A hypergame is a "game of perceived games". Each player i solves its own subjective game G_i (perceived players, actions or rules, and preferences or payoffs). The level of the hypergame records who is aware of the mismatch. The shared core across Bennett, Wang–Hipel–Fraser, Vane, Sasaki–Kijima, Gharesifard–Cortés and Kulkarni–Fu is that at least one player is wrong, or unaware, about some component of the game. Deception is then the better-informed player's deliberate shaping of that wrong component. A hypergame with no mismatch ("level 0") is just an ordinary game.

### Cited Findings
- **Origin.** P. G. Bennett, "Toward a theory of hypergames," *Omega* 5(6), 1977 — [DOI](https://doi.org/10.1016/0305-0483(77)90056-1). Wang, Hipel & Fraser, "Solution concepts in hypergames," *Applied Mathematics and Computation*, 1989 — [DOI](https://doi.org/10.1016/0096-3003(89)90102-1). Kulkarni & Fu also cite Bennett 1980 and Vane 2000 for the definition — [arXiv 2008.03210](https://arxiv.org/abs/2008.03210).
- **Perceived game and levels (survey formalism).** Each agent i holds a subjective game G_i = (N_i, A_i, R_i), meaning its perceived players, actions and preference relations — [Trencsenyi, Mensfelt, Stathis survey, arXiv 2507.19593](https://arxiv.org/html/2507.19593).
  - Level 0 is equivalent to a standard game with no misaligned perceptions.
  - Level 1: each player plays its own G_i and does not know that perceptions differ.
  - Level 2: at least one player models the others' perceived games, G_ij.
  - Level 3: G_ijk, a model of what j thinks k perceives. The survey stops at level 3, citing evidence that human reasoning rarely goes deeper.
- **Levels on graphs (Kulkarni & Fu).** They define a level-1 hypergame as ⟨G1, G2⟩. A level-2 hypergame is ⟨HG1, G2⟩: P1 (the defender) knows P2's game G2, while P2 (the attacker) still plays G2 and does not know it may be misperceiving. In general a level-m hypergame is ⟨HG1^(m−1), HG2^n⟩ with n < m — [arXiv 2008.03210 (chapter text)](https://arxiv.org/pdf/2008.03210).
- **Hyper Nash equilibrium (HNE).** The survey credits Wang et al. (1988): a profile is an HNE if it is a Nash equilibrium in each relevant subjective game (G_i at level 1, G_ij at level 2) — [survey](https://arxiv.org/html/2507.19593). Trencsenyi separates two versions — [arXiv 2512.11942](https://arxiv.org/html/2512.11942):
  - Strong HNE: the profile is a Nash equilibrium in every subjective game.
  - Weak HNE: each player's choice belongs to a Nash equilibrium of its own subjective game.
- **Hypergames vs. Bayesian games.** Sasaki & Kijima, *J. Syst. Sci. Complex.* 25(4):720–735, 2012 — [DOI](https://doi.org/10.1007/s11424-012-1074-5).
  - A zbMATH-derived review states their main result: hypergames can be represented as Bayesian games. Hyper-Nash equilibria then correspond to Bayesian Nash equilibria with subjective priors, and best-response equilibria to those with objective priors — [MaRDI/zbMATH record](https://portal.mardi4nfdi.de/wiki/Publication:2439876).
  - The 2016 follow-up extends the comparison to hierarchical perceptions — [DOI](https://doi.org/10.1007/s11424-015-3288-9).
  - Sasaki's later "Subjective Rationalizability in Hypergames" appeared in *Advances in Decision Sciences*, 2014 — [DOI](https://doi.org/10.1155/2014/263615).
- **Hypergame normal form (HNF, Vane) and hypergame expected utility (HEU).** As the survey summarizes it — [survey](https://arxiv.org/html/2507.19593):
  - HNF is a single player's view of the opponent's reasoning. It contains the full game, the column player's mixed strategies per believed subgame (C0 = the Nash mixed strategy, C1..k = belief-induced subgames, CΣ = a weighted summary), a belief context over those subgames, and the row player's mixed strategies.
  - HEU(hs, g) = (1−g)·EU(hs, CΣ) + g·EU(hs, G), where g is the "fear of being outguessed".
  - Vane & Lehner published "Using Hypergames to Increase Planned Payoff and Reduce Risk" in *Autonomous Agents and Multi-Agent Systems* (JAAMAS), 2002 — [DOI](https://doi.org/10.1023/a:1015560508288).
- **Gharesifard & Cortés: perception dynamics and stealthy deception.**
  - Their *IEEE TAC* 57(7):1627–1640 paper (online 2011) studies how players' possibly inconsistent perceptions of others' preferences change as they observe actions. It introduces "swap learning", "modified swap learning" and the H-digraph — [DOI](https://doi.org/10.1109/tac.2011.2180113).
  - Their *IEEE TSMC: Systems* 44(6):785–795 (2014) paper takes a deceiver with an informational advantage over a "mark". Deception means making the mark believe an action has lost its advantage. For non-stealthy deception (the deceiver does not mind revealing information) it gives a necessary condition and a sufficient condition. For stealthy deception (the deceiver uses only actions that do not contradict the mark's belief) it fully characterizes when deception is possible and designs a strategy — [DOI](https://doi.org/10.1109/tsmc.2013.2277695).
  - The CDC 2011 conference version is "Stealthy strategies for deception in hypergames with asymmetric information" — [DOI](https://doi.org/10.1109/cdc.2011.6160979).
- **Kulkarni & Fu: hypergames on graphs, with misperception of the labeling function.**
  - Both players share the same arena (states S, actions A, transitions T, atomic propositions AP). They differ only in the labeling function: the defender's L1 equals the ground truth L and marks a honeypot host as a decoy, while the attacker's L2 marks it as a regular host. A path the defender scores as a security success can therefore look like an attack success to the attacker.
  - "One-sided misperception" means L1 = L, so the defender's view is the true game.
  - The solution is computed in two steps. First, remove from the arena the actions the attacker perceives as irrational. Second, solve the level-2 hypergame for deceptive sure, almost-sure or positive winning, under the stealthiness constraint that the defender never contradicts the attacker's perception — [arXiv 2008.03210](https://arxiv.org/pdf/2008.03210).
- **Kulkarni & Fu: other kinds of misperception.**
  - Action misperception (IJCAI 2020, pp. 217–223): P2 starts with an incomplete model of P1's action set and updates it when P1 uses an action P2 did not know about. This is a dynamic hypergame solved with a fixed-point algorithm for the deceptive almost-sure winning region. The deceptive strategy is at least as powerful as the non-deceptive one — [DOI](https://doi.org/10.24963/ijcai.2020/31).
  - Misperception of the task specification (*IEEE T-ASE* 20(1):334–345): the adversary does not know the agent's temporal-logic objective and infers it from observations. The authors show a subjectively rationalizable strategy is deceptive — [DOI](https://doi.org/10.1109/tase.2022.3150167).
  - Payoff (labeling) misperception (*IEEE Control Systems Letters* 5(3):977–982): "Deceptive Labeling: Hypergames on Graphs for Stealthy Deception" — [DOI](https://doi.org/10.1109/lcsys.2020.3008078).
- **Kulkarni & Fu's critique of plain attack graphs.** Attack graphs and attack trees implicitly assume both sides know the game. Cyber deception deliberately breaks that assumption — [arXiv 2008.03210](https://arxiv.org/pdf/2008.03210).

### Inferences
- A perceived game can differ along five axes: (i) the player set, (ii) action sets, (iii) transitions or rules, which for an attack graph means topology, exploit preconditions and edges, (iv) labels or payoffs, such as which node is a decoy or which asset matters, and (v) the opponent's objective or type. Kulkarni & Fu's work shows that misperception in any single axis is enough for a non-trivial hypergame. In particular, the attacker can know the full graph topology and still be in a hypergame through labels alone.
- Sasaki & Kijima's result means a hypergame claim must say what it adds over a Bayesian game or POSG with non-common priors. The defensible answer in the cyber literature is unawareness or "structural uncertainty": the attacker does not include decoys, hidden defender actions, or the defender's true objective in its hypothesis space. Wan et al. argue this structural uncertainty is not handled naturally by standard game theory — [Wan et al., TNSM 2023](https://doi.org/10.1109/tnsm.2023.3240366). If the attacker agent instead holds a known probability that a node is a decoy, the attacker side is closer to a Bayesian game. The defender side can still be a level-2 hypergame.

### Gaps
- I could not open Bennett 1980 (*Futures*), Vane's 2000 dissertation, or the full text of Sasaki & Kijima 2012 (Springer redirected to login). Their HNF and HNE details come from the survey and a review record, not from the primary texts.
- The original definition of "stable hyper Nash equilibrium" (Sasaki & Kijima, ISSS 2008) was only seen in search snippets.

## Q2. Cyber applications of hypergame theory: verified literature map (venue, status, links)

### Takeaway
Cyber hypergame work clusters into four groups:
- **Control and formal methods:** Gharesifard–Cortés; Kulkarni, Fu and colleagues, published in IEEE TAC, TSMC, L-CSS, T-ASE, Automatica, CDC, IJCAI and GameSec.
- **HNF/HEU-style defensive deception:** Cho, Wan, Zhu, Anwar, Kamhoua, Singh, published in IEEE TNSM, Globecom and TDSC.
- **Cyber-physical security:** Bakker et al., published in ACM TCPS and L-CSS.
- **Earlier work:** House & Cybenko (SPIE 2010), Ferguson-Walter et al. (HotSoS 2019), Gutierrez et al. (CERIAS 2015; IFIP 2018).

2024–2026 work increasingly pairs hypergames with deep RL (TDSC 2026, IEEE TSC 2025, Sensors 2026, NCA 2026). I found no hypergame paper accepted at NeurIPS, ICML or ICLR. At AI venues, the cyber-relevant hypergame paper is IJCAI 2020 (Kulkarni & Fu). AAMAS-related items are a 2002 JAAMAS journal paper and a 2025 MABS workshop paper that is not about cyber.

### Cited Findings
**Theory-adjacent cyber and control works (formal methods, deception on graphs)**

| Work | Venue / status | Link |
|---|---|---|
| Gharesifard & Cortés, "Evolution of Players' Misperceptions in Hypergames Under Perfect Observations" | IEEE TAC 57(7), 2012 (online 2011), published | [DOI](https://doi.org/10.1109/tac.2011.2180113) |
| Gharesifard & Cortés, "Stealthy Deception in Hypergames Under Informational Asymmetry" | IEEE TSMC: Systems 44(6), 2014, published | [DOI](https://doi.org/10.1109/tsmc.2013.2277695) |
| Kulkarni & Fu, "Opportunistic Synthesis in Reactive Games under Information Asymmetry" | IEEE CDC 2019, published | [DOI](https://doi.org/10.1109/cdc40024.2019.9029851) |
| Kulkarni & Fu, "Synthesis of Deceptive Strategies in Reachability Games with Action Misperception" | IJCAI 2020, pp. 217–223, published | [DOI](https://doi.org/10.24963/ijcai.2020/31) |
| Kulkarni, Luo, Leslie, Kamhoua, Fu, "Deceptive Labeling: Hypergames on Graphs for Stealthy Deception" | IEEE L-CSS 5(3), published | [DOI](https://doi.org/10.1109/lcsys.2020.3008078) |
| Kulkarni, Fu, Luo, Kamhoua, Leslie, "Decoy Allocation Games on Graphs with Temporal Logic Objectives" | GameSec 2020 (LNCS), published | [DOI](https://doi.org/10.1007/978-3-030-64793-3_9) |
| Kulkarni & Fu, "A Theory of Hypergames on Graphs for Synthesizing Dynamic Cyber Defense with Deception" | Book chapter in *Game Theory and Machine Learning for Cyber Security* (Wiley-IEEE Press, 2021), published | [DOI](https://doi.org/10.1002/9781119723950.ch6), [arXiv](https://arxiv.org/abs/2008.03210) |
| Li, Ma, Kulkarni, Fu, "Dynamic Hypergames for Synthesis of Deceptive Strategies With Temporal Logic Objectives" | IEEE T-ASE 20(1), published | [DOI](https://doi.org/10.1109/tase.2022.3150167) |
| Ma, Han, Kamhoua, Fu, "Optimal Resource Allocation for Proactive Defense with Deception in Probabilistic Attack Graphs" | GameSec 2023 (LNCS), published | [DOI](https://doi.org/10.1007/978-3-031-50670-3_11) |
| Kulkarni, Cohen, Kamhoua, Fu, "Integrated Resource Allocation and Strategy Synthesis in Safety Games on Graphs with Deception" | arXiv 2407.14436 (v1 Jul 2024), no venue listed, **unverified** | [arXiv](https://arxiv.org/abs/2407.14436) |
| Udupa, Anwar, Kamhoua, Fu, "Reactive synthesis of sensor revealing strategies in hypergames on graphs" | Automatica vol. 190, art. 113064 (2026), published per DOI record (arXiv 2412.01975) | [DOI](https://doi.org/10.1016/j.automatica.2026.113064) |

- What the less-described entries above do:
  - Decoy placement maximizes the defender's deceptive winning region. The objective is monotone, which justifies a greedy algorithm with a (1−1/e) guarantee in the sub- or super-modular cases. It uses traps (dangerous states that look normal) and fake targets — [arXiv 2407.14436](https://arxiv.org/abs/2407.14436).

**HNF/HEU defensive deception (Cho, Wan, Singh, Kamhoua group)**

| Work | Venue / status | Link |
|---|---|---|
| Cho, Zhu, Singh, "Modeling and Analysis of Deception Games Based on Hypergame Theory" | Book chapter in *Autonomous Cyber Deception* (Springer 2019), pp. 49–74 | [DOI](https://doi.org/10.1007/978-3-030-02110-8_4) |
| Zhu, Anwar, Wan, Cho, Kamhoua, Singh, "A Survey of Defensive Deception: Approaches Using Game Theory and Machine Learning" | IEEE Communications Surveys & Tutorials, 2021 | [DOI](https://doi.org/10.1109/comst.2021.3102874) |
| Wan, Cho, Zhu, Anwar, Kamhoua, Singh, "Foureye: Defensive Deception Against Advanced Persistent Threats via Hypergame Theory" | IEEE TNSM vol. 19 (2022), pp. 112–129 (online 2021), published | [DOI](https://doi.org/10.1109/tnsm.2021.3117698), [arXiv](https://arxiv.org/abs/2101.02863) |
| Anwar, Zhu, Wan, Cho, Kamhoua, Singh, "Honeypot-Based Cyber Deception Against Malicious Reconnaissance via Hypergame Theory" | IEEE Globecom 2022, pp. 3393–3398 | [DOI](https://doi.org/10.1109/globecom48099.2022.10000813) |
| Wan et al., "Resisting Multiple Advanced Persistent Threats via Hypergame-Theoretic Defensive Deception" | IEEE TNSM 20(3):3816–3830 (2023) | [DOI](https://doi.org/10.1109/tnsm.2023.3240366) |
| Wan et al., "Cyber Deception for Mission Surveillance via Hypergame-Theoretic Deep Reinforcement Learning" (HT-DRL) | IEEE TDSC 2026 (DOI record exists; whether it is early access or in an issue was not checked), arXiv 2603.20981 | [DOI](https://doi.org/10.1109/tdsc.2026.3699507), [arXiv](https://arxiv.org/abs/2603.20981) |

- What the entries above do:
  - Foureye builds HNF subgames tied to cyber-kill-chain stages and chooses strategies by HEU.
    - Perceived uncertainty falls with monitoring time and rises with deception. For the attacker, g_A = 1 − exp(−λ·d_f/T_A).
    - The attacker knows only its adjacent nodes and builds its attack path incrementally, while the SDN-side defender has the global topology view.
    - It has no explicit attack graph and no RL; simulation is on a 500-node Erdős–Rényi network with 75 honeypots.
    - The arXiv text is internally inconsistent about whether deception raises or lowers uncertainty — [ar5iv 2101.02863](https://ar5iv.labs.arxiv.org/html/2101.02863).
  - Wan et al. 2023 is a repeated hypergame with several APT attackers, combining hypergame-based strategy selection with ML for adaptive defense — [DOI](https://doi.org/10.1109/tnsm.2023.3240366).
  - HT-DRL derives HEUs for both players and uses the defender's HEU as a filter layer that shapes the DRL policy logits, aimed at cold-start and non-stationarity. The setting is honey drones against DoS on UAV missions — [arXiv 2603.20981](https://arxiv.org/abs/2603.20981).

**Earlier and other cyber hypergame works**

| Work | Venue / status | Link |
|---|---|---|
| House & Cybenko, "Hypergame theory applied to cyber attack and defense" | Proc. SPIE 7666, 766604 (2010) | [DOI](https://doi.org/10.1117/12.852338) |
| Ferguson-Walter, Fugate, Mauger, Major, "Game theory for adaptive defensive cyber deception" | ACM HotSoS 2019, pp. 1–8 | [DOI](https://doi.org/10.1145/3314058.3314063) |
| Gutierrez, Almeshekah, Avery, Bagchi, Spafford, "Modeling deception in information security as a hypergame: a primer" | CERIAS Annual Information Security Symposium 2015 (non-archival symposium) | [OpenAlex query](https://api.openalex.org/works?filter=title.search:hypergame%7Chypergames,from_publication_date:2008-01-01&per-page=200) |
| Gutierrez, Almeshekah, Bagchi, Spafford, "A Hypergame Analysis for ErsatzPasswords" | IFIP SEC 2018 (IFIP AICT), published | [DOI](https://doi.org/10.1007/978-3-319-99828-2_4) |
| Kovach, Gibson, Lamont, "Hypergame Theory: A Model for Conflict, Misperception, and Deception" (survey) | *Game Theory* (Hindawi), 2015 | [DOI](https://doi.org/10.1155/2015/570639) |
| Bakker, Bhattacharya, Chatterjee, Vrabie, "Learning and Information Manipulation: Repeated Hypergames for Cyber-Physical Security" | IEEE L-CSS 2019 | [DOI](https://doi.org/10.1109/lcsys.2019.2925681) |
| Bakker et al., "Hypergames and Cyber-Physical Security for Control Systems" | ACM TCPS 4(4), 2020 | [DOI](https://doi.org/10.1145/3384676) |
| Bakker et al., "Metagames and Hypergames for Deception-Robust Control" | ACM TCPS 2021 | [DOI](https://doi.org/10.1145/3439430) |
| Xi & Kamhoua, "A Hypergame-Based Defense Strategy Toward Cyber Deception in Internet of Battlefield Things (IoBT)" | Wiley book chapter, 2020 | [DOI](https://doi.org/10.1002/9781119593386.ch3) |
| Cheng, Chen, Hong, "Single-Leader-Multiple-Followers Stackelberg Security Game With Hypergame Framework" | IEEE TIFS 17:954–969 (2022) | [DOI](https://doi.org/10.1109/tifs.2022.3155294) |
| Thukkaraju et al., "Interdependent Mission Impact Assessment of an IoT System with Hypergame-Theoretic Attack-Defense Behavior Modeling" | IEEE MASCOTS 2023 | [DOI](https://doi.org/10.1109/mascots59514.2023.10387597) |
| Fedorchenko, Kotenko et al., "Application of the Hypergame Theory to Security Analysis and Decision Support for Security Incident Response" | IEEE SCM 2024, pp. 254–257 (short paper) | [DOI](https://doi.org/10.1109/scm62608.2024.10554173) |
| Zhang, Cheng, Chen, Johansson, "Bayesian hypergame approach to equilibrium stability and robustness in moving target defense" | IEEE CDC 2024, pp. 3948–3953 | [DOI](https://doi.org/10.1109/cdc56724.2024.10885834) |
| Shen et al., "Integrating Deep Spiking Q-Network Into Hypergame-Theoretic Deceptive Defense for Mitigating Malware Propagation in Edge Intelligence-Enabled IoT Systems" | IEEE TSC 18(3):1487–1499 (2025) | [DOI](https://doi.org/10.1109/tsc.2025.3562355) |
| Beltran Lopez, Maddaloni, Vasilomanolakis, Gil Pérez, Nespoli, "Dynamic Bayesian Hypergames for Sustained Cyber-Engagement: Modeling Deception to Maximize Adversary Dwell Time" | IEEE TDSC 2026 (DOI record) | [DOI](https://doi.org/10.1109/tdsc.2026.3751182) |
| Wushishi, "Defending against multiple IIoT attackers using hybrid hypergame-reinforcement learning with ML-enhanced beliefs" | Neural Computing and Applications 38(12), 2026 | [DOI](https://doi.org/10.1007/s00521-026-12220-x) |
| Zhao et al., "Alert-Driven Active Defense for IoT-Enabled CBTC Systems Using Bayesian Hypergame Modeling and Hierarchical Reinforcement Learning" | Sensors 26(14):4475, 2026 | [DOI](https://doi.org/10.3390/s26144475) |
| Crook, *Computable Analysis and Game Theory: From Foundations to Applications* (PhD thesis, ch. 8.1 "Hypergames and Attack Graphs") | Swansea University PhD thesis, 2024 (not peer-reviewed as a paper) | [Cronfa record](https://cronfa.swan.ac.uk/Record/cronfa67150) |
| Trencsenyi, Mensfelt, Stathis, "A Survey on Hypergame Theory: Modelling Misaligned Perceptions and Nested Beliefs for Multi-Agent Systems" | arXiv 2507.19593 (v3 Jul 2026), no venue listed, **unverified** | [arXiv](https://arxiv.org/abs/2507.19593) |

- What the less-described entries above do:
  - House & Cybenko treats different expertise, rule understanding and misperceptions as subgames with probabilities of being "in play". It learns those probabilities with HMM and maximum-entropy methods, and handles an opponent who knows it is being studied and plays to spoil the learning — [DOI](https://doi.org/10.1117/12.852338).
  - Foureye's related-work section describes Ferguson-Walter et al. 2019 as studying hypergame-based decoy placement with a game tree and optimal attacker and defender moves in an adaptive game — [Foureye arXiv v2](https://arxiv.org/pdf/2101.02863v2). This is a secondary description. The HotSoS abstract on OpenAlex is only an introductory paragraph.
  - Cheng et al. use HNE to analyze strategic and cognitive stability under misperception and deception — [DOI](https://doi.org/10.1109/tifs.2022.3155294).
  - Fedorchenko and Kotenko use an attack graph to define the attacker's possible strategies, and an asset-dependency graph to define the gain from each strategy — [DOI](https://doi.org/10.1109/scm62608.2024.10554173).
  - Beltran Lopez et al. propose a "Dynamic Bayesian Signaling Hypergame". Defender actions follow MITRE Engage, the attacker updates beliefs from noisy indicators such as latency and jitter, and the model is checked with Gambit, Monte Carlo runs and a containerized testbed — [DOI](https://doi.org/10.1109/tdsc.2026.3751182).
  - Zhao et al. use Bayesian belief updating, hypergame cognitive-bias modeling and hierarchical RL — [DOI](https://doi.org/10.3390/s26144475).
- The survey reviewed 49 studies, though its tables count 44, an inconsistency in the survey itself. It reports that:
  - cybersecurity is the most active domain for agent-compatible hypergames;
  - hierarchical and graph-based models dominate deception work;
  - practical applications simplify the theory;
  - HNF is rarely used, which it attributes to HNF's fixed-matrix rigidity;
  - no formal hypergame modeling language or agent simulation platform exists.

  It describes Crook (2024) as preliminary work on turning cyber attack graphs into hypergames — [survey](https://arxiv.org/html/2507.19593).
- Kovach et al. (2015) noted that "very little" hypergame work had been applied to cyber warfare at the time — as quoted in the [survey](https://arxiv.org/html/2507.19593).

### Inferences
- The two most-cited lines differ in style.
  - Kulkarni & Fu work on a graph arena with temporal-logic objectives and qualitative winning regions, synthesized exactly rather than learned. This is the natural partner for MulVAL-style logical attack graphs.
  - The Cho and Wan line uses matrix-style HNF/HEU with simulation and, from 2026, DRL. This is the natural partner for agent-based evaluation.
  - A proposal that pairs MulVAL attack graphs with learning agents would combine the two lines. I found no paper that already does this on CybORG.
- Hypergame claims in the newer DRL papers (2025–2026) are often a hypergame-flavored utility or belief layer on top of DRL, not a full hypergame solution concept. A reviewer will expect a clear statement of which component of the game is misperceived.

### Gaps
- I could not confirm whether the TDSC 2026 items are early access or in an issue (IEEE Xplore was not opened).
- The venue of the Gutierrez et al. 2015 primer is a CERIAS symposium, and I could not open it.
- Several AFIT and other theses (Gibson 2013, "Applied Hypergame Theory for Network Defense"; Kovach 2016; Umodu 2017) appear only as OpenAlex titles without venues. They are **unverified**.
- I did not browse the GameSec 2024–2026 proceedings exhaustively. Hypergame papers that do not use "hypergame" in the title would be missed by the title search.

## Q3. Attack graphs inside hypergames: whose perception does the attack graph represent, and how has deception been modeled as changing the attacker's perceived attack graph?

### Takeaway
In prior work, an attack graph is almost always the defender's (analyst's) model of the attacker's strategy space. It is generated from known vulnerabilities and configuration. Hypergame and deception work then introduces a second, attacker-perceived graph or labeling that differs from it. The usual mechanisms are:
- decoys or honeypots that relabel nodes or add fake nodes;
- fake targets and traps;
- hidden defender actions;
- hidden or extra edges.

A reverse case also has precedent: the attacker's graph contains a backdoor edge the defender's graph lacks, so the defender is the one misperceiving.

### Cited Findings
- **Kulkarni & Fu: the attack graph extended into an "attack-defend game on graph".** The graph is generated for a fixed configuration from the set of known vulnerabilities, which is the defender's analytic model. It is then extended with the defender's countermeasures, such as switching network topology. Decoys create a labeling misperception in the attacker's copy of the same arena. The attacker plays G2 with L2, and the defender plays the level-2 hypergame using the ground-truth labeling — [arXiv 2008.03210](https://arxiv.org/pdf/2008.03210).
- **Crook (2024), ch. 8.1: separate defender-perspective and attacker-perspective attack graphs, built from JSON attack graphs supplied by Barrère and Hankin.**
  - The defender's graph knows two exploitable hosts.
  - The attacker's graph adds a "backdoor" route through a third host via an extra vulnerability, so the defender's perceived game is a sub-game of the attacker's.
  - Each graph is converted into a normal-form perceived game, using edge removal as the defender's action and exploit paths as the attacker's actions.
  - Neither perceived game in the example had a Nash equilibrium, so HNE analysis was difficult. Crook proposes regret minimization as an alternative solution concept — [Crook thesis PDF](https://cronfa.swan.ac.uk/Record/cronfa67150/Download/67150__30927__8a941012a9b14641bf638f8dc93992a4.pdf), [record](https://cronfa.swan.ac.uk/Record/cronfa67150).
  - A Swansea Master's project automated the JSON-to-hypergame conversion (cited in the thesis).
- **Durkota, Lisý, Bošanský, Kiekintveld, "Optimal network security hardening using attack graph games".** The attack graph compactly represents the attacker's multi-stage plans, the defender adds honeypots (fake targets) to deceive the attacker, and the attacker's best response is computed by translating the attack graph into an MDP — [OpenAlex record](https://api.openalex.org/works?filter=title.search:optimal%20network%20security%20hardening%20using%20attack%20graph%20games). The venue is usually given as IJCAI 2015, but the OpenAlex record has no venue, so the venue is **unverified here**. The companion paper, "Approximate Solutions for Attack Graph Games with Imperfect Information", is GameSec 2015 (LNCS, pp. 228–249) — [DOI](https://doi.org/10.1007/978-3-319-25594-1_13). These are Stackelberg or imperfect-information games, not hypergames.
- **Other attack-graph deception games (not explicitly hypergames).**
  - Milani et al., "Harnessing the Power of Deception in Attack Graph-Based Security Games", GameSec 2020 — [DOI](https://doi.org/10.1007/978-3-030-64793-3_8).
  - Anwar & Kamhoua, "Game Theory on Attack Graph for Cyber Deception", GameSec 2020 — [DOI](https://doi.org/10.1007/978-3-030-64793-3_24).
  - Anwar, Kamhoua, Leslie, Kiekintveld, "Honeypot Allocation for Cyber Deception Under Uncertainty", IEEE TNSM 2022. The defender only partially monitors the adversary, and reactive deception is cast as a POMDP combined with RL — [DOI](https://doi.org/10.1109/tnsm.2022.3179965).
  - Horák, Zhu, Bošanský, "Manipulating Adversary's Belief: A Dynamic Game Approach to Deception by Design for Proactive Network Security", GameSec 2017 — [DOI](https://doi.org/10.1007/978-3-319-68711-7_15).
  - Schlenker et al., "Deceiving Cyber Adversaries: A Game Theoretic Approach", AAMAS 2018 — [DOI](https://doi.org/10.65109/wbxi6840).
  - Thakoor et al., "Cyber Camouflage Games for Strategic Deception", GameSec 2019 — [DOI](https://doi.org/10.1007/978-3-030-32430-8_31).
- **Fedorchenko and Kotenko (SCM 2024)** use the attack graph to derive the attacker's strategies in a hypergame for incident response, with an asset-dependency graph for payoffs. The abstract does not say whose perception the graph is — [DOI](https://doi.org/10.1109/scm62608.2024.10554173).
- **Foureye** has no explicit attack graph. The attacker knows only adjacent nodes and greedily extends its path, while the defender's SDN controller holds the global topology and computes node criticality — [ar5iv 2101.02863](https://ar5iv.labs.arxiv.org/html/2101.02863).
- **Attacker's own, incomplete view in automated attack planning.**
  - Classical-planning models of simulated pentesting can identify dangerous vulnerability combinations, but they ignore the attacker's incomplete knowledge — [Hoffmann, ICAPS 2015](https://doi.org/10.1609/icaps.v25i1.13684).
  - Sarraute, Buffet & Hoffmann model attack planning as a POMDP over unknown network configuration, with scanning as an information-gathering action — [AAAI 2012 (AAAI vol. 26)](https://doi.org/10.1609/aaai.v26i1.8363).
  - Shmaryahu et al. treat simulated pentesting as contingent planning — [ICAPS 2018](https://doi.org/10.1609/icaps.v28i1.13902).
- **Deception in the CybORG/CAGE-2 simulator.**
  - CAGE-2 has blue decoy services mapped to specific exploits, such as decoyApache for HTTPRFI and decoySSHD for SSH BruteForce. The original environment has decoy-related bugs: for example, the Vsftpd decoy is misidentified as the Apache decoy, and the Femitter decoy cannot be removed.
  - The CybORG++ MiniCAGE re-implementation supports training red agents, not only scripted ones — [CybORG++, arXiv 2410.16324](https://arxiv.org/abs/2410.16324).
  - Decoys block up to 94% of exploits that would directly grant privileged access in CAGE-2 — [Claypoole et al., AAAI-25 AICS workshop, arXiv 2506.08192](https://arxiv.org/abs/2506.08192).
  - The B_line red agent has prior knowledge of the network and heads straight for the Operational Server, while Meander explores subnet by subnet — [CAGE-2 repo](https://github.com/cage-challenge/cage-challenge-2), [CybORG README](https://github.com/cage-challenge/cage-challenge-2/blob/main/CybORG/README.md).

### Inferences
- A MulVAL attack graph built from network telemetry is, by construction, the defender's perceived game, G_D(t), in particular its action and transition component. It is not automatically the "true game". It contains only the vulnerabilities and facts the defender's sensors and rules capture. An incrementally updated graph is a time-indexed perception that can be stale or incomplete. That fits the hypergame view of perception updates driven by observations: Gharesifard–Cortés "evolution of misperceptions", and Kulkarni–Fu's dynamic hypergame updates in the IJCAI 2020 paper.
- In CybORG, the simulator's internal state gives a natural ground-truth game G*. Telemetry or blue observations give G_D(t). The red agent's own observation history gives G_A(t). Blue decoy actions are a built-in channel through which the defender can make G_A differ from G* in the labeling axis: a service that looks real but is a decoy. This lines up exactly with Kulkarni & Fu's labeling misperception.

### Gaps
- I found no paper that runs the same incremental attack-graph engine separately on the defender's and the attacker's observation streams to produce G_D(t) and G_A(t). This appears unoccupied, but I only searched by title and abstract.
- The CAGE-4 "DiscoverDeception" red action, mentioned in a search summary, was not verified on a primary page.

## Q4. Consistency check: is "an attack graph that gives the adversary agent global context" consistent with hypergame theory? Which formulations stay consistent, and which have precedents?

### Takeaway
It depends on what the graph contains and whose knowledge it encodes.

- **Inconsistent or degenerate as a hypergame.** Suppose the attacker agent receives the defender-computed or ground-truth attack graph, including defender-private facts such as decoy labels, detection placement or defender action sets, and this is common knowledge. Then the attacker's perceived game equals the defender's along those axes, and the model collapses to a level-0 hypergame, i.e. a standard game. It may still have imperfect information about moves.
- **Consistent, with direct precedent.**
  - (a) The global or ground-truth graph is the true or defender game, and the attacker holds its own partial or misperceived graph.
  - (b) The defender keeps a level-2 model of the attacker's perceived graph and manipulates it through decoys.
  - (d) The attacker holds a richer or truer graph than the defender's lagging, telemetry-derived graph, so the defender misperceives.
  - (a+) The attacker gets the full topology (a global graph) but not the true labels or defender capabilities. This is exactly Kulkarni & Fu's setting.
- **Legitimate but not a hypergame.** (c) An omniscient attacker given the global graph is a valid worst-case or symmetric-information baseline. It has clear precedent: classical-planning pentest models, the CybORG B_line agent, and MulVAL-style worst-case reachability.

### Cited Findings
- **Premise of the cyber hypergame literature.** Standard attack and defense game models assume both players play the same, full game. Hypergames are introduced exactly because, under deception, players hold different beliefs about the game itself.
  - Foureye's motivation says most deception game models assume consistent views and ignore subjective beliefs arising from asymmetric information — [Foureye arXiv](https://arxiv.org/abs/2101.02863).
  - Wan et al. 2023 argue that the structural uncertainty in deceptive settings is not naturally handled by standard game theory — [DOI](https://doi.org/10.1109/tnsm.2023.3240366).
  - Kulkarni & Fu make the same point about attack graphs, which implicitly assume both sides know the game — [arXiv 2008.03210](https://arxiv.org/pdf/2008.03210).
- **Level 0 equals a standard game.** A level-0 hypergame is equivalent to a standard game with no misaligned perceptions — [survey](https://arxiv.org/html/2507.19593).
- **A shared arena does not collapse the hypergame.** Kulkarni & Fu's G1 and G2 share S, A and T (the same graph). Only L1 and L2 differ, and the hypergame is still non-trivial. The attacker can believe it has a winning strategy in a game where it truly has none, because it mislabels a decoy — [arXiv 2008.03210](https://arxiv.org/pdf/2008.03210).
- **Value of asymmetric information.**
  - Deceptive strategies under the hypergame are at least as powerful as non-deceptive winning strategies in the symmetric game — [IJCAI 2020](https://doi.org/10.24963/ijcai.2020/31).
  - Hypergame-based strategies can satisfy security specifications that cannot be met when both sides have symmetric information — [arXiv 2008.03210 abstract](https://arxiv.org/abs/2008.03210).
- **Precedent for (a), an attacker with a partial or own view.**
  - The Foureye attacker knows only adjacent nodes while the defender has the global view — [ar5iv](https://ar5iv.labs.arxiv.org/html/2101.02863).
  - Attack planning as a POMDP over incomplete network knowledge — [Sarraute et al., AAAI 2012](https://doi.org/10.1609/aaai.v26i1.8363).
  - Classical-planning attack models are criticized for ignoring the attacker's incomplete knowledge — [Hoffmann, ICAPS 2015](https://doi.org/10.1609/icaps.v25i1.13684).
  - PentestGPT's LLM agent maintains its own "Pentesting Task Tree", an agent-built, attack-tree-like structure — [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/deng).
- **Precedent for (b), a level-2 defender manipulating the attacker's perceived graph.**
  - Kulkarni & Fu's level-2 hypergame on attack-defend graphs — [arXiv 2008.03210](https://arxiv.org/pdf/2008.03210).
  - Decoy allocation on graphs — [GameSec 2020](https://doi.org/10.1007/978-3-030-64793-3_9).
  - Traps and fake targets — [arXiv 2407.14436](https://arxiv.org/abs/2407.14436).
  - Probabilistic attack graphs — [GameSec 2023](https://doi.org/10.1007/978-3-031-50670-3_11).
  - The stealthiness constraint — [Gharesifard & Cortés TSMC 2014](https://doi.org/10.1109/tsmc.2013.2277695).
  - Honeypots in attack-graph games, a non-hypergame Stackelberg version — [Durkota et al., GameSec 2015](https://doi.org/10.1007/978-3-319-25594-1_13).
- **Precedent for (d), a defender misperceiving and an attacker better informed.**
  - Crook's attacker-perspective attack graph has a backdoor edge absent from the defender's graph — [Crook thesis](https://cronfa.swan.ac.uk/Record/cronfa67150).
  - House & Cybenko model differences in expertise and rule understanding as subgames whose probabilities must be learned — [SPIE 2010](https://doi.org/10.1117/12.852338).
- **Precedent for (c), an omniscient or worst-case attacker.**
  - B_line has prior knowledge of the network layout — [CAGE-2 README](https://github.com/cage-challenge/cage-challenge-2/blob/main/CybORG/README.md).
  - Classical-planning simulated pentesting models pinpoint dangerous combinations of known vulnerabilities from a full model — [Hoffmann 2015](https://doi.org/10.1609/icaps.v25i1.13684).
- **Precedent for a "global" structured context given to an LLM attacker agent, in a non-hypergame framing.** An LLM pentest agent is constrained by a fixed, hand-built MITRE ATT&CK task tree — [Nakano et al., COLM 2025, OpenReview](https://openreview.net/forum?id=x4sdXZ7Jdu).
- **Hypergames can be rewritten as Bayesian games** (subjective-prior BNE ↔ HNE), so a hypergame claim must rest on genuine misperception or unawareness rather than on a commonly known prior — [Sasaki & Kijima review record](https://portal.mardi4nfdi.de/wiki/Publication:2439876).

### Inferences
**Formal placement.** These are my own constructions, built from the cited definitions.
- G* is the true attack-defend game over the simulator's ground truth: arena from the CybORG internal state, true labels (decoy or real), both players' true action sets and objectives.
- G_D(t) = AG_incr(telemetry_D[0..t]) is the defender's perceived game, from the user's incremental MulVAL pipeline.
- G_A(t) = AG_incr(obs_A[0..t]) is the attacker's perceived game. It uses the same engine on the red agent's own scan and exploit results, and its labels come from what red sees. A decoy service shows up as a real service.
- Level 1: H¹ = ⟨G_D, G_A⟩.
- Defender level 2: H² = ⟨⟨G_D, Ĝ_A⟩, G_A⟩, where Ĝ_A is the defender's estimate of the attacker's graph, for example inferred from detected scans plus knowledge of which decoys red has touched.
- Deception is any defender action that moves G_A away from G* while keeping the attacker's observations consistent with G_A. The stealthy condition is Gharesifard–Cortés's.

**Consistency test for any "global context" design.** A design is a hypergame if all of the following hold:
1. At least one axis differs between what the attacker agent is given or perceives and G* or G_D. The axes are players, actions, edges, labels or payoffs, and objectives.
2. The attacker is unaware of that difference, rather than holding a commonly known prior over it. Otherwise the attacker side is a Bayesian game.
3. Any deception claim requires a defender that models G_A (level 2).
4. The global context reaches the attacker only through channels the threat model allows. A graph assembled from the attacker's own observations is fine. Defender-internal MulVAL output handed to the attacker is not, unless an insider or leak scenario is intended.

**How the user's idea maps onto the options.**
- "Global context" in the sense of a whole-network, multi-step structure the attacker plans over is orthogonal to "true vs. perceived".
  - A global but perceived graph G_A(t) is consistent: option (a).
  - A global topology with misperceived labels or defender capabilities is also consistent: option (a+), the Kulkarni–Fu setting.
  - What breaks the hypergame is giving the attacker defender-private or ground-truth information along the very axis the deception acts on: decoy identities, hidden defender actions, or the defender's objective.
- Option (c) is best used as the symmetric-information baseline. The gap between defender utility against the omniscient attacker (c) and against the misperceiving attacker (a)/(b) is a direct empirical "value of deception or misperception". That matches the theoretical claims of Kulkarni & Fu (the deceptive winning region contains the non-deceptive one). Presented this way, the global-context attacker strengthens the paper instead of contradicting the hypergame framing.
- Option (d) fits the incremental attack-graph work most naturally: the defender's telemetry-derived G_D(t) lags behind or misses edges of G*, for example undetected footholds. An attacker acting on G* or a fuller graph produces a hypergame in which the defender misperceives. The incremental-update quality of the AG pipeline then becomes the defender's perception-error variable. This links the graph paper to the game paper.
- Recommended naming, so reviewers do not read "global context" as "attacker knows the defender's model": "attacker-perceived global attack graph" for (a)/(a+), and "oracle or ground-truth attack graph" for the (c) baseline.
- **Solution-concept caution.** Crook found that Nash equilibria, and therefore HNE, may not exist in the perceived games derived from attack graphs. Exact HNE also does not scale to learned agents. Precedented alternatives:
  - qualitative deceptive winning regions (Kulkarni & Fu);
  - HEU-based or HEU-filtered policies (Foureye, HT-DRL);
  - regret minimization (Crook);
  - subjective rationalizability (Sasaki 2014; Li et al., T-ASE).
  
  With RL or LLM agents, "each agent best-responds within its perceived game, and the defender optimizes over a model of G_A" is the defensible claim, not "agents reach HNE".

### Gaps
- I found no published work that gives an RL or LLM attacker agent a MulVAL attack graph as its perceived game inside a hypergame, either in CybORG or anywhere else. So there is no direct precedent for the full combination, only for each piece.
- I found no paper that empirically measures the "value of deception" as the gap between omniscient and misperceiving attackers on attack graphs with learned agents. Kulkarni & Fu's statements about this gap are theoretical, for synthesized strategies.

## Q5. Learning agents in hypergames or misperception games (RL, MARL, LLM): what exists, and where was it accepted?

### Takeaway
Learning plus hypergame work in cyber is mostly in journals and is recent:
- HT-DRL (IEEE TDSC 2026);
- a deep spiking Q-network (IEEE TSC 2025);
- hybrid hypergame-RL (NCA 2026);
- Bayesian hypergame plus hierarchical RL (Sensors 2026);
- Wan et al. 2023 (TNSM), hypergame plus ML.

At AI venues, deception-under-partial-observability learning appears at AAMAS (deceptive RL 2021, deceptive path planning with RL and GNN 2024), and cyber deception games appear at AAMAS 2018. Hypergame synthesis, not learning, appears at IJCAI 2020. LLM plus hypergame appears only at the MABS workshop at AAMAS 2025, now in LNCS, and is not about cyber. I found no hypergame paper at NeurIPS, ICML or ICLR.

### Cited Findings
- **Cyber learning works.**
  - HT-DRL injects defender HEU as a logit filter into a DRL policy. Defender-side honey drones; IEEE TDSC 2026 DOI; arXiv 2603.20981 — [DOI](https://doi.org/10.1109/tdsc.2026.3699507), [arXiv](https://arxiv.org/abs/2603.20981).
  - HGDSQN combines hypergame-theoretic deception with a deep spiking Q-network, using beliefs perceived under uncertainty. IEEE TSC 18(3), 2025 — [DOI](https://doi.org/10.1109/tsc.2025.3562355).
  - Hybrid hypergame-RL with ML-enhanced beliefs against multiple IIoT attackers. NCA 2026, abstract not retrieved — [DOI](https://doi.org/10.1007/s00521-026-12220-x).
  - Bayesian hypergame plus hierarchical RL that turns IDS alerts into belief states. Sensors 2026 — [DOI](https://doi.org/10.3390/s26144475).
  - Hypergame plus ML for multiple APTs. IEEE TNSM 2023 — [DOI](https://doi.org/10.1109/tnsm.2023.3240366).
  - Honeypot allocation cast as a POMDP with RL, not framed as a hypergame. IEEE TNSM 2022 — [DOI](https://doi.org/10.1109/tnsm.2022.3179965).
- **Early learning in hypergames.**
  - Learning subgame probabilities with HMM and maximum entropy — [House & Cybenko, SPIE 2010](https://doi.org/10.1117/12.852338).
  - Perception-update learning ("swap learning") — [Gharesifard & Cortés, TAC](https://doi.org/10.1109/tac.2011.2180113).
  - Also by Gharesifard & Cortés: "Learning of equilibria and misperceptions in hypergames with perfect observations", ACC 2011 — [DOI](https://doi.org/10.1109/acc.2011.5991206).
  - Repeated hypergames with learning and information manipulation — [Bakker et al., L-CSS 2019](https://doi.org/10.1109/lcsys.2019.2925681).
- **AI-venue deception and misperception learning (not hypergame-labeled).**
  - "Deceptive Reinforcement Learning for Privacy-Preserving Planning", AAMAS 2021 — [DOI](https://doi.org/10.65109/xdmy9221).
  - "Deceptive Path Planning via Reinforcement Learning with Graph Neural Networks", AAMAS 2024. Prior methods assumed global state observability and perfect model knowledge; this work relaxes that — [DOI](https://doi.org/10.65109/fmqa6180).
  - "Learning to Deceive in Multi-agent Hidden Role Games", CCIS (Springer) 2021. The survey cites it as second-order theory-of-mind work related to hypergames — [DOI](https://doi.org/10.1007/978-3-030-91779-1_5).
  - Karabag, Ornik, Topcu, "Deception in Supervisory Control", IEEE TAC 2021 — [DOI](https://doi.org/10.1109/tac.2021.3057991).
  - Karabag, Ornik, Topcu, "Exploiting Partial Observability for Optimal Deception", IEEE TAC 2022. Deception is framed as hypothesis testing under partial observability in an MDP — [DOI](https://doi.org/10.1109/tac.2022.3209959).
- **LLM and hypergames.**
  - "Approximating Human Strategic Reasoning with LLM-Enhanced Recursive Reasoners Leveraging Multi-agent Hypergames", LNCS 2026, pp. 15–27 (the MABS workshop at AAMAS 2025, per the earlier notes). Not cyber — [DOI](https://doi.org/10.1007/978-3-032-16328-8_2).
  - "Hypergame Rationalisability: Solving Agent Misalignment In Strategic Play", arXiv 2512.11942, no venue listed, **unverified** — [arXiv](https://arxiv.org/html/2512.11942).
- **Survey view.** About a third of the reviewed hypergame papers involve learning, mostly graph-based or HEU-based. The survey describes no MARL-specific hypergame work — [survey](https://arxiv.org/html/2507.19593).
- **Crook's thesis** mentions a pending literature review, "Hypergames, Cybersecurity and RL" — [Crook thesis](https://cronfa.swan.ac.uk/Record/cronfa67150). Its status is **unverified**.

### Inferences
- Almost all learning-plus-hypergame cyber work learns the defender policy against a scripted or modeled attacker, as in Foureye, HT-DRL and HGDSQN. A design in which the adversary is the learning agent and holds an attack-graph-structured perceived game is less occupied. It needs care: if the attacker learns by RL in the true environment, its policy implicitly absorbs G* over training, which erodes the misperception. Ways to keep the hypergame meaningful:
  - (i) Train the attacker without decoys, or with a different decoy distribution, and evaluate with them. This gives unawareness at test time.
  - (ii) Constrain the attacker's policy input to G_A(t) built from its own observations.
  - (iii) Report the oracle-graph attacker (c) as an upper bound.
- For ML venues (NeurIPS, ICML, ICLR, AAMAS), the closest accepted framing is "deception and misperception under partial observability with learned agents", as in the AAMAS 2021 and 2024 papers, rather than a strict "hypergame". The hypergame vocabulary is accepted mainly at control, security and network venues: TAC, TSMC, L-CSS, T-ASE, Automatica, TNSM, TDSC, GameSec, and IJCAI 2020.

### Gaps
- The survey cites a "Li et al. (2024)" hypergame-based Q-learning paper for pursuit-evasion, but I could not find its venue in OpenAlex.
- I found no AAMAS main-track hypergame plus RL paper, and did not browse the AAMAS 2024–2026 proceedings exhaustively.

## Q6. Implications for the plan: is the idea suitable, and should the graph part and the agent part be one paper or two?

### Takeaway
The idea is suitable and has strong precedent if it is reframed. The incremental attack graph is used as the perception engine that instantiates each player's perceived game (G_D(t), G_A(t)), with the simulator's ground truth as G*. The global-graph attacker is kept only as the symmetric-information or oracle baseline. On evidence of venue fit and contribution size, two papers is the safer default. One paper is only viable if hypergame evaluation is the motivation for the incremental-update contribution.

### Cited Findings
- Venue patterns from Q2 and Q5:
  - Hypergame-on-graph theory appears at control, formal-methods and AI venues (IJCAI 2020, L-CSS, T-ASE, Automatica, GameSec) — [IJCAI 2020](https://doi.org/10.24963/ijcai.2020/31), [GameSec 2020](https://doi.org/10.1007/978-3-030-64793-3_9), [Automatica 2026](https://doi.org/10.1016/j.automatica.2026.113064).
  - Hypergame plus learning appears at security and network journals (TNSM, TDSC, TSC) — [TNSM 2023](https://doi.org/10.1109/tnsm.2023.3240366), [TDSC 2026](https://doi.org/10.1109/tdsc.2026.3699507), [TSC 2025](https://doi.org/10.1109/tsc.2025.3562355).
- The survey reports a lack of agent-based hypergame simulation platforms and of HNF use, which marks a gap that an attack-graph-grounded agent testbed could address — [survey](https://arxiv.org/html/2507.19593).
- CybORG CAGE-2 already provides the deception channel (decoys) and scripted attackers of two knowledge types: B_line has prior knowledge, Meander explores. MiniCAGE supports training red agents — [CAGE-2 README](https://github.com/cage-challenge/cage-challenge-2/blob/main/CybORG/README.md), [CybORG++](https://arxiv.org/abs/2410.16324).

### Inferences
- **Two papers (recommended default).**
  - Paper 1 is the incremental MulVAL attack graph from telemetry, evaluated against ThreatWeaver on graph fidelity, update latency and drift (AIT, LANL, CybORG).
  - Paper 2 is the hypergame agent paper. It reuses Paper 1's engine as the perception-update operator for both players, instantiates G*, G_D(t) and G_A(t) in CybORG, and studies (a)/(b)/(d) against the (c) oracle baseline. Its contribution is the formulation plus learned agents, measured by value of deception and defender perception error.
  - This avoids overloading one paper with two evaluations of different kinds (graph accuracy vs. game outcomes). It also matches the separate venue communities.
- **One paper, only if a single narrative holds.** Example: "incremental attack graphs are needed because hypergame defense requires tracking G_A(t) and G_D(t) online". The headline experiment would then show that update fidelity or latency changes defender outcomes in the hypergame. Without that dependency, reviewers would likely see two half-papers.
- **What the user should not claim.** "The attacker agent is given the global attack graph, therefore this is a hypergame." Per Q4, if that graph is the defender's or the ground-truth model including deception-relevant facts, it removes the misperception that defines a hypergame.
- **What the user can claim, with precedent.**
  - The attacker plans over a global graph built from its own perception, (a)/(a+), as in Kulkarni & Fu and Foureye.
  - The defender holds a level-2 model of that graph and manipulates it through decoys, (b), as in Kulkarni & Fu, the decoy-allocation work and Gharesifard & Cortés.
  - The defender's telemetry graph lags behind the truth, (d), as in Crook and House & Cybenko.
  - The oracle-graph attacker is a non-hypergame upper bound, (c), as with B_line and Hoffmann's classical planning.

### Gaps
- Without reading the target venues' recent calls for papers (out of scope here), whether a combined paper would be judged "too broad" is a judgment call, not a verified fact.
- No source directly addresses splitting graph-construction and agent contributions into separate papers.
