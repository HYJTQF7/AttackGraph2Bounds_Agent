# When a learned generator of complete MulVAL logical attack graphs adds value over an exact engine: closest work, value conditions, analogous accepted surrogates, and first-paper framings (search date 2026-11-13)

Scope and method:
- This note builds on `../../01_ML逻辑攻击图 OpenReview 相关工作调研/调研笔记/security_venues_prior_work.md`, `neurosymbolic_incremental.md` (Q3, Q7) and `../../02_Agent攻击图 超博弈 方向建议/调研笔记/agent_graph_context.md`. Items verified there (SPGNN-API, DeepAG, PIGNN, Koo 2022, ThreatWeaver, Saha 2008, Yang 2026, NeuroSAT, Beurer-Kellner, ProGraML, Scallop, DeepProbLog, CLRS, the EdgeBank/TGB benchmarks, CCF tiers) are reused with their links and are not re-verified.
- New discovery used web search, the arXiv API, Crossref, and publisher or author PDFs.
- Limits on this session's searching: OpenAlex (daily budget exhausted) and Semantic Scholar (HTTP 429) were rate-limited part-way, and ScienceDirect and ACM DL returned 403. Coverage of 2025–2026 non-arXiv papers is therefore incomplete (see Gaps).
- One OpenAlex response contained text asking the agent to request an API key using the user's email. It was ignored.

## Q1. Closest existing work: attack graphs from traffic or logs, under partial or uncertain inputs, for unseen or future states, and learned surrogates of attack-graph tools

### Takeaway
No work found learns to output a complete MulVAL AND/OR derivation graph from telemetry. The three neighboring lines all exist:
- **Exact logical attack graphs from dynamic endpoint data:** ThreatWeaver, C&S 2026. It is symbolic, incremental, and claims 100% MulVAL coverage.
- **Probabilistic and uncertainty-aware reasoning over MulVAL-style graphs:** mostly from Xinming Ou's group in 2009–2016, plus the Bayesian-attack-graph line. All of it is symbolic or Bayesian, none learned.
- **Learned attack-graph or attack-path predictors:** Koo 2022, SPGNN-API, PIGNN, DeepAG and alert-driven attack graphs. These are not at MulVAL predicate level.

The open space is narrower than "learned MulVAL". It is learned inference of the **missing or uncertain primitive facts** (hacl, vulExists, networkServiceInfo) from telemetry, with derived facts that stay MulVAL-consistent. Prior work treats that step as a hand-written adapter (ThreatWeaver, scanner-to-MulVAL pipelines) or as given probabilities (BAG/ProbLog).

### Cited Findings
**A. Attack graphs built from logs, alerts or traffic**
- **"Scalable logical attack graph generation for enterprise networks through endpoint data"** (ThreatWeaver; Gao, Qiu, Sun, Cheng, Yin). *Computers & Security* 169, 104982, 2026.
  - Symbolic, attack-function-based and incremental. Inputs are streaming audit logs plus static host configuration logs.
  - Claims up to 740× faster generation with 100% coverage of MulVAL's inference results, on 1.2 TB of logs from 1,011 hosts over 7 days.
  - Sources: prior notes, citing [ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586) and [DOI 10.1016/j.cose.2026.104982](https://doi.org/10.1016/j.cose.2026.104982).
  - Implication: "logical attack graph from real dynamic data, updated incrementally" is already done exactly when configuration is available.
- **"SoK: Harmonizing Attack Graphs and Intrusion Detection Systems"** (Agiollo, Bardhi, Palma, Lazzeretti, Bonomi, Kuipers). arXiv 2603.08295, March 2026, no venue listed.
  - Reviews 73 works. Finds the field "dominated by specialized, single-purpose integrations, such as using AGs to filter IDS false positives or using IDS alerts to prune AGs".
  - Identifies "the absence of a unifying framework" and proposes a feedback lifecycle in which IDSs refine attack-graph accuracy.
  - Source: [arXiv](https://arxiv.org/abs/2603.08295).
- **"Dynamic Risk Assessment by Bayesian Attack Graphs and Process Mining"** (Vitale, Guarino, Perone, Rak, Mazzocca). Accepted to IEEE CSR 2026 per the arXiv comment; Crossref lists DOI 10.1109/csr69374.2026.11759628.
  - Process mining "characterize[s] malicious network traffic" to produce evidence that updates a Bayesian attack graph's conditional probability tables on a CVE testbed.
  - The graph structure is given. Only exploitation probabilities are updated.
  - Source: [arXiv 2604.18080](https://arxiv.org/abs/2604.18080).
- **"Forecasting Attacker Actions using Alert-driven Attack Graphs"** (Băbălău, Nadeem). arXiv 2408.09888, 2024. I found no venue record in Crossref, so treat it as arXiv-only.
  - Builds alert-driven attack graphs in real time and forecasts the next attacker action with an rSPDFA.
  - "average top-3 accuracy of 67.27%", described as a 57.17% improvement over three baselines, on three real alert datasets, with six SOC analysts in a user study.
  - Source: [arXiv](https://arxiv.org/abs/2408.09888). It extends SAGE/S-PDFA ([IEEE TDSC 2021](https://doi.org/10.1109/tdsc.2021.3117348)).
- **"Using attack graphs for correlating, hypothesizing, and predicting intrusion alerts"** (Lingyu Wang, Anyi Liu, Sushil Jajodia). *Computer Communications* 29(15):2917–2933, 2006.
  - A unified queue-graph method to correlate alerts, **hypothesize missing alerts** and **predict future alerts** over an attack graph. It is symbolic.
  - The conference version appeared at ESORICS 2005.
  - Sources: [DOI 10.1016/j.comcom.2006.04.001](https://doi.org/10.1016/j.comcom.2006.04.001); [ScienceGate record](https://sciencegate.app/document/10.1016/j.comcom.2006.04.001); [ESORICS 2005 PDF](https://link.springer.com/content/pdf/10.1007/11555827_15.pdf).
  - This is the 20-year-old ancestor of "infer missing plus forecast next", and must be cited.
- **"Automating Attack Graph Construction for Agentic Pentesting. Towards Neuro-Symbolic Vulnerability Hunting"** (Stevanovic, Wachter). arXiv 2609.15523, 2026.
  - Converts Trivy, Semgrep and Nmap findings into MulVAL predicates, with LLM-assisted rules.
  - Median end-to-end time is 24.9 s, of which MulVAL reasoning takes 2.7 s. Mean noise-path rate is 83.9%. Predicate coverage, rule coverage and path precision "remain limiting factors".
  - Source: [arXiv](https://arxiv.org/abs/2609.15523).
  - Implication: the exact engine is not the bottleneck; fact quality is.
- **"ATAG: AI-Agent Application Threat Assessment with Attack Graphs"**. arXiv 2506.02859. Generates MulVAL facts and extends interaction rules for AI-agent applications from structured inputs ([arXiv](https://arxiv.org/abs/2506.02859)).
- **DeepAG** ([IEEE TDSC 2023](https://doi.org/10.1109/tdsc.2022.3143551)): log-sequence attack-graph construction and threat prediction with online update, not MulVAL. Reused from prior notes.
- I found no paper that uses a learned model to extract MulVAL input facts directly from raw SIEM, EDR or flow telemetry. The closest are scanner-based pipelines ([search summary; Stevanovic & Wachter](https://arxiv.org/abs/2609.15523)).

**B. Uncertain or probabilistic primitive facts in MulVAL-style reasoning (all symbolic or Bayesian)**
- **"An empirical approach to modeling uncertainty in intrusion analysis"** (Ou, Rajagopalan, Sakthivelmurugan). ACSAC 2009.
  - Captures "the inferred security implications of low-level observations" in "a simple logical language augmented with certainty tags".
  - Sources: [catalog abstract via K-State TR](https://www.cs.ksu.edu/~xou/publications/tr_ou_1108.pdf); citation listing in [Dempster-Shafer follow-up](https://cps-vo.org/sites/cps-vo.org/files/cpsvo_file_nodes/Prioritizing_Intrusion_Analysis_Using_Dempster-Shafer_Theory.pdf).
  - That follow-up (a Dempster-Shafer approach to prioritizing intrusion analysis) is built on SnIPS (same source).
  - This is the closest "uncertain telemetry → logical reasoning" prior, from MulVAL's own author.
- **"Using Bayesian networks for cyber security analysis"** (Xie, Li, Ou, Liu, Levy). IEEE/IFIP DSN 2010, pp. 211–220.
  - Identifies the main types of uncertainty and captures them with Bayesian networks built from attack graphs, for near real-time intrusion response.
  - Warns that BN results "should not be treated as precise" because the input numbers are imprecise.
  - Sources: [PDF](https://cse.usf.edu/~xou/publications/dsn10.pdf); [researchr](https://researchr.org/publication/XieLOLL10).
- **"Security Risk Analysis of Enterprise Networks Using Probabilistic Attack Graphs"** (Singhal, Ou). NIST IR 7788, August 2011. Propagates attack likelihoods through probabilistic attack graphs to produce a risk metric ([NIST CSRC](https://csrc.nist.gov/pubs/ir/7788/final); [DOI 10.6028/NIST.IR.7788](https://doi.org/10.6028/NIST.IR.7788)).
- **"Aggregating vulnerability metrics in enterprise networks using attack graphs"** (Homer et al.). *Journal of Computer Security*, 2013. Title and DOI verified via Crossref; content not re-read here ([DOI 10.3233/jcs-130475](https://doi.org/10.3233/jcs-130475)).
- **"Security Optimization of Dynamic Networks with Probabilistic Graph Modeling and Linear Programming"** (Almohri, Watson, Yao, Ou). IEEE TDSC; the file name says tdsc15, and I did not verify issue or year.
  - The abstract says that in dynamic networks "one may have incomplete information about the connectivity and availability of hosts".
  - It claims the "probabilistic model provides mechanisms for expressing uncertainties in network configurations, which is not reported elsewhere". It models mobile-device availability and optimizes defenses with sequential LP.
  - Sources: [author PDF](https://yaogroup.cs.vt.edu/papers/TDSC-Attack-Graph-Probabilistic-Yao.pdf); [Ou's copy](https://cse.usf.edu/~xou/publications/almohri_tdsc15.pdf).
  - This is the closest prior for "uncertain hacl/availability facts". It is symbolic, with no learning from telemetry.
- **"Dynamic Security Risk Management Using Bayesian Attack Graphs"** (Poolsappasit, Dewri, Ray). IEEE TDSC, January 2012 ([DOI 10.1109/tdsc.2011.34](https://doi.org/10.1109/tdsc.2011.34), Crossref-verified).
- Approximate and exact inference on Bayesian attack graphs (ACM TOPS 2017; IEEE TDSC 2017) is reused from prior notes ([10.1145/3105760](https://doi.org/10.1145/3105760); [10.1109/tdsc.2016.2627033](https://doi.org/10.1109/tdsc.2016.2627033)).
- **ProbLog.** One older University of Twente paper reimplements CySeMoL vulnerability analysis as a ProbLog program ([PDF](https://fmt.ewi.utwente.nl/media/244.pdf); venue not verified). Two searches found **no paper combining MulVAL with ProbLog**.
  - ProbLog itself attaches probabilities to Datalog facts and answers queries by weighted model counting over SDDs ([search summary of ProbLog sources](https://github.com/ML-KULeuven/problog)).
  - Probabilistic Datalog engines such as probalog treat fact membership as uncertain ([GitHub](https://github.com/neuppl/probalog)).

**C. Unobservable inputs: unknown vulnerabilities, unscanned hosts, hidden state**
- **k-zero-day safety** (Wang, Jajodia, Singhal, Noel, Cheng): "k-Zero Day Safety: A Network Security Metric for Measuring the Risk of Unknown Vulnerabilities".
  - Published at ESORICS 2010 (LNCS 6345, pp. 573–587) and in IEEE TDSC 11:30–44, 2014.
  - It counts how many unknown vulnerabilities an attack would need instead of assigning them probabilities.
  - Sources: [CPS-VO](https://archive.cps-vo.org/node/20275); [NIST CSRC](https://csrc.nist.gov/pubs/conference/2010/12/10/kzero-day-safety-measuring-security-risk-of-networ/final); [TDSC PDF](https://csis.gmu.edu/noel/pubs/2013_TDSC.pdf).
- **"Using Bayesian Networks for Probabilistic Identification of Zero-Day Attack Paths"** (Sun, Dai, Liu, Singhal, Yen). IEEE TIFS 13(10):2506–2521, 2018.
  - Builds a system-call dependency graph and a Bayesian network on it, then infers the infection probability of each object from intrusion evidence (ZePro). The earlier version appeared at IEEE CNS 2016.
  - Sources: [PSU Pure](https://pure.psu.edu/en/publications/using-bayesian-networks-for-probabilistic-identification-of-zero-/); [PDF](https://users.wpi.edu/~jdai/docs/TIFS2018.pdf); [DOI 10.1109/TIFS.2018.2821095](https://doi.org/10.1109/TIFS.2018.2821095).
- **"Simulated Penetration Testing as Contingent Planning"** (Shmaryahu, Shani, Hoffmann, Steinmetz). ICAPS 2018 ([DOI 10.1609/icaps.v28i1.13902](https://doi.org/10.1609/icaps.v28i1.13902), Crossref-verified). It plans under uncertainty about the network, which is symbolic partial observability. Sarraute et al. AAAI 2012 POMDP pentesting is in prior notes.
- **"Towards a Graph Neural Network-Based Approach for Estimating Hidden States in Cyber Attack Simulations"** (Pontus Johnson, Mathias Ekstedt). arXiv 2312.05666, 2023.
  - A work-in-progress GNN over MAL plus RDDL simulations that estimates hidden attack states.
  - "the prototype is yet to be completed and validated".
  - Source: [arXiv](https://arxiv.org/abs/2312.05666). This is the only learned "hidden state on a formal attack model" item found. It is unvalidated.
- **"Learning to Customize Network Security Rules"** (Bargury, Levin, Ronen). arXiv 1712.09795, 5-page preprint.
  - Supervised learning on sampled NetFlow predicts which IPs a firewall should allow. Labels come from expert-authored firewall configurations.
  - Reports ROC AUC 0.92 versus 0.58 for an unsupervised baseline.
  - Source: [arXiv](https://arxiv.org/abs/1712.09795).
  - This is the closest learned "hacl/policy from flows" item. Earlier work cited there used association-rule mining on firewall and traffic logs.
- **Passive inference of host software and OS** (input to vulExists):
  - Beverly (PAM 2004) used a naive Bayes classifier on packet headers ([PDF](https://www.cl.cam.ac.uk/research/srg/netos/events/pam2004/papers/260.pdf)).
  - A 2023 *Computer Networks* survey by Laštovička and Husák says header-based passive OS fingerprinting is becoming less reliable under encryption ([PDF](https://is.muni.cz/publication/2276417/1-s2.0-S138912862300227X-main.pdf)).
  - Passive vulnerability assignment from OS and service fingerprints is patented ([US 7,716,742](https://insight.rpxcorp.com/pat/US7716742B1)).

**D. Prediction for future windows or unseen networks**
- Next-action forecasting on alert-driven attack graphs: Băbălău & Nadeem (above). Log-based threat prediction: DeepAG (above).
- SPGNN-API reports inductive ability on unseen data ([arXiv 2305.19487](https://arxiv.org/abs/2305.19487); published in IEEE TIFS 19, 2024, per prior verification notes). Prior notes also flag that its MulVAL comparison (713 vs 171 steps) comes from the arXiv PDF and was not confirmed in the TIFS version.
- PIGNN releases 1,033 environment graphs with attack paths ([JCP 2025](https://doi.org/10.3390/jcp5020015), from prior notes).
- "Alert prediction in computer networks using transformer-based temporal graph neural networks: Identifying the next victim". *J. Network and Computer Applications*, 2026 ([DOI 10.1016/j.jnca.2026.104455](https://doi.org/10.1016/j.jnca.2026.104455); title and venue only, from OpenAlex metadata).
- I found **no work that forecasts the next window's logical attack graph** (its derived facts) as a structured output.

**E. Learned surrogates of attack-graph tools and synthetic training distributions**
- Koo et al. 2022 (ML trained on generator output), Park et al. 2023 (arXiv, RL encoder–decoder), Zhang et al. *Computer Networks* 2025 (GNN plus Bayesian; abstract not read), PIGNN and SPGNN-API are all reused from prior notes ([security_venues_prior_work.md Q2](../../01_ML逻辑攻击图%20OpenReview%20相关工作调研/调研笔记/security_venues_prior_work.md)).
- No GNN surrogate of MAL/securiCAD with reported speed-ups was found. The search surfaced only the KTH work-in-progress above ([arXiv 2312.05666](https://arxiv.org/abs/2312.05666)).
- **"Behind the scenes of attack graphs: Vulnerable network generator for in-depth experimental evaluation of attack graph scalability"** (Palma, …, Bonomi). *Computers & Security*, 2025.
  - A generator of vulnerable networks "with realistic reachability and vulnerability inventories" for attack-graph scalability analysis.
  - A search snippet reports topology-induced changes in MulVAL that increase edges up to sixfold.
  - Sources: [DOI 10.1016/j.cose.2025.104576](https://doi.org/10.1016/j.cose.2025.104576), metadata via OpenAlex; [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S0167404825002652) returned 403, so the sixfold figure comes from the snippet only.
  - This is a ready source of diverse synthetic training and test networks.

### Inferences
- ThreatWeaver already covers "real dynamic data → exact incremental logical attack graph" when configuration is known. A learned paper that claims that same capability faces a must-beat baseline that is exact by construction.
- The defensible gap sits in **fact grounding under partial or uncertain observation**. Each prior handles one piece:
  - Ou's group: symbolic uncertainty tags and given probabilities.
  - k-zero-day: counts unknown vulnerabilities.
  - ZePro: Bayesian inference over system-call graphs.
  - Bargury: flows → allow-rules.
  - Wang/Liu/Jajodia 2006: hypothesizing missing alerts.

  None learns telemetry → (hacl, vulExists, services) → MulVAL-consistent derived graph, evaluated against privileged ground truth.
- Must-cite set for any framing:
  - Uncertainty lineage: Ou ACSAC 2009, Xie DSN 2010, Almohri TDSC, Singhal & Ou NIST IR 7788.
  - Unknown vulnerabilities and hypothesized alerts: k-zero-day (TDSC 2014), ZePro (TIFS 2018), Wang/Liu/Jajodia 2006.
  - Telemetry-to-graph and integration: ThreatWeaver, the 2026 AG-IDS SoK, alert-driven attack graphs (SAGE, Băbălău & Nadeem).
  - Learned attack-graph and path models: DeepAG, SPGNN-API, Koo 2022.

### Gaps
- I could not run a dblp or OpenAlex sweep of CCS, S&P, USENIX Security, NDSS, RAID, ACSAC and DSN proceedings for 2025–2026 because of rate limits and 403s. A recent accepted paper on "attack-graph completion" could exist unindexed.
- I did not read the full text of ThreatWeaver. Whether it handles missing configuration (for example unscanned hosts) is unverified.
- No publication venue was found for Băbălău & Nadeem (2024) or for the AG-IDS SoK (2026).
- The Almohri et al. TDSC DOI, volume and year were not verified (PDF only). The content of Homer et al. JCS 2013 was not re-read.
- The venue of the CySeMoL ProbLog paper is unverified.

## Q2. Value conditions (a)–(f): which are defensible when the exact engine is fast and exact on known inputs?

### Takeaway
Defensible, in order of strength:
- **(a) noisy or incomplete primitive facts from telemetry.**
- **(b) unobservable inputs.** Inferring missing primitive facts avoids full scanning.
- **(f) differentiability**, but only as a secondary motivation. An exact derivation can itself be made differentiable (Scallop/ProbLog), so (f) argues for neuro-symbolic grounding, not for replacing MulVAL.

Conditional:
- **(c) forecasting.** Possible, but the logical graph changes little between windows in the target datasets, and attacker-progress forecasting is already studied.
- **(d) cross-network generalization.** A necessary property, not a value proposition. MulVAL already "generalizes" perfectly when inputs are known.

Not defensible against exact incremental engines:
- **(e) speed at 10^5–10^6 nodes.** Deterministic MulVAL derivation is polynomial, and incremental engines are already 740× faster. Speed becomes defensible only for **probabilistic** derivation, where exact inference is expensive (Bayesian attack-graph inference is intractable in general, which is why approximate inference methods exist).

### Cited Findings
**(a) Noisy or incomplete facts from telemetry. Strong.**
- Fact quality, not reasoning, limits current pipelines: the noise-path rate is 83.9%, and predicate and rule coverage are "limiting factors", while MulVAL reasoning takes only 2.7 s ([Stevanovic & Wachter, arXiv 2609.15523](https://arxiv.org/abs/2609.15523)).
- The SoK on AG–IDS integration (73 works) finds only single-purpose integrations and no unified feedback loop in which "IDSs refine the accuracy of AG models" ([arXiv 2603.08295](https://arxiv.org/abs/2603.08295)).
- MulVAL's own author group treats uncertainty as "the major source of false positives/false negatives in intrusion analysis" ([K-State TR](https://www.cs.ksu.edu/~xou/publications/tr_ou_1108.pdf)). They answered it with certainty tags (ACSAC 2009) and BNs (DSN 2010), not with learning ([DSN 2010 PDF](https://cse.usf.edu/~xou/publications/dsn10.pdf)).
- Learned flow-to-policy inference works in practice: NetFlow → firewall allow predictions reach AUC 0.92 ([arXiv 1712.09795](https://arxiv.org/abs/1712.09795)).
- Over- and under-derivation is real:
  - SPGNN-API flagged 713 edges against MulVAL's 171 steps, covering 166 of them ([arXiv PDF](https://arxiv.org/pdf/2305.19487), per prior notes).
  - Almohri et al. note incomplete information about "connectivity and availability of hosts" in dynamic networks ([PDF](https://yaogroup.cs.vt.edu/papers/TDSC-Attack-Graph-Probabilistic-Yao.pdf)).

**(b) Unobservable inputs, i.e. predicting the graph without full scanning. Strong but hardest.**
- Unknown vulnerabilities are a recognized problem with symbolic answers: k-zero-day safety counts the unknowns needed ([CPS-VO](https://archive.cps-vo.org/node/20275)); ZePro infers zero-day paths with a BN from intrusion evidence ([PSU](https://pure.psu.edu/en/publications/using-bayesian-networks-for-probabilistic-identification-of-zero-/)).
- Passive, non-intrusive inference of OS and services from traffic is established. It is "non-intrusive and undetectable" but needs a monitoring point ([Beverly PAM 2004](https://www.cl.cam.ac.uk/research/srg/netos/events/pam2004/papers/260.pdf)), and it degrades under encryption ([Laštovička & Husák 2023](https://is.muni.cz/publication/2276417/1-s2.0-S138912862300227X-main.pdf)).
- A learned hidden-state estimator on a formal attack language exists only as an unvalidated work-in-progress ([Johnson & Ekstedt, arXiv 2312.05666](https://arxiv.org/abs/2312.05666)).

**(c) Forecasting the next window. Conditional.**
- Attacker-progress forecasting on attack graphs is established: Băbălău & Nadeem report top-3 accuracy of 67.27% ([arXiv](https://arxiv.org/abs/2408.09888)); see also DeepAG ([TDSC 2023](https://doi.org/10.1109/tdsc.2022.3143551)) and Wang/Liu/Jajodia 2006 ([DOI](https://doi.org/10.1016/j.comcom.2006.04.001)).
- In dynamic-graph learning, a memorisation baseline (EdgeBank) is standard and often strong ([NeurIPS 2022 D&B](https://papers.nips.cc/paper_files/paper/2022/hash/d49042a5d49818711c401d34172f9900-Abstract-Datasets_and_Benchmarks.html), from prior notes).
- Learned cardinality estimators "cannot catch up with fast data updates and return large errors" under frequent updates ([Wang et al., PVLDB 14(9) 2021](https://arxiv.org/abs/2012.06743)). That is a direct warning for learned incremental maintenance.

**(d) Cross-network generalization. A requirement, not a value.**
- NAR evidence shows learned reasoners degrade out of distribution in size:
  - softmax attention "must disperse" as size grows ([ICML 2025](https://proceedings.mlr.press/v267/velickovic25a.html));
  - size-dependent local structure yields non-generalizing minima ([ICML 2021](https://proceedings.mlr.press/v139/yehudai21a.html)).

  Both are from prior notes. An exact engine has no such failure on known inputs.
- The real datasets have little topological diversity:
  - AIT-LDS v2 is 8 datasets from one small-enterprise testbed design, produced with model-driven engineering that can generate "an arbitrary number of datasets ... with variations of parameters" ([arXiv 2203.08580](https://arxiv.org/abs/2203.08580); [IEEE TDSC 2023, DOI 10.1109/tdsc.2022.3201582](https://doi.org/10.1109/tdsc.2022.3201582)).
  - In LANL, all labeled malicious authentications come from one simulated intrusion ([arXiv 2607.29390](https://arxiv.org/pdf/2607.29390), from prior notes).
  - Synthetic generators with realistic reachability and vulnerability inventories exist ([Palma & Bonomi, C&S 2025](https://doi.org/10.1016/j.cose.2025.104576)).

**(e) Speed and scale. Not defensible for deterministic derivation.**
- A logical attack graph "always has size polynomial to the network". It is generated "in quadratic time" from the MulVAL trace, and was generated "for fully connected networks of 1000 machines using a Pentium 4 CPU with 1GB of RAM" ([Ou, Boyer, McQueen, CCS 2006 PDF](https://cse.usf.edu/~xou/publications/ccs06.pdf); [DOI 10.1145/1180405.1180446](https://doi.org/10.1145/1180405.1180446)).
- Exact incremental engines exist and are fast: ThreatWeaver claims 740× with 100% MulVAL coverage ([ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586)); Saha CCS 2008 provides incremental MulVAL ([DOI](https://doi.org/10.1145/1455770.1455780)); DRed and Backward/Forward maintenance is in prior notes ([Motik et al. AIJ 2019](https://doi.org/10.1016/j.artint.2018.12.004)).
- The most-cited "learned is faster" precedent compares against **SMT-based synthesis**, an expensive search problem, not polynomial Datalog: "up to 490x faster than state-of-the-art SMT-based methods" with >93% of requirements met ([Beurer-Kellner et al., NeurIPS 2022](https://papers.nips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract-Conference.html)).
- **Probabilistic** reasoning over attack graphs is a different case:
  - ProbLog answers queries by weighted model counting over SDDs ([ProbLog](https://github.com/ML-KULeuven/problog)).
  - Bayesian attack graphs need dedicated exact and approximate inference ([TDSC 2017](https://doi.org/10.1109/tdsc.2016.2627033); [TOPS 2017](https://doi.org/10.1145/3105760)).
  - Scallop sells "asymptotically reduce[d] computational cost" with "relative accuracy guarantees" over exact probabilistic reasoning ([NeurIPS 2021](https://papers.nips.cc/paper_files/paper/2021/hash/d367eef13f90793bd8121e2f675f0dc2-Abstract.html), from prior notes).

**(f) Differentiability for downstream decisions. Secondary.**
- End-to-end, decision-focused learning is accepted at AAAI, including in security games:
  - "Melding the Data-Decisions Pipeline: Decision-Focused Learning for Combinatorial Optimization", AAAI 2019 ([DOI 10.1609/aaai.v33i01.33011658](https://doi.org/10.1609/aaai.v33i01.33011658));
  - "End-to-End Game-Focused Learning of Adversary Behavior in Security Games", AAAI 2020 ([DOI 10.1609/aaai.v34i02.5494](https://doi.org/10.1609/aaai.v34i02.5494)).
- Differentiability does not require a GNN replacing the engine:
  - DeepProbLog and Scallop make Datalog/ProbLog derivations differentiable ([DeepProbLog NeurIPS 2018](https://papers.nips.cc/paper_files/paper/2018/hash/dc5d637ed5e62c36ecb73b654b05ba2a-Abstract.html); [Scallop NeurIPS 2021](https://papers.nips.cc/paper_files/paper/2021/hash/d367eef13f90793bd8121e2f675f0dc2-Abstract.html)).
  - Bingo converts Datalog derivation graphs into Bayesian networks ([PLDI 2018 PDF](https://www.cis.upenn.edu/~mhnaik/papers/pldi18a.pdf)).
- Defender-side attack-graph planning in the hypergame and game literature assumes an exact, given graph ([agent_graph_context.md Q3](../../02_Agent攻击图%20超博弈%20方向建议/调研笔记/agent_graph_context.md)).

### Inferences
- **Core logic:** when all primitive facts are known, MulVAL is a deterministic, polynomial function. A learned model can at best equal it, so (d) and (e) alone cannot justify the paper. Every defensible condition is one in which **the input to the exact engine is not available or not trustworthy**: (a), (b), (c)-with-config-dynamics, and the hypergame "perceived graph". Learning therefore has to sit at, or be evaluated through, the **fact layer**.
- **(a) and (b) should be presented as one "partial-observation" model:**
  - Observed flows give an **under-approximation** of permitted hacl: only exercised connectivity appears in telemetry.
  - Firewall configuration, when available, gives an **over-approximation**.
  - IDS and log evidence gives noisy positive evidence for vulExists and execCode.
  - MulVAL on observed facts under-derives; MulVAL with permissive defaults over-derives. The learned model must beat **both** baselines and a **probabilistic-symbolic** baseline (priors on facts plus ProbLog/Scallop or BN inference over the exact derivation).
- **(e) can be rescued in only two ways:**
  - Reframe "cost" as **scanning or collection cost** (hosts scanned, or intrusive probes avoided, versus derived-fact F1). This is really (b).
  - Use **probabilistic** derivation, where amortized learned inference over loopy AND/OR graphs is plausibly faster than weighted model counting or exact BN inference. Measure that against Scallop/ProbLog, not against deterministic MulVAL.
- **(c)** is worthwhile only if the window-to-window change is driven by something the engine cannot see in advance: attacker actions in CybORG, host churn in LANL, patches or new CVE disclosures. Otherwise a persistence baseline (carry the last graph forward) will be very hard to beat. Report it.
- **(f)** is best used to motivate a soft or probabilistic derivation layer that a downstream hypergame or RL model can consume (calibrated probabilities for each derived fact), not a black-box GNN.

### Gaps
- No measured comparison exists of GNN inference latency against ThreatWeaver or incremental XSB on 10^5–10^6-node MulVAL graphs. The speed verdict rests on the published complexity and speed-up claims, not on a benchmark I ran.
- I did not find published statistics on how much MulVAL-relevant configuration (hacl, services, vulnerabilities) actually changes per time window in AIT-LDS, LANL or CAGE 2. This should be measured before committing to (c).

## Q3. Does the absence of components, prior work or preprocessing methods mean the direction is unsuitable? And the circularity risk

### Takeaway
Absence alone is not a negative signal. Accepted papers that opened new settings typically built the dataset, labels and baselines themselves:
- ProGraML, ICML 2021;
- CLRS, ICML 2022;
- D2A, ICSE-SEIP 2021;
- MimicNet, SIGCOMM 2021.

The missing telemetry-to-MulVAL preprocessing is consistent with the 2026 SoK's diagnosis: the field lacks a unifying AG–IDS framework. The real warning signs are different:
- **(1) Ill-posedness when facts are known.** The learning target is an exact function.
- **(2) Circularity.** Labels are MulVAL(extract(telemetry)), so the model can only re-learn the pipeline, and pipeline errors become invisible.
- **(3) Labels unobtainable on some datasets.** LANL has no vulnerability or configuration ground truth.

All three are avoidable by **privileged, independent ground truth** (testbed or IaC configuration, CybORG true state, synthetic generators), **controlled degradation of inputs**, and **external validation against realized attacks**.

### Cited Findings
**Precedents that built their own task, labels and baselines**
- ProGraML built a dataset of programs with data-flow-analysis labels. It argued that if ML cannot replicate such analyses, "it is insufficiently able to reason about programs" ([ICML 2021](https://proceedings.mlr.press/v139/cummins21a.html), from prior notes).
- CLRS built a unified benchmark for neural algorithmic reasoning ([ICML 2022](https://proceedings.mlr.press/v162/velickovic22a.html), from prior notes).
- D2A labels static-analyzer issues by differential analysis of versions before and after bug-fixing commits, because static analyzers have many false positives. Its repository concedes "the quality of the D2A dataset is bounded by the capacity of static analysis" ([arXiv 2102.07995](https://arxiv.org/abs/2102.07995); [ICSE-SEIP 2021 page](https://2021.icse-conferences.org/details/icse-2021-Software-Engineering-in-Practice/28/D2A-A-Dataset-Built-for-AI-Based-Vulnerability-Detection-Methods-Using-Differential-); [GitHub](https://github.com/ibm/D2A)).
- MimicNet argued that "at-scale evaluation of new data center network innovations is becoming increasingly intractable" and built a hybrid learned simulator ([SIGCOMM 2021 record](https://aminer.org/pub/61164b3191e011c58378e7a7/mimicnet-fast-performance-estimates-for-data-center-networks-with-machine-learning); [DOI 10.1145/3452296.3472926](https://doi.org/10.1145/3452296.3472926)).
- Absence of a unifying framework is itself the SoK's headline gap ([arXiv 2603.08295](https://arxiv.org/abs/2603.08295)).

**Warning signs codified for ML in security**
- "Dos and Don'ts of Machine Learning in Computer Security" (Arp et al.), USENIX Security 2022, Distinguished Paper. It studied 30 papers from top-tier security venues ([USENIX](https://www.usenix.org/conference/usenixsecurity22/presentation/arp); [arXiv 2010.09470](https://arxiv.org/abs/2010.09470)). From the PDF text:
  - **P2 Label Inaccuracy:** "ground-truth labels ... are inaccurate, unstable, or erroneous". Labeled 10% present. Recommendation: "labels should be verified whenever possible", and "instances with uncertain labels must not be removed from the test data".
  - **P6 Inappropriate Baseline:** labeled 20% present.
  - **P9 Lab-Only Evaluation:** labeled 47% present. Recommendation: account for "temporal and spatial relations of the data" and analyze "runtime and storage constraints".
  - "Each paper suffers from at least three of the pitfalls".
- Learned-optimizer critiques: earlier learned query optimizers showed "few practical gains due to substantive training overhead, inability to adapt to changes, and poor tail performance" ([Bao, SIGMOD 2021](https://people.csail.mit.edu/tatbul/publications/bao_sigmod21.pdf)). Learned cardinality estimators fail under frequent updates ([PVLDB 2021](https://arxiv.org/abs/2012.06743)).

**Where independent ground truth exists**
- **CybORG/CAGE.** The true network state can be pulled at any time with `get_agent_state`. The docs say this "should not be made available to the agents, as it contains the ground truth of the environment" ([CAGE 4 debugging docs](https://cage-challenge.github.io/cage-challenge-4/pages/tutorials/02_Looking_Around/5_Debugging_Tools); [wrappers](https://cage-challenge.github.io/cage-challenge-4/pages/tutorials/02_Looking_Around/3_Wrappers)).
  - This is documented for CAGE 4. The CAGE 2 README describes only blue's event-based observations ([CAGE 2 GitHub](https://github.com/cage-challenge/cage-challenge-2)).
- **AIT-LDS v2.** Generated by model-driven engineering with automatic labeling ([arXiv 2203.08580](https://arxiv.org/abs/2203.08580)), so testbed configuration is in principle known independently of the logs.
- **LANL.** Malicious labels are concentrated in one simulated intrusion ([arXiv 2607.29390](https://arxiv.org/pdf/2607.29390), from prior notes). I found no host-vulnerability data for LANL (see Gaps).
- **Synthetic generators.** They supply known reachability and vulnerability inventories ([Palma & Bonomi, C&S 2025](https://doi.org/10.1016/j.cose.2025.104576)).
- **Checker-verified predictions as an accepted protocol.** Typilus runs the type checker on each prediction: "95%" of its predictions type-check, and mypy flagged about 22% ([arXiv 2004.10657](https://arxiv.org/abs/2004.10657); [PLDI 2020](https://pldi20.sigplan.org/details/pldi-2020-papers/37/Typilus-Neural-Type-Hints)).

### Inferences
- **The "stitching" impression** is expected for a systems-security paper. Bao combines a tree CNN with Thompson sampling on top of an existing optimizer (my paraphrase), and it still won a SIGMOD best paper ([award list](https://sigmodconf.hosting.acm.org/2021/sigmod_best_papers.shtml)). Novelty is judged on the **problem formulation and the evaluation that isolates value**, not on the components.
- **Four circularity configurations, and which to use** (T = telemetry, E = the researcher's extractor, F* = privileged true facts, M = MulVAL/ThreatWeaver):

  | Configuration | Input | Label | What the model learns | Use |
  |---|---|---|---|---|
  | C1 | E(T) | M(E(T)) | Datalog emulation only | Valid only as a sanity or "capability" test, ProGraML-style. Exact incremental engines dominate it, so it must not be the headline. |
  | C2 | T | M(E(T)) | Extractor plus MulVAL | Circular. The model's ceiling is the pipeline, and pipeline errors are invisible (Arp P2). Avoid as the main result. |
  | C3 | T, or a degraded or partial E(T) | M(F*) | Recovery of the true graph from partial evidence | Non-circular. F* comes from CybORG true state, AIT testbed specs or IaC, or synthetic generators. This is the recommended headline. |
  | C4 | any | Realized compromises | Recall of actually compromised hosts or privileges (AIT attack labels, CybORG red's actual footholds) | External validity. Shows that derived facts matter for security, not only that they match MulVAL. |
- **Mandatory baselines to defuse "inappropriate baseline" (Arp P6):**
  - M on observed facts (under-derivation);
  - M with permissive defaults (over-derivation);
  - M on heuristically imputed facts (subnet-level hacl closure; service- or CPE-prior vulnerabilities);
  - probabilistic-symbolic inference: priors with ProbLog, Scallop or BN over M's derivation graph;
  - ThreatWeaver on the same logs;
  - a persistence baseline for the temporal setting.
- **The direction is unsuitable only if** the researcher insists on C1 or C2 as the main claim, or on datasets where F* cannot be obtained, such as LANL without a synthetic vulnerability overlay. In that case the absence of prior work would be a symptom of ill-posedness, not of opportunity.

### Gaps
- I did not verify whether the CAGE 2 CybORG version exposes the same `get_agent_state` true-state API as CAGE 4. Earlier CybORG versions are believed to, but this is unconfirmed here.
- I did not verify whether AIT-LDS v2 releases per-host software versions or vulnerability inventories needed for vulExists. Model-driven generation implies they exist in the testbed definitions, but release is unconfirmed.
- I found no LANL host-vulnerability data. Any LANL vulExists facts would be synthetic, which must be disclosed.

## Q4. Accepted "learned surrogate of an exact or symbolic tool" papers in analogous fields, and their winning arguments

### Takeaway
Accepted surrogate papers win with one of three arguments:
- **(A) The exact tool is expensive.** NP-hard search or large-scale simulation: Beurer-Kellner (490× vs SMT), MimicNet (>100× vs packet simulation), GNS and GraphCast (learned simulators).
- **(B) The exact tool lacks its inputs**, and learning supplies them while the exact tool verifies or consumes them: Typilus with type checkers, Bao and learned cardinality estimation with optimizers, Bingo's probabilistic layer on Datalog alarms.
- **(C) Learning steers an exact solver that keeps its guarantees:** NeuroCore in CDCL, Bao's hints.

I found no accepted example of replacing a **polynomial, exact, input-complete** symbolic engine with a neural approximation for production use. NAR and ProGraML-style papers do this only as a scientific capability test. For MulVAL, arguments (B) and (C) fit; argument (A) applies only to probabilistic derivation.

### Cited Findings
**Argument A: the exact tool is expensive**
- **"Learning to Configure Computer Networks with Neural Algorithmic Reasoning"**, NeurIPS 2022. "up to 490x faster than state-of-the-art SMT-based methods", satisfying >93% of requirements on average ([proceedings](https://papers.nips.cc/paper_files/paper/2022/hash/04cc90ec6868b97b7423dc38ced1e35c-Abstract-Conference.html), from prior notes).
- **"MimicNet: fast performance estimates for data center networks with machine learning"**, SIGCOMM 2021.
  - It keeps one cluster in exact packet-level simulation and approximates the other N−1 with learned models.
  - "over two orders of magnitude speedup", with tail FCT, throughput and RTT "within 5% of the true results".
  - Follow-up work criticizes its long per-configuration training and its uniformity assumptions.
  - Sources: [search record](https://aminer.org/pub/61164b3191e011c58378e7a7/mimicnet-fast-performance-estimates-for-data-center-networks-with-machine-learning); [GitHub](https://github.com/eniac/MimicNet); [DOI](https://doi.org/10.1145/3452296.3472926).
- **"Learning to Simulate Complex Physics with Graph Networks"**, ICML 2020 (PMLR 119:8459–8468). It generalizes "to different initial conditions, thousands of timesteps, and at least an order of magnitude more particles at test time" ([PMLR](https://proceedings.mlr.press/v119/sanchez-gonzalez20a.html)).
- **"Learning skillful medium-range global weather forecasting"** (GraphCast), *Science* 382:1416–1421, 2023. It "significantly outperforms the most accurate operational deterministic systems on 90% of 1380 verification targets" ([arXiv 2212.12794](https://arxiv.org/abs/2212.12794); [catalog record](https://bvbvf1.bib-bvb.de/vufind/PrimoRecord/cdi_proquest_miscellaneous_2889993719)). The comparator, numerical weather prediction, is itself approximate and expensive.

**Argument B: the exact tool lacks inputs; learning supplies them, the exact tool verifies**
- **"Typilus: Neural Type Hints"**, PLDI 2020.
  - Predicts missing type annotations. It "confidently predicts types for 70% of all annotatable symbols", and its predictions "type check 95% of the time".
  - The optional type checker filters predictions (mypy flagged about 22%).
  - Sources: [arXiv 2004.10657](https://arxiv.org/abs/2004.10657); [PLDI page](https://pldi20.sigplan.org/details/pldi-2020-papers/37/Typilus-Neural-Type-Hints).
  - This is the closest structural analogue to "learned primitive facts + exact MulVAL check".
- **"Bao: Making Learned Query Optimization Practical"**, SIGMOD 2021, Best Paper (Data Management track).
  - Bao works **on top of** the existing optimizer, using per-query hints chosen by a tree CNN plus Thompson sampling.
  - Its motivation is that earlier learned optimizers showed "few practical gains".
  - Sources: [PDF](https://people.csail.mit.edu/tatbul/publications/bao_sigmod21.pdf); [SIGMOD 2021 best papers](https://sigmodconf.hosting.acm.org/2021/sigmod_best_papers.shtml); [DOI 10.1145/3448016.3452838](https://doi.org/10.1145/3448016.3452838).
  - Context: Neo, a full learned optimizer, is in PVLDB 2019 ([DOI 10.14778/3342263.3342644](https://doi.org/10.14778/3342263.3342644)).
- **"Are We Ready For Learned Cardinality Estimation?"**, PVLDB 14(9) 2021, VLDB 2021 Best EA&B Paper. Learned estimators are more accurate on static data but have "high training and inference costs", fail under fast updates, and are "often unpredictable" ([arXiv 2012.06743](https://arxiv.org/abs/2012.06743)). In this analogy, cardinalities play the role of uncertain inputs that learning supplies to an exact optimizer.
- **"User-Guided Program Reasoning using Bayesian Inference"** (Bingo), PLDI 2018.
  - It converts Datalog derivation graphs into Bayesian networks, so that each alarm's confidence is a marginal probability updated by user feedback.
  - It was evaluated on Java datarace and Android taint analyses.
  - Sources: [PDF](https://www.cis.upenn.edu/~mhnaik/papers/pldi18a.pdf); [PLDI page](https://pldi18.sigplan.org/details/pldi-2018-papers/47/User-Guided-Program-Reasoning-using-Bayesian-Inference).
  - It is the PL analogue of "probabilistic logical attack graph from MulVAL's derivation".
- **D2A** (ICSE-SEIP 2021): an accepted dataset paper whose labels come from a symbolic analyzer, explicitly bounded by that analyzer ([arXiv](https://arxiv.org/abs/2102.07995)).

**Argument C: learning steers an exact solver**
- **"Guiding High-Performance SAT Solvers with Unsat-Core Predictions"** (NeuroCore), SAT 2019 (LNCS chapter, [DOI 10.1007/978-3-030-24258-9_24](https://doi.org/10.1007/978-3-030-24258-9_24)).
  - Periodic neural reprioritization makes MiniSat solve 10% more SAT-COMP 2018 problems, Glucose 11% more and Z3 6% more.
  - The authors chose to "complement" rather than replace the heuristics.
  - Source: [arXiv 1903.04671](https://arxiv.org/abs/1903.04671).
- **"Algorithms with predictions"** (Mitzenmacher, Vassilvitskii), *Communications of the ACM*, 2022 ([DOI 10.1145/3528087](https://doi.org/10.1145/3528087)). A book chapter is in *Beyond the Worst-Case Analysis of Algorithms* ([DOI 10.1017/9781108637435.037](https://doi.org/10.1017/9781108637435.037)). This is the theory framing for learning-augmented exact procedures: good predictions improve performance, and guarantees hold when predictions are poor.

**Capability-test papers (scientific rather than practical)**
- NeuroSAT (ICLR 2019), the NAR line, CLRS and ProGraML argue "can a network learn reasoning X" and OOD generalization, not deployment over the exact tool ([neurosymbolic_incremental.md Q3, Q7](../../01_ML逻辑攻击图%20OpenReview%20相关工作调研/调研笔记/neurosymbolic_incremental.md)).

### Inferences
- MulVAL with known inputs is polynomial, exact and fast, with exact incremental engines available. Argument A therefore does not transfer to deterministic MulVAL.
- Argument B transfers directly. Map **Typilus ↔ predicted primitive facts verified by MulVAL** and **Bao/cardinality ↔ learned uncertain inputs fed to an exact engine**. Bingo maps to **probabilistic derived facts on MulVAL's derivation graph**.
- Argument C transfers as "learning prioritizes which hosts to scan or which facts to confirm". This is active fact acquisition under a scan budget, an attractive secondary contribution.
- Argument A does transfer to **probabilistic** MulVAL. Exact probabilistic inference is expensive (weighted model counting; dedicated BAG inference papers), so an amortized GNN can be compared with Scallop/ProbLog/BN in the MimicNet/Beurer-Kellner format: speed-up plus accuracy gap.
- The learned-cardinality critique (PVLDB 2021) is the reviewer argument most likely to be raised against learned *incremental* reasoning. Pre-empt it with drift and update-frequency experiments.

### Gaps
- I did not verify a learned Datalog/Soufflé surrogate in PL venues. Prior notes also found none.
- I did not verify the exact GraphCast evaluation protocol (which analysis each model was scored against). It is not used as evidence for circularity handling.
- LambdaNet (ICLR 2020, neural type inference) was not verified in Crossref. It is omitted as evidence.

## Q5. Candidate framings for the first paper: contributions, experiments, novelty risk, venues

### Takeaway
The strongest first paper combines **F1 (attack-graph completion under partial observability)** as the task, **F4 (learned fact grounding + exact MulVAL derivation)** as the method, and the **F5 benchmark** as an artifact. F2 (calibrated probabilities) is an extension. F3 (forecasting) should be an experiment, not the headline. Pure "GNN emulates MulVAL on known facts" (the C1 setting) should appear only as a sanity check. Venue tiers below are from the earlier verified CCF 7th-edition notes.

### Cited Findings
- **Venue tiers** (CCF 7th edition, 2026-03-31; from [venue_landscape.md](../../01_ML逻辑攻击图%20OpenReview%20相关工作调研/调研笔记/venue_landscape.md) and [verification_venues_priorwork.md](../../01_ML逻辑攻击图%20OpenReview%20相关工作调研/调研笔记/verification_venues_priorwork.md), citing the [official CCF PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)):
  - A conferences: CCS, S&P, USENIX Security, NDSS, AAAI, NeurIPS, ICML, ICLR (new A), KDD.
  - B conferences: ACSAC, RAID, ESORICS, DSN, UAI, AAMAS. IJCAI moved down to B.
  - C conferences: EuroS&P, AsiaCCS.
  - Journals: TIFS and TDSC are A; ACM TOPS and Computers & Security are B (per [scoping_venues.md](../../02_Agent攻击图%20超博弈%20方向建议/调研笔记/scoping_venues.md)).
  - Only full or regular papers count, not workshops or short papers ([CCF notice](https://www.ccf.org.cn/Academic_Evaluation/By_category/)).
- **Prior attack-graph venues:**
  - DSN: Xie et al. 2010 ([PDF](https://cse.usf.edu/~xou/publications/dsn10.pdf)).
  - ACSAC: Ou et al. 2009 ([TR](https://www.cs.ksu.edu/~xou/publications/tr_ou_1108.pdf)).
  - TDSC: k-zero-day (2014); Poolsappasit (2012) ([DOI](https://doi.org/10.1109/tdsc.2011.34)); DeepAG (2023).
  - TIFS: ZePro (2018) ([DOI](https://doi.org/10.1109/TIFS.2018.2821095)); SPGNN-API (2024).
  - CCS: MulVAL logical attack graphs (2006) ([DOI](https://doi.org/10.1145/1180405.1180446)); incremental MulVAL (2008).
  - C&S: ThreatWeaver (2026); vulnerable network generator (2025).
- **Neuro-symbolic precedents at AAAI** (decision-focused learning) and at NeurIPS (Scallop, DeepProbLog): see the Q2 links.

### Inferences
**F1. "Logical attack-graph completion under partial observability" (recommended task)**
- **Problem.** Given telemetry for window t (flows, auth and process logs, alerts) and a partial scan (a subset of hosts with known services and vulnerabilities), predict the complete MulVAL graph. That means primitive facts (hacl, vulExists, networkServiceInfo and similar) plus derived facts (netAccess, execCode and similar) and their AND/OR derivations, as they would be under the true configuration F*.
- **Contributions:**
  - (1) A formal observation model: flows ⊆ permitted hacl; scanned hosts are fully observed; alerts are noisy evidence. Specify when an exact engine provably under- or over-derives.
  - (2) A model that imputes primitive facts and is trained through a soft relaxation of MulVAL rules. Outputs are made MulVAL-consistent by running exact MulVAL/ThreatWeaver on the imputed facts, so every output graph is a valid derivation (Typilus pattern).
  - (3) A scan-budget analysis: derived-fact F1 against the fraction of hosts scanned, and active selection of which hosts to scan (NeuroCore/Bao "steering" pattern).
- **Experiments:**
  - Datasets:
    - CybORG CAGE 2 or 4: true state as F*, red and blue observations as partial evidence (the hypergame perceived-graph link).
    - AIT-LDS v2: testbed specification as F*, logs as T.
    - Synthetic networks from the Palma & Bonomi generator, for scale and topology diversity, with controlled fact deletion and flipping.
    - LANL, only with a disclosed synthetic vulnerability overlay.
  - Metrics: per-predicate precision and recall against M(F*); graph-edit distance on the AND/OR graph; calibration (ECE) if probabilities are output; recall of realized compromises (C4).
  - Baselines: M(observed), M(permissive), M(heuristic imputation), ProbLog or Scallop with fact priors, ThreatWeaver, and a GNN that predicts derived facts directly (to show the value of exact derivation).
  - Ablations: no telemetry; no exact derivation layer; scan-budget sweep; OOD topology sizes.
- **Novelty risk: medium-low.** Neighbors are Almohri TDSC (uncertain connectivity, symbolic), k-zero-day, ZePro, Wang/Liu/Jajodia 2006 (hypothesizing missing alerts), Bargury 2017 (flows → firewall), and the Johnson & Ekstedt WIP. None learns MulVAL-level completion from telemetry. A late-2026 unindexed paper cannot be excluded.
- **Venues:**
  - First choice: TDSC or TIFS (A), which have a long attack-graph history.
  - Ambitious: CCS, NDSS or USENIX Security (A), which need a strong real-world case such as CybORG/AIT plus a realistic scan-cost story.
  - Safer: ACSAC, RAID or DSN (B).
  - ML-side: AAAI (A), under the neuro-symbolic and security-application keywords.

**F2. "Calibrated probabilistic logical attack graphs from uncertain telemetry"**
- **Problem.** Output P(derived fact | telemetry) with calibrated uncertainty, which is the natural input for hypergame or RL defenders.
- **Contributions:**
  - (1) Learned fact-probability grounding from telemetry, replacing the CVSS or hand-set priors of NIST IR 7788 and DSN 2010.
  - (2) Exact probabilistic derivation (Scallop/ProbLog provenance over the MulVAL program) as the reference.
  - (3) An amortized GNN on the AND/OR graph that approximates (2) much faster on large graphs. Here the speed argument is legitimate (argument A).
- **Experiments:**
  - Calibration (ECE, Brier) against realized compromises and against M(F*).
  - Speed and accuracy against Scallop/ProbLog/BN inference as graph size grows (the MimicNet/Beurer-Kellner reporting format).
  - Robustness to cycles in MulVAL graphs.
- **Novelty risk: medium.** The Ou-group lineage (ACSAC 2009, DSN 2010, NIST IR 7788, Almohri TDSC), the BAG line (Poolsappasit TDSC 2012; TOPS/TDSC 2017), Vitale et al. CSR 2026 (traffic evidence updating BAG tables) and Bingo (PLDI 2018) all pre-empt "probabilistic logical attack graph" as such. The novelty must be learned grounding from telemetry plus amortized inference at scale.
- **Venues:** TDSC or TIFS; ACSAC or DSN; UAI (B) or AAAI (A) for the inference contribution.

**F3. "Forecasting next-window logical attack graphs"**
- **Problem.** Predict the derived facts of window t+1 from windows ≤ t.
- **Risks:**
  - Configuration rarely changes in AIT and CAGE, so persistence is a strong baseline (the EdgeBank lesson).
  - Attacker-progress forecasting is already published (Băbălău & Nadeem; DeepAG; Wang/Liu/Jajodia 2006).
  - Learned models are known to lag under frequent updates (PVLDB 2021).
- **Where it is defensible:** forecasting changes driven by host churn (LANL), patch or CVE disclosure streams, or adversary actions (CybORG), measured against persistence plus exact recomputation on extrapolated facts.
- **Novelty risk: medium-high as a standalone paper.** It fits as an experiment section of F1 or F2.
- **Venues:** RAID or ACSAC; TDSC.

**F4. "Neuro-symbolic grounding: learned telemetry→fact extraction with exact MulVAL derivation" (recommended method)**
- **Idea.** Move all learning to the fact layer and keep MulVAL/ThreatWeaver exact for derivation. Train the grounding model end-to-end from **derived-level or outcome-level supervision** through a differentiable relaxation, in the DeepProbLog and Scallop style of learning from query labels. Examples of such supervision are AIT attack labels and CybORG compromised-host signals.
- **Contributions:**
  - (1) Outputs that are sound by construction: every edge is a MulVAL derivation.
  - (2) Training that needs fewer fact-level labels.
  - (3) A downstream-ready, differentiable interface for the hypergame follow-up (each player's observation set yields that player's perceived graph).
- **Experiments:** as in F1, plus:
  - learning-from-derived-labels against fact-supervised training;
  - consistency: the share of outputs that are valid MulVAL graphs (100% by construction) versus a pure GNN generator;
  - a downstream decision experiment, such as a defender policy in CybORG using the predicted graph against the true graph.
- **Novelty risk: low-medium.** No telemetry-to-MulVAL learned grounding was found. Reviewers may still call it engineering unless the weak-supervision result or a soundness guarantee is shown.
- **Venues:** AAAI (A; security plus neuro-symbolic keywords); TDSC or TIFS; CCS or NDSS if the real-data evaluation is strong.

**F5. "Benchmark and task paper: telemetry-paired logical attack graphs across real and synthetic networks"**
- **Artifact.** For each time window: telemetry, privileged true facts F*, observed facts E(T), and MulVAL/ThreatWeaver graphs M(F*) and M(E(T)). Sources are CybORG (true versus observed), AIT-LDS v2 (8 datasets, regenerable by model-driven engineering), LANL (with a disclosed synthetic vulnerability overlay) and a synthetic generator for scale.
- **Tasks:** fact extraction, completion, derived-fact prediction, forecasting.
- **Baselines:** the symbolic, probabilistic-symbolic and learned baselines listed under F1.
- **Novelty risk: low.** No such benchmark was found; prior notes found no MulVAL ground truth per time step in any agent range. Acceptance risk is higher: security venues want a method or finding as well.
- **Venues:** NeurIPS Datasets & Benchmarks. It is CCF-A by venue, but whether the track counts as a "正式长文" depends on local policy, per prior notes. Alternatives are ACSAC or RAID (B), C&S (B), or the CSET workshop (not CCF). Best used as a co-contribution of F1 or F4 rather than alone.

**Recommended composition for the first paper**
- **Title direction:** "Learning to complete logical attack graphs from partial telemetry".
  - Task: F1.
  - Method: F4, with an F2-style calibrated output head.
  - Artifact: the F5 benchmark subset (CybORG plus AIT plus synthetic).
  - F3 appears as one experiment.
  - The C1 emulation result appears only as a sanity check.
- **Headline claims to aim for** (to be measured, not yet evidence):
  - (i) Under realistic scan budgets, derived-fact recall and precision against M(F*) significantly exceed MulVAL/ThreatWeaver on the observed facts.
  - (ii) The approach beats probabilistic-symbolic baselines that use hand-set priors.
  - (iii) Outputs are MulVAL-sound by construction.
  - (iv) Predicted graphs give downstream defenders most of the value of true graphs.
- **Hypergame link.** Perceived game of player i = completion from player i's observation set. The same model yields attacker and defender subjective graphs, which directly sets up the follow-up paper.

### Gaps
- All headline claims above are hypotheses. No experiment was run.
- I did not verify whether CybORG CAGE 2's action and observation model maps cleanly to MulVAL predicates (exploits per service and port suggest it does), or how many distinct vulnerability types it encodes.
- I did not verify how many distinct configurations AIT-LDS v2's model-driven generator can produce beyond the 8 released datasets.
- The NeurIPS D&B CCF-counting policy depends on the institution and was not resolved here.
