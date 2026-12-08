# Security-venue prior work: ML/agent-based generation of MulVAL-style logical attack graphs and incremental/dynamic attack-graph updates

Scope note (for the report writer): this covers security conferences and journals plus closely related venues (KDD, ICDCS, MDPI, CCIS) where the security-community work actually appears. OpenReview ML venues are covered by a separate researcher. Discovery used web search, Crossref, OpenAlex, the arXiv API, PyPI, and the GitHub API. dblp and ScienceDirect blocked automated access, so I could not read Elsevier abstracts and full texts directly. In those cases the claims come from search-engine snippets of the publisher page and are marked as such. "Verified" means the title, authors, venue and DOI were confirmed through Crossref/OpenAlex or the publisher's own page.

## Q1. Where was ThreatWeaver published, and what other incremental/dynamic attack-graph generation work exists?

### Takeaway
ThreatWeaver is almost certainly the tool from Gao, Qiu, Sun, Cheng and Yin, "Scalable logical attack graph generation for enterprise networks through endpoint data", *Computers & Security* vol. 169, art. 104982 (2026). The match is strong but inferred: the PyPI summary matches the paper's title, but the README does not cite the paper. It is a symbolic, attack-function-based incremental generator that claims full coverage of MulVAL's inferences. Other incremental or dynamic attack-graph work exists, all of it symbolic or algorithmic rather than learned: Saha's incremental MulVAL (CCS 2008), Boudermine et al. (Computer Networks 2023), Palma & Angelini (LNCS 2024 / IJIS 2025), Saint-Hilaire et al. (JISA 2025), MAGD (Computer Networks 2023), Yang et al. (Sci. Reports 2026), and the time-independent graphical security models of Enoch et al.

### Cited Findings
**ThreatWeaver (the baseline)**
- **"Scalable logical attack graph generation for enterprise networks through endpoint data"**: Chengliang Gao, Jing Qiu, Yifei Sun, Du Cheng, Lihua Yin. *Computers & Security*, vol. 169, article 104982, issue dated Oct 2026. Status: published (journal). DOI verified via Crossref: [10.1016/j.cose.2026.104982](https://doi.org/10.1016/j.cose.2026.104982). Publisher page: [ScienceDirect S0167404826001586](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586). ACM DL mirror: [dl.acm.org/doi/10.1016/j.cose.2026.104982](https://dl.acm.org/doi/10.1016/j.cose.2026.104982).
  - Abstract-level claims, from search snippets of the ScienceDirect page because the page itself returned HTTP 403 to me:
    - The motivation is that current logical attack-graph technology "struggles with real-time compromise propagation analysis in dynamic networks due to scalability and latency constraints".
    - ThreatWeaver is "attack-function-based" and incrementally models compromise propagation from endpoint logs (streaming audit logs plus static host configuration logs).
    - It has three modules: dynamic environment awareness, incremental attack-graph generation, and SOC-aware attack-path queries. Generation is split into "local update" and "timely query" components.
    - Reported results: up to 740× faster generation with 100% coverage of MulVAL's inference results. The evaluation used 1.2 TB of endpoint logs collected over 7 days from 1,011 hosts. The authors also claim to fix MulVAL's handling of special and Unicode characters.
    - Sources for these claims: [ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586) and [ACM DL](https://dl.acm.org/doi/10.1016/j.cose.2026.104982).
  - Overlap with the researcher's problem: this is the same task, incremental MulVAL-equivalent logical attack-graph generation in a changing network. The method is symbolic (rule and attack-function triggering) with no learning. As a baseline it is very strong on exactness (it claims full MulVAL coverage).
- **PyPI package `threat-weaver`**: v1.0.0, uploaded 2025-10-31 (v0.7.14 on 2025-07-14). The summary reads "A Scalable Logical Attack Graph Generation Approach". The package author is listed as "GchlDev" with a qq.com email, and the GitHub link is [github.com/GchlDev/ThreatWeaver](https://github.com/GchlDev/ThreatWeaver) — [PyPI JSON](https://pypi.org/pypi/threat-weaver/json).
- **GitHub README** ([GchlDev/ThreatWeaver](https://github.com/GchlDev/ThreatWeaver); repo created 2025-07-14, last pushed 2025-10-31, 2 stars):
  - It describes "an extensible logical attack-graph generation and analysis tool that supports customizable and pluggable interaction rules", designed "to overcome the limitations of static tools like MulVAL, which struggle to incrementally generate attack graphs in dynamic environments".
  - It ships `3H1G.P`, a benchmark in MulVAL input format, and `interaction.yaml`, which holds the rules corresponding to MulVAL's interaction model.
  - The README does not cite a paper.
- **Same research group:** Dongyang Zheng, Chengliang Gao, Jiaxu Xing, Ximing Chen, Rongrong Chen, Jing Qiu, "Dynamic Analysis of Attack Paths Based on Bayesian Attack Graph", Communications in Computer and Information Science (Springer), 2025. Status: published (proceedings). [10.1007/978-981-96-4506-0_4](https://doi.org/10.1007/978-981-96-4506-0_4) (found via OpenAlex).
- **Likely conceptual ancestor of "attack functions":** Kengo Zenitani, "From attack graph analysis to attack function analysis", *Information Sciences*, 2023. Status: published. [10.1016/j.ins.2023.119703](https://doi.org/10.1016/j.ins.2023.119703) (verified via Crossref; I could not retrieve the abstract).
- **Name collision to avoid:** a different "ThreatWeaver: Automated Kill Chain Generator" (Belluccini et al., 2025, built on MITRE ATT&CK and graph theory) appears in NATO STO proceedings MP-IST-209. It is unrelated to the pip package. Sources: [NATO STO PDF](https://publications.sto.nato.int/publications/STO%20Meeting%20Proceedings/STO-MP-IST-209/MP-IST-209-L-08.pdf), [author page](https://pietrotedeschi.github.io/publication/belluccini-2025-threatweaver).

**Incremental, dynamic and scalable logical attack-graph generation**
- **"Extending logical attack graphs for efficient vulnerability analysis"**: Diptikalyan Saha. ACM CCS 2008. Status: published. [10.1145/1455770.1455780](https://doi.org/10.1145/1455770.1455780). It extends MulVAL and presents an incremental algorithm, based on incremental tabled evaluation in XSB, that recomputes the attack graph when its inputs change. Sources: [search summary of the paper](https://static.aminer.org/pdf/20170130/pdfs/ccs/rqpjypfdv8njlaorzbatu70v91q2ccwf.pdf), [ResearchGate](https://www.researchgate.net/publication/221609096_Extending_logical_attack_graphs_for_efficient_vulnerability_analysis).
  - Overlap: this is the original incremental MulVAL, exact and symbolic. It predates 2015 but is the essential citation for "incremental MulVAL".
- **"A scalable approach to attack graph generation"**: Xinming Ou, Wayne F. Boyer, Miles A. McQueen. ACM CCS 2006. [10.1145/1180405.1180446](https://dl.acm.org/doi/abs/10.1145/1180405.1180446). This is the MulVAL logical-attack-graph paper. It shows the graph's size is polynomial in the network size. [PDF](https://cse.usf.edu/~xou/publications/ccs06.pdf). Foundational, pre-2015.
- **"Dynamic logic-based attack graph for risk assessment in complex computer systems"**: Antoine Boudermine, Rida Khatoun, Jean-Henri Choyer. *Computer Networks*, 2023. Status: published. [10.1016/j.comnet.2023.109730](https://doi.org/10.1016/j.comnet.2023.109730) (verified via Crossref).
  - The related thesis models system evolution over time with dynamic attack graphs: [thesis DOI](https://doi.org/10.70675/d63bf590zdca5z4b16za7d2z9aaf3262a7c5).
  - Overlap: a logic-based attack graph that evolves over time. Symbolic, not learned.
- **"It is Time To Steer: A Scalable Framework for Analysis-Driven Attack Graph Generation"**: Alessandro Palma, Marco Angelini. Springer LNCS, 2024. Status: published. [10.1007/978-3-031-70903-6_12](https://doi.org/10.1007/978-3-031-70903-6_12) (verified via Crossref). Yang et al. (2026) cite it as ESORICS 2024 and describe it as supporting dynamic updates ([PMC](https://pmc.ncbi.nlm.nih.gov/articles/PMC12910045/)). I did not open the LNCS volume itself to confirm the ESORICS volume.
- **"Progressive attack graph: a technique for scalable and adaptive attack graph generation"** (StatAG): Alessandro Palma, Claudio Cicimurri, Marco Angelini. *International Journal of Information Security* 24, art. 212, 2025. Status: published. [10.1007/s10207-025-01125-w](https://doi.org/10.1007/s10207-025-01125-w).
  - The abstract says existing techniques "poorly capture the dynamic evolution of network structures". StatAG lets the analyst query before generation completes, using progressive and statistical analysis (Crossref abstract).
  - Overlap: addresses timeliness and adaptivity under change. Algorithmic, not learned.
- **"A real-time automated attack-defense graph generation approach"**: Kéren A. Saint-Hilaire, Christopher Neal, Frédéric Cuppens, Nora Boulahia-Cuppens, Francesca Bassi, Makhlouf Hadji. *Journal of Information Security and Applications*, 2025. Status: published. [10.1016/j.jisa.2025.104266](https://doi.org/10.1016/j.jisa.2025.104266).
  - Related: "Attack-Defense Graph Generation: Instantiating Incident Response Actions on Attack Graphs", IEEE TrustCom 2024: [10.1109/trustcom63139.2024.00063](https://doi.org/10.1109/trustcom63139.2024.00063).
  - Related preprint: "Ontology-based Attack Graph Enrichment" (arXiv 2022): [10.48550/arxiv.2202.04016](https://doi.org/10.48550/arxiv.2202.04016).
- **"MAGD: Minimal Attack Graph Generation Dynamically in Cyber Security"**: Maryam Mohammadzad, Jaber Karimpour, Farnaz Mahan. *Computer Networks*, 2023. Status: published. [10.1016/j.comnet.2023.110004](https://doi.org/10.1016/j.comnet.2023.110004).
- **"A self-evolution cyber attack scheme generation system for cybersecurity evaluation"**: Mingsheng Yang, Yan Jia, Yangyang Mei, Jie Yang, Weihong Han, Jiawei Zhang, Zhuocheng Yu. *Scientific Reports* 16, art. 6451, 2026. Status: published. [10.1038/s41598-026-37012-0](https://doi.org/10.1038/s41598-026-37012-0); [PMC full text](https://pmc.ncbi.nlm.nih.gov/articles/PMC12910045/).
  - Method: Datalog rules on XSB build the attack graph. A "self-evolution" mechanism watches vulnerability databases and network configuration, then does partial recomputation and graph merging instead of full rebuilds.
  - Comparison with MulVAL: the reachable-host results match MulVAL. Runtimes were 62 ms vs. 838 ms at 10 hosts and 58 s vs. 1073 s at 100 hosts, and MulVAL did not finish at 200 or 500 hosts.
  - It uses no LLM and no GNN.
  - Overlap: incremental MulVAL-like generation compared against MulVAL. This is a second symbolic competitor alongside ThreatWeaver.
- **"Distributed Attack Graph Generation"**: Kerem Kaynar, Fikret Sivrikaya. *IEEE TDSC* 13(5), 2016. Status: published. [10.1109/tdsc.2015.2423682](https://doi.org/10.1109/tdsc.2015.2423682). Overlap: addresses scalability of attack-graph generation.
- **"Time Independent Security Analysis for Dynamic Networks Using Graphical Security Models"**: Simon Yusuf Enoch, Jin B. Hong, Dong Seong Kim. IEEE TrustCom 2018. [10.1109/trustcom/bigdatase.2018.00089](https://doi.org/10.1109/trustcom/bigdatase.2018.00089).
  - Journal extension: "Security modelling and assessment of modern networks using time independent Graphical Security Models", *Journal of Network and Computer Applications*, 2019: [10.1016/j.jnca.2019.102448](https://doi.org/10.1016/j.jnca.2019.102448).
  - Earlier: "Security Modelling and Analysis of Dynamic Enterprise Networks", IEEE CIT 2016: [10.1109/cit.2016.88](https://doi.org/10.1109/cit.2016.88).
  - Overlap: security models over time-varying networks (HARM family), not MulVAL.
- **"Attack Graph Generation on HPC Clusters"**: Ming Li, John Hale. Springer CCIS, 2025. [10.1007/978-3-031-85638-9_9](https://doi.org/10.1007/978-3-031-85638-9_9); [arXiv 2508.12161](https://arxiv.org/pdf/2508.12161). Overlap: scalability through parallel computation.
- **"Generation and Dynamic Update of Attack Graphs in Cloud Providers Infrastructures"**: Pernelle Mensah, PhD thesis, 2019. [theses.fr DOI](https://doi.org/10.70675/b3f9e603z0433z41afzbd21z8ceb2c048bc6). Status: dissertation.
- **Incremental MulVAL via Differential Dataflow (code only):** the GitHub prototype [stefi19/DynamicAttackGraphs](https://github.com/stefi19/DynamicAttackGraphs) incrementally maintains a subset of MulVAL rules in Rust with Differential Dataflow.
  - Facts: `vulExists`, `hacl`, `firewallDeny`, `attackerLocated`. Derived: `execCode`, `ownsMachine`, `goalReached`.
  - It includes a full-recomputation baseline. The repo has a LaTeX paper draft but no published paper. Status: code only, not peer-reviewed.

### Inferences
- Exact incremental MulVAL-equivalent generation is established symbolic territory: Saha 2008, ThreatWeaver 2026, Yang et al. 2026, and the Differential Dataflow prototype. A GNN paper cannot claim novelty in "incremental logical attack-graph generation" as such. Its novelty has to come from learning: generalization to unseen topologies, amortized or constant-time inference, robustness to noisy or partial telemetry, or prediction ahead of observed state.
- ThreatWeaver's claims (740× speed-up, 100% MulVAL coverage) make it a hard baseline on speed and exactness. If the GNN is approximate, the evaluation must report fidelity to MulVAL derived facts, such as precision and recall per predicate (execCode, netAccess, etc.), alongside speed, and should argue an advantage ThreatWeaver structurally lacks.
- The "attack function" framing in ThreatWeaver probably descends from Zenitani (Inf. Sci. 2023). This is inferred from terminology only.

### Gaps
- I could not read ThreatWeaver's full text (paywalled; ScienceDirect returned 403). Its exact baselines, dataset names, and whether it models the predicates canAccessHost, principalCompromised and logInService remain unconfirmed.
- The link between the PyPI/GitHub package and the C&S paper is inferred: the summary matches the paper title and the GitHub handle "Gchl" plausibly stands for Gao Chengliang. No explicit citation exists in the repo.
- I did not open the Boudermine 2023 and MAGD 2023 abstracts. Their notes rest on titles and the thesis abstract.

## Q2. ML/GNN approaches that generate, approximate, complete or predict attack graphs or attack paths

### Takeaway
Several works learn to produce attack graphs or attack paths, and some compare against MulVAL. None that I found trains a GNN to predict MulVAL derived facts (execCode/netAccess/…) from primitive facts (vulExists/hacl/networkServiceInfo) and update them incrementally. The nearest neighbors are:
- Koo et al. 2022 (ML trained on generated attack graphs to emit attack graphs from topology and system info; MDPI Electronics);
- SPGNN-API (IEEE TIFS 2024; GNN attack-path identification compared to MulVAL);
- the GNN+Bayesian industrial attack-graph generator (Computer Networks 2025);
- PIGNN (JCP 2025; GNN full attack-path prediction);
- DeepAG (IEEE TDSC 2023; learned attack-graph construction from logs with online update);
- SAGE/S-PDFA (IEEE TDSC 2021; automata-learned attack graphs from alerts).

### Cited Findings
**Learning to generate or approximate attack graphs (closest in spirit)**
- **"Attack Graph Generation with Machine Learning for Network Security"**: Kijong Koo, Daesung Moon, Jun-Ho Huh, Se-Hoon Jung, Hansung Lee. *Electronics* (MDPI) 11(9):1332, 2022. Status: published. [10.3390/electronics11091332](https://doi.org/10.3390/electronics11091332).
  - The abstract says the model "learns how to generate an attack path from the attack graph, which is created based on the vulnerability database". It then "generates the attack graph using network topology and system information with a machine learning model that is trained with the attack graph generated from the vulnerability database".
  - The problem is "recast as a multi-output learning and binary classification problem", with 89.52% and 80.68% attack-path detection accuracy on an in-house dataset (OpenAlex abstract).
  - Overlap: the closest published analogue to "learn to imitate a symbolic attack-graph generator". It is not a GNN, has no MulVAL predicate-level outputs, no incremental updates, uses an in-house dataset, and is not in a top venue. It must be cited and differentiated.
- **"AI-based Attack Graph Generation"**: Sangbeom Park, Jaesung Lee, Jeong Do Yoo, Min Geun Song, Hyosun Lee, Jaewoong Choi, Chaeyeon Sagong, Huy Kang Kim. arXiv 2311.14342, 2023, in Korean. Status: arXiv-only preprint. [arXiv](https://arxiv.org/abs/2311.14342).
  - It uses encoder-decoder models trained with RL to create attack graphs quickly, "approximating optimal outcomes", motivated by slow generation at scale (arXiv API abstract).
  - Overlap: a neural approximation of attack-graph generation for speed. Not MulVAL-semantic, not incremental.
- **"Automatic generation of industrial internet attack graphs with graph neural networks and Bayesian models"**: Luyao Zhang, Gaigai Tang, Xin He, Kaiyuan Qi, Guangfeng Su, Huiyun Zhang. *Computer Networks*, Nov 2025 (vol. 272 per a search snippet). Status: published. [10.1016/j.comnet.2025.111736](https://doi.org/10.1016/j.comnet.2025.111736); SSRN preprint [10.2139/ssrn.5223334](https://doi.org/10.2139/ssrn.5223334).
  - A search snippet says it combines GNNs with Bayesian inference to generate attack graphs automatically and estimate attack-path probabilities in industrial-internet settings ([ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S1389128625007029)).
  - I could not retrieve the abstract (ScienceDirect and SSRN both returned 403). A search summary named the system "IndustGNN-AG", but a follow-up search could not confirm that name.
  - Overlap: GNN-based attack-graph generation, so a direct neighbor. Its semantics (MulVAL or not) and its handling of dynamics are unverified.
- **"Physics-Informed Graph Neural Networks for Attack Path Prediction"** (PIGNN): Marin François, Pierre-Emmanuel Arduin, Myriam Merad. *Journal of Cybersecurity and Privacy* (MDPI) 5(2):15, 2025. Status: published. [10.3390/jcp5020015](https://doi.org/10.3390/jcp5020015).
  - It releases "a dataset of 1033 detailed environment graphs and associated attack paths".
  - Reported F1 is 0.9308 for full-path prediction, with 0.9780 and 0.8214 for initial-access and impact prediction (OpenAlex abstract).
  - Overlap: a GNN predicting complete attack paths from environment graphs. Path-level rather than derived-fact-level, and static.
- **"SPGNN-API: A Transferable Graph Neural Network for Attack Paths Identification and Autonomous Mitigation"**: Houssem Jmal, Firas Ben Hmida, Nardine Basta, Muhammad Ikram, Mohamed Ali Kaafar, Andy Walker. *IEEE TIFS* 19, 2024. Status: published. [10.1109/tifs.2023.3338965](https://doi.org/10.1109/tifs.2023.3338965); [arXiv 2305.19487](https://arxiv.org/abs/2305.19487).
  - It proposes a transferable GNN for shortest-path identification combined with a vulnerability-interaction model to detect attack paths, then tunes firewall and Zero-Trust policies.
  - In the comparison with MulVAL, the model flagged 713 edges as critical, versus the 171 MulVAL attack steps. 166 of MulVAL's 171 steps were among the 713. The authors attribute the gap to MulVAL's predefined interaction rules ([arXiv PDF](https://arxiv.org/pdf/2305.19487)).
  - Overlap: the top-venue GNN paper evaluated against MulVAL, so the most important top-venue neighbor. It does not learn MulVAL semantics; it deliberately exceeds them. It has no incremental formulation.
- **"DeepAG: Attack Graph Construction and Threats Prediction With Bi-Directional Deep Learning"**: Teng Li, Ya Jiang, Chi Lin, Mohammad S. Obaidat, Yulong Shen, Jianfeng Ma. *IEEE TDSC* 20(1), 2023. Status: published. [10.1109/tdsc.2022.3143551](https://doi.org/10.1109/tdsc.2022.3143551).
  - A transformer detects APT sequences in system logs, a bi-directional LSTM predicts attack paths, and the outputs are used to construct attack graphs.
  - It offers "Out-Of-Vocabulary (OOV) word processor and online update" mechanisms to adapt to new patterns (OpenAlex abstract).
  - Overlap: learned attack-graph construction with online update, in a top journal. It is log-sequence based (not MulVAL rules or primitive facts) and not a GNN.
- **"Alert-driven Attack Graph Generation using S-PDFA"**: Azqa Nadeem, Sicco Verwer, Stephen Moskal, Shanchieh Jay Yang. *IEEE TDSC*, 2021/2022. Status: published. [10.1109/tdsc.2021.3117348](https://doi.org/10.1109/tdsc.2021.3117348).
  - Companion: "SAGE: Intrusion Alert-driven Attack Graph Extractor", IEEE VizSec 2021: [10.1109/vizsec53666.2021.00009](https://doi.org/10.1109/vizsec53666.2021.00009).
  - Overlap: a learning-based (automata learning) attack-graph generator from IDS alerts. Applied to AIT data (see Q4). Not MulVAL-semantic.
- **"Robust Attack Graph Generation"**: Dennis Mouwen, Sicco Verwer, Azqa Nadeem. arXiv 2206.07776, 2022. Status: arXiv preprint. [10.48550/arxiv.2206.07776](https://doi.org/10.48550/arxiv.2206.07776). Follow-on to SAGE.
- **"Automated Generation of Attack Graphs Using NVD"**: M. Ugur Aksu, Kemal Bicakci, M. Hadi Dilek, A. Murat Ozbayoglu, E. Islam Tatli. ACM CODASPY 2018. Status: published. [10.1145/3176258.3176339](https://doi.org/10.1145/3176258.3176339). Overlap: ML/NLP infers vulnerability pre- and post-conditions from NVD to drive attack-graph generation. This is rule-content learning, not graph learning.

**GNNs or learning that consume MulVAL attack graphs (MulVAL as input, not output)**
- **"GNN-IDS: Graph Neural Network based Intrusion Detection System"**: Zhenlu Sun, André M. H. Teixeira, Salman Toor. ARES 2024 (19th International Conference on Availability, Reliability and Security). Status: published. [10.1145/3664476.3664515](https://doi.org/10.1145/3664476.3664515).
  - It uses MulVAL to generate the attack graph from network scan data, encodes fact, action and privilege nodes, and runs a GNN for intrusion detection. MulVAL was chosen for its "diverse extensions, low complexity, and high community activeness" ([ACM full HTML](https://dl.acm.org/doi/fullHtml/10.1145/3664476.3664515)).
  - Overlap: the same MulVAL node types are used as GNN input, but the GNN classifies intrusions rather than generating the graph.
- **"Automated Penetration Testing Using Deep Reinforcement Learning"**: Zhenguo Hu, Razvan Beuran, Yasuo Tan. IEEE EuroS&P Workshops 2020. [10.1109/eurospw51379.2020.00010](https://doi.org/10.1109/eurospw51379.2020.00010). Overlap: MulVAL attack graphs serve as the RL environment for pentest path selection (MulVAL as input).
- **"Leveraging Deep Reinforcement Learning for Cyber-Attack Paths Prediction: Formulation, Generalization, and Evaluation"**: Franco Terranova, Abdelkader Lahmadi, Isabelle Chrisment. RAID 2024. Status: published. [10.1145/3678890.3678902](https://doi.org/10.1145/3678890.3678902). Overlap: learned attack-path prediction with an explicit generalization study, in a top security venue. Uses RL, not MulVAL fact prediction.
- **"Vulnet: Learning Navigation in an Attack Graph"**: Enzo d'Andréa, Jérôme François, Abdelkader Lahmadi, Olivier Festor. IEEE NetSoft 2024. [10.1109/netsoft60951.2024.10588918](https://doi.org/10.1109/netsoft60951.2024.10588918).
- **Approximate inference on Bayesian attack graphs (analysis, not generation):**
  - Muñoz-González et al., "Efficient Attack Graph Analysis through Approximate Inference", *ACM TOPS* 2017: [10.1145/3105760](https://doi.org/10.1145/3105760).
  - "Exact Inference Techniques for the Analysis of Bayesian Attack Graphs", *IEEE TDSC* 2017: [10.1109/tdsc.2016.2627033](https://doi.org/10.1109/tdsc.2016.2627033).

**GNNs on time-evolving security graphs (methodological neighbors for "incremental")**
- **"Euler: Detecting Network Lateral Movement via Scalable Temporal Graph Link Prediction"**: Isaiah J. King, H. Howie Huang. NDSS 2022. [10.14722/ndss.2022.24107](https://doi.org/10.14722/ndss.2022.24107). Extended in *ACM TOPS* 2023: [10.1145/3588771](https://doi.org/10.1145/3588771). Temporal GNN link prediction on evolving enterprise graphs (LANL).
- **"Jbeil: Temporal Graph-Based Inductive Learning to Infer Lateral Movement in Evolving Enterprise Networks"**: Joseph Khoury, Đorđe Klisura, Hadi Zanddizari, Gonzalo De La Torre Parra, Peyman Najafirad, Elias Bou-Harb. IEEE S&P 2024. [10.1109/sp54263.2024.00009](https://doi.org/10.1109/sp54263.2024.00009). Inductive temporal GNN on evolving networks.
- Overlap for both: dynamic-graph GNNs in top venues. They predict authentication edges rather than logical attack-graph facts, so they are the natural citations for the "temporal/incremental GNN" design.

### Inferences
- Learned attack-graph generation (Koo 2022, Park 2023, Zhang 2025) and learned attack-path prediction (SPGNN-API, PIGNN, Terranova) already exist. "ML generates attack graphs" is not itself novel. The defensible gap is the combination of four things: learning the MulVAL Datalog semantics at the predicate/derived-fact level; evaluating fidelity against MulVAL and ThreatWeaver as ground truth; incremental, time-windowed updates; and evaluation on real or benchmark telemetry (AIT-LDS, LANL, CybORG). None of the found works combines these.
- SPGNN-API is the reviewer-salient TIFS neighbor because it explicitly contrasts a GNN with MulVAL. Koo 2022 is the closest "imitate the generator" neighbor despite its venue. DeepAG is the closest "learned + online update" neighbor in TDSC.

### Gaps
- I could not confirm the Computer Networks 2025 GNN+Bayesian paper's input representation, its use of MulVAL, or any dynamic handling (abstract inaccessible).
- I found no security-venue paper on "neural Datalog/MulVAL reasoning" (a GNN emulating MulVAL inference). That may live in ML venues, which the other researcher covers.
- A semantic search returned only a figure caption ([ResearchGate figure](https://www.researchgate.net/figure/The-MulVAL-framework_fig3_369276405)) suggesting a MulVAL + GAT risk-scoring pipeline. A related MDPI *Mathematics* 2026 "TrapManager" paper uses a GAT on attack graphs ([MDPI](https://www.mdpi.com/2227-7390/14/4/683)). I did not verify either one's details.

## Q3. LLM- or agent-based construction of logical attack graphs, MulVAL facts/rules, or attack trees

### Takeaway
LLM work on MulVAL itself is very recent and mostly at workshop or preprint level. The main items:
- Stevanovic & Wachter (arXiv Sep 2026; self-reported ESORICS 2026 workshops): an LLM writes MulVAL Datalog rules, and scanners provide the facts.
- Tayouri et al. (C&S 2026): a semi-automated rule-development framework with a 351-rule library.
- The pre-LLM ML precursor Binyamini et al. (KDD 2021), which generates MulVAL interaction rules from CVE text.

LLM-built attack graphs from CVEs and system info appear in an ICDCS 2024 poster (CrystalBall), CCSW 2025 (ThreatCompute), and C&S 2025 (AttacKG+, from CTI reports). LLM attack-tree generation has several small-venue papers. In every case the LLM authors rules, facts, or graphs. None trains a model to perform the MulVAL derivation or to update it incrementally.

### Cited Findings
**LLM/ML authoring MulVAL rules or facts (closest to "agent builds the logical attack graph")**
- **"Automating Attack Graph Construction for Agentic Pentesting. Towards Neuro-Symbolic Vulnerability Hunting"**: Oliver Stevanovic, Jasmin Wachter. arXiv 2609.15523, submitted 2026-09-14. [arXiv](https://arxiv.org/abs/2609.15523).
  - Status: the arXiv comment reads "Cite as: … In D. Hitaj et al. (Eds.), ESORICS 2026 workshops. Springer". The workshop acceptance is self-reported. I found no Springer DOI yet, so treat it as accepted at an ESORICS 2026 workshop, unverified.
  - Pipeline: Trivy, Semgrep and Nmap findings are parsed into MulVAL predicates. "An LLM-assisted process" constructs the domain-specific Datalog rules, and MulVAL/XSB performs inference.
  - Evaluation: 54 CyBench web CTF tasks. Every task yielded at least one goal-reaching graph. Mean ground-truth vulnerability coverage was 53.7%, the mean noise-path rate 83.9%, and the median end-to-end time 24.9 s, of which 2.7 s was MulVAL reasoning (arXiv API abstract).
  - The authors used Claude Opus 4.5 and GPT-4o for rule generation and state that formal validation of rule correctness is out of scope ([arXiv HTML](https://arxiv.org/html/2609.15523)).
  - Overlap: an agent/LLM pipeline that produces MulVAL inputs. MulVAL still does the derivation. No GNN, no incremental update.
- **"Extending the ATT&CK coverage of logical attack graphs"**: David Tayouri, Nick Baum, Alina Marchenko, Ortal Lavi, Asaf Shabtai, Rami Puzis. *Computers & Security*, Nov 2026. Status: published. [10.1016/j.cose.2026.105040](https://doi.org/10.1016/j.cose.2026.105040).
  - Existing MulVAL rules cover "just 20%" of MITRE ATT&CK techniques. The authors unify "351 interaction rules identified in the literature" under shared coding conventions and propose "a semi-automated framework for developing new interaction rules", demonstrated on the APT29 evaluation scenario (OpenAlex abstract).
  - Overlap: a rule-library and rule-authoring framework, useful context on the size of the MulVAL rule space. The abstract does not say whether LLMs are used.
- **"A Framework for Modeling Cyber Attack Techniques from Security Vulnerability Descriptions"**: Hodaya Binyamini, Ron Bitton, Masaki Inokuchi, Tomohiko Yagyu, Yuval Elovici, Asaf Shabtai. ACM KDD 2021. Status: published. [10.1145/3447548.3467159](https://doi.org/10.1145/3447548.3467159).
  - From a CVE description, it extracts attack entities with an RNN, completes missing information with logistic regression, and "derives a new interaction rule … integrated within the MulVal attack graph tool" (OpenAlex abstract).
  - Overlap: ML that generates MulVAL interaction rules. The closest pre-LLM learning-for-MulVAL work, though it targets rules, not derived facts or graphs.
- **"A Survey of MulVAL Extensions and Their Attack Scenarios Coverage"**: David Tayouri, Nick Baum, Asaf Shabtai, Rami Puzis. *IEEE Access*, 2023. Status: published. [10.1109/access.2023.3257721](https://doi.org/10.1109/access.2023.3257721); [arXiv 2208.05750](https://arxiv.org/pdf/2208.05750). It discusses parsing CVE text to generate interaction rules.
- **"ATAG: AI-Agent Application Threat Assessment with Attack Graphs"**: Parth Atulbhai Gandhi, Akansha Shukla, David Tayouri, Beni Ifland, Yuval Elovici, Rami Puzis, Asaf Shabtai. arXiv 2506.02859, 2025. Status: arXiv preprint (no journal reference in arXiv metadata). [arXiv](https://arxiv.org/abs/2506.02859). It "extends the MulVAL logic-based AG generation tool with custom facts and interaction rules" for LLM multi-agent systems and introduces an LLM vulnerability database. Overlap: extends MulVAL to new domains. Not learning-based.

**LLMs generating attack graphs directly**
- **"Poster: CrystalBall - Attack Graphs Using Large Language Models and RAGs"**: Renascence Tarafder Prapty, Ashish Kundu, Arun Iyengar. IEEE ICDCS 2024 (poster). Status: published poster. [10.1109/icdcs60910.2024.00146](https://doi.org/10.1109/icdcs60910.2024.00146).
  - Full version: "Using Retriever Augmented Large Language Models for Attack Graph Generation", arXiv 2408.05855 (2024), arXiv-only. It uses LLMs (for example ChatGPT) to chain CVEs by their preconditions and effects to build attack graphs ([arXiv](https://arxiv.org/abs/2408.05855)).
  - Overlap: an LLM generating attack graphs with no MulVAL engine and no incremental update.
- **"ThreatCompute: Leveraging LLMs for Automated Threat Modeling of Cloud-Native Applications"**: Anna Wimbauer, Luca Muscariello, Jacques Samain, Lion Steger, Kilian Glas, Max Helm, Georg Carle. ACM CCSW 2025 (Cloud Computing Security Workshop, co-located with CCS). Status: published. [10.1145/3733812.3765533](https://doi.org/10.1145/3733812.3765533). It combines LLM-generated threat hypotheses with attack graphs in Kubernetes, using MITRE ATT&CK and the Microsoft Threat Matrix for Kubernetes (OpenAlex abstract).
- **"AttacKG+: Boosting attack graph construction with Large Language Models"**: Yongheng Zhang, Tingwen Du, Yunshan Ma, Xiang Wang, Yi Xie, Guozheng Yang, Yuliang Lu, Ee-Chien Chang. *Computers & Security*, Mar 2025. Status: published. [10.1016/j.cose.2024.104220](https://doi.org/10.1016/j.cose.2024.104220).
  - Predecessor: "AttacKG: Constructing Technique Knowledge Graph from Cyber Threat Intelligence Reports" (Zhenyuan Li, Jun Zeng, Yan Chen, Zhenkai Liang), ESORICS 2022: [10.1007/978-3-031-17140-6_29](https://doi.org/10.1007/978-3-031-17140-6_29).
  - Follow-up: "MM-AttacKG", *Knowledge-Based Systems* 2026: [10.1016/j.knosys.2026.115483](https://doi.org/10.1016/j.knosys.2026.115483).
  - Overlap: "attack graph" here means a technique or knowledge graph extracted from CTI text, a different object from MulVAL logical attack graphs. Cite only to disambiguate.

**LLM/agent penetration testing (agentic neighbors, no logical attack graph)**
- **"PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing"**: Gelei Deng, Yi Liu, Víctor Mayoral-Vilches, Peng Liu, Yuekang Li, Yuan Xu, Tianwei Zhang, Yang Liu, Martin Pinzger, Stefan Rass. USENIX Security 2024, pp. 847–864. Status: published. [usenix.org](https://www.usenix.org/conference/usenixsecurity24/presentation/deng). It has three self-interacting modules.
- **"PentestAgent: Incorporating LLM Agents to Automated Penetration Testing"**: Xiangmin Shen, Lingzhi Wang, Zhenyuan Li, Yan Chen, Wencheng Zhao, Dawei Sun, Jiashui Wang, Wei Ruan. ACM AsiaCCS 2025. Status: published. [10.1145/3708821.3733882](https://doi.org/10.1145/3708821.3733882).
- **"Automated Penetration Testing with LLM Agents and Classical Planning"**: Lingzhi Wang et al. arXiv 2512.11143, Dec 2025. Status: arXiv preprint. [arXiv](https://arxiv.org/abs/2512.11143). It reports that LLM agents "struggle with maintaining coherent long-horizon plans" (arXiv abstract), which supports the case for explicit attack-graph structure.
- **ChainReactor** (privilege-escalation chains via AI planning) is reported as USENIX Security 2024 by a curated list ([GitHub list](https://github.com/Yeti-791/Awesome-Offensive-AI-Agentic-Landscape)). I did not verify this on usenix.org.

**LLM attack-tree generation**
- **"ChatGPT Knows Your Attacks: Synthesizing Attack Trees Using LLMs"**: Olga Gadyatskaya, Dalia Papuc. Springer CCIS (DSAI 2023). Status: published. [10.1007/978-981-99-7969-1_18](https://doi.org/10.1007/978-981-99-7969-1_18). Search summary: useful as a design aid, but it often misreads refinement operators.
- **"Automated Attack Tree Generation Using Artificial Intelligence and Natural Language Processing"**: De Allende, Sultan, Apvrille. CRiSIS 2024, in Springer LNCS 2025. Status: published. [Springer](https://link.springer.com/chapter/10.1007/978-3-031-89350-6_9); [PDF](https://perso.telecom-paristech.fr/apvrille/docs/crisis2024_birchlerdeallende.pdf).
- **"From Attack Trees to Attack-Defense Trees with Generative AI & Natural Language Processing"**: MODELS Companion 2024. [10.1145/3652620.3687804](https://dl.acm.org/doi/10.1145/3652620.3687804).
- **"Building Cyber Attack Trees with the Help of My LLM? A Mixed Method Study"**: ACM. [10.1145/3688268.3688288](https://dl.acm.org/doi/10.1145/3688268.3688288). I did not verify the venue name.
- **"Towards the generation of hierarchical attack models from cybersecurity vulnerabilities using language models"**: arXiv 2410.05351. Preprint. [arXiv](https://arxiv.org/html/2410.05351). Search summary: ChatGPT is not reliable enough for attack trees at scale.
- **"ThreatForest: Multi-Agent Attack Tree Generation with Pluggable TTP Framework Mapping"**: Cristian Leo, Anton Dykyi, Danny Cortegaca, Daniel Begimher, Prakash Jha. arXiv 2607.27528, Jul 2026. Preprint. [arXiv](https://arxiv.org/abs/2607.27528).

### Inferences
- In every LLM/MulVAL work found, the LLM sits upstream, writing rules or facts, and the symbolic engine still performs the derivation. A learned model that performs the derivation step (primitive facts to derived facts) and updates it incrementally is unoccupied in the security literature I could find. The reported weaknesses (83.9% noise-path rate, unvalidated rule correctness, LLM long-horizon planning failures) give a natural motivation for a learned but MulVAL-grounded generator.
- If the researcher's system has an agent component, the most directly comparable works are Stevanovic & Wachter 2026 and Binyamini KDD 2021 for rule and fact construction, and PentestGPT/PentestAgent for the agentic framing.

### Gaps
- The ESORICS 2026 workshop acceptance of Stevanovic & Wachter is self-reported on arXiv. I found no Springer DOI.
- I did not check whether Tayouri et al.'s 2026 "semi-automated framework" uses LLMs (abstract only).
- I found no LLM work that incrementally updates a MulVAL graph.

## Q4. Prior works using AIT-LDS, LANL, or CybORG/CAGE together with attack graphs

### Takeaway
I found no work that pairs MulVAL logical attack graphs with any of the three datasets. AIT data has been used for alert-driven, learned attack graphs (AIT-ADS + SAGE). LANL has been used extensively for graph learning of lateral movement (RAID 2020, NDSS 2022, S&P 2024), but not with logical attack graphs. CybORG CAGE 2 has graph-based RL defenders (CSR 2024; arXiv 2025), not attack-graph generators.

### Cited Findings
- **"Introducing a New Alert Data Set for Multi-Step Attack Analysis"** (AIT-ADS): Max Landauer, Florian Skopik, Markus Wurzenberger. CSET 2024 (17th Cyber Security Experimentation and Test Workshop). Status: published. [10.1145/3675741.3675748](https://doi.org/10.1145/3675741.3675748); [PDF](https://www.skopik.at/ait/2024_cset.pdf).
  - The alerts come from three IDSs (Suricata, Wazuh, AMiner) over AIT-LDSv2, eight multi-step attack runs, about 2.66M alerts. The authors state the dataset supports meta-alert and attack-graph generation and apply SAGE to it.
  - Overlap: the only AIT-plus-attack-graph work found. It uses alert-driven automata-learned graphs, not MulVAL.
- **AIT Log Data Set:** eight small-company testbeds with simulated users and multi-day attack sequences ([COMIDDS](https://fkie-cad.github.io/COMIDDS/content/datasets/ait_log_dataset/)). Related: the CAM-LDS dataset from the same environment covers 13 ATT&CK tactics and 81 techniques ([Zenodo](https://zenodo.org/records/18390561)).
- **LANL graph learning:**
  - "Detecting Lateral Movement in Enterprise Computer Networks with Unsupervised Graph AI" (Bowman, Laprade, Ji, Huang), RAID 2020 ([usenix.org](https://www.usenix.org/conference/raid2020/presentation/bowman)).
  - Euler, NDSS 2022 ([10.14722/ndss.2022.24107](https://doi.org/10.14722/ndss.2022.24107)).
  - Jbeil, IEEE S&P 2024 ([10.1109/sp54263.2024.00009](https://doi.org/10.1109/sp54263.2024.00009)).
  - All three build authentication or communication graphs, not logical attack graphs.
- **Caveat on LANL labels:** a 2026 arXiv paper notes that all labeled malicious authentications in LANL belong to a single simulated intrusion, almost all from host C17693 ([arXiv 2607.29390](https://arxiv.org/pdf/2607.29390)). This matters for any LANL-based attack-graph ground truth.
- **CybORG/CAGE graph agents:**
  - "Structural Generalization in Autonomous Cyber Incident Response with Message-Passing Neural Networks and Reinforcement Learning" (Jakob Nyberg, Pontus Johnson), IEEE CSR 2024. Status: published. [10.1109/csr61664.2024.10679456](https://doi.org/10.1109/csr61664.2024.10679456). It converts CAGE 2 into a host graph for an MPNN-RL defender.
  - "An Attentive Graph Agent for Topology-Adaptive Cyber Defence" (Ilya Orson Sandoval, Isaac Symes Thompson, Vasilios Mavroudis, Chris Hicks), arXiv 2501.14700 (v4). Status: arXiv-only; the comment says "Draft requires substantial revision". [arXiv](https://arxiv.org/abs/2501.14700). It uses a custom CybORG with directed-graph state and a GAT defender.
  - "Training Automated Defense Strategies Using Graph-based Cyber Attack Simulations" (Nyberg, Johnson), WOSOC 2023 at NDSS. [arXiv](https://arxiv.org/abs/2304.11084); [NDSS PDF](https://www.ndss-symposium.org/wp-content/uploads/2023/09/wosoc2023-23006-paper.pdf). It uses MAL attack graphs, not CybORG, and notes the agent "could not handle changes to the graph".
  - The CAGE-4 GNN submission ([GitHub](https://github.com/cybermonic/cage-4-submission)) is code only.

### Inferences
- Mapping AIT-LDS, LANL and CybORG states to MulVAL primitive facts (vulExists, hacl, networkServiceInfo) and producing time-windowed MulVAL ground truth appears to be new. That benchmark construction could be a contribution in its own right, provided the label-sparsity caveat on LANL is handled.
- Nyberg & Johnson's remark that attack-graph-based RL defenders could not handle graph changes supports the motivation for incremental attack-graph updates in CybORG-style settings.

### Gaps
- I could not confirm that no paper combines CybORG with MulVAL. Searches surfaced only defender-side graph RL.
- I did not verify which, if any, ThreatWeaver datasets overlap with the researcher's. ThreatWeaver used a private 1,011-host endpoint-log collection per the snippet.

## Q5. Surveys on attack graphs and ML for attack graphs (2020–2026)

### Takeaway
Several attack-graph surveys exist in security journals and can anchor the related-work section. I found no dedicated survey of "machine learning for attack-graph generation", which is itself a positioning signal.

### Cited Findings
- **"Survey: Automatic generation of attack trees and attack graphs"**: Alyzia-Maria Konsta, Alberto Lluch Lafuente, Beatrice Spiga, Nicola Dragoni. *Computers & Security* vol. 137, art. 103602, Feb 2024. Status: published, with a corrigendum. [10.1016/j.cose.2023.103602](https://doi.org/10.1016/j.cose.2023.103602); corrigendum [10.1016/j.cose.2023.103660](https://doi.org/10.1016/j.cose.2023.103660).
- **"Attack graph analysis: An explanatory guide"**: Kengo Zenitani. *Computers & Security*, Mar 2023. [10.1016/j.cose.2022.103081](https://doi.org/10.1016/j.cose.2022.103081).
- **"A Survey of MulVAL Extensions and Their Attack Scenarios Coverage"**: Tayouri, Baum, Shabtai, Puzis. *IEEE Access*, 2023. [10.1109/access.2023.3257721](https://doi.org/10.1109/access.2023.3257721).
- **"A review of attack graph and attack tree visual syntax in cyber security"**: Harjinder Singh Lallie, Kurt Debattista, Jay Bal. *Computer Science Review*, 2020. [10.1016/j.cosrev.2019.100219](https://doi.org/10.1016/j.cosrev.2019.100219).
- **"A taxonomy for attack graph generation and usage in network security"**: Kerem Kaynar. *Journal of Information Security and Applications*, 2016. [10.1016/j.jisa.2016.02.001](https://doi.org/10.1016/j.jisa.2016.02.001).
- **"Graph models for Cybersecurity -- A Survey"**: Jasmin Wachter. arXiv 2311.10050, 2023. arXiv-only preprint. [arXiv](https://arxiv.org/abs/2311.10050). A taxonomy of 70 attack-graph formalisms, including which allow automatic generation from raw data.
- **"Survey of Attack Graph Analysis Methods from the Perspective of Data and Knowledge Processing"**: Jianping Zeng et al. *Security and Communication Networks*, 2019. [10.1155/2019/2031063](https://doi.org/10.1155/2019/2031063).
- **"Attack Dynamics: An Automatic Attack Graph Generation Framework Based on System Topology, CAPEC, CWE, and CVE Databases"**: Ferda Özdemir Sönmez, Chris Hankin, Pasquale Malacaria. *Computers & Security*, 2022. [10.1016/j.cose.2022.102938](https://doi.org/10.1016/j.cose.2022.102938). Not a survey, but a frequently cited automatic-generation framework.
- **"Are We There Yet? Unraveling the State-of-the-Art Graph Network Intrusion Detection Systems"**: arXiv 2503.20281. [arXiv](https://arxiv.org/pdf/2503.20281). A GNN-for-security reference. I did not verify its status.

### Inferences
- Konsta et al. (C&S 2024) plus the Tayouri MulVAL-extensions survey (IEEE Access 2023) are the strongest anchors for "attack-graph generation" and "MulVAL ecosystem". No ML-specific survey exists to cite, so the researcher's related work can say ML-based logical attack-graph generation has not been systematized.

### Gaps
- I could not find a 2020–2026 survey focused specifically on ML/GNN/LLM for attack graphs.
- I did not open the Konsta et al. full text to check whether it covers learning-based generators (Koo 2022, SAGE).

## Q6. Verdict: does any published work already do "ML/GNN generates MulVAL-rule logical attack graphs + incremental updates"?

### Takeaway
I found no published or preprint work in security venues that does both: trains an ML/GNN model to generate MulVAL-semantic logical attack graphs (predicting derived facts like execCode or netAccess from primitive facts), and incrementally updates those graphs as the network or vulnerability state changes. Each half has strong neighbors:
- Incremental and exact (symbolic): Saha CCS 2008, ThreatWeaver C&S 2026, Yang et al. Sci. Rep. 2026.
- Learned attack-graph or path generation (non-MulVAL, static): Koo 2022, Zhang et al. Computer Networks 2025, SPGNN-API TIFS 2024, PIGNN JCP 2025.
- Learned and online-updated (log-based, non-MulVAL): DeepAG TDSC 2023.
- LLM or ML authoring of MulVAL rules and facts: Binyamini KDD 2021, Stevanovic & Wachter 2026.

### Cited Findings
- Symbolic incremental MulVAL-equivalent generation exists:
  - [Saha, CCS 2008](https://doi.org/10.1145/1455770.1455780).
  - [Gao et al., C&S 2026 (ThreatWeaver)](https://doi.org/10.1016/j.cose.2026.104982): claims 740× and 100% MulVAL coverage per the [ScienceDirect snippet](https://www.sciencedirect.com/science/article/abs/pii/S0167404826001586).
  - [Yang et al., Sci. Rep. 2026](https://pmc.ncbi.nlm.nih.gov/articles/PMC12910045/).
- Learned attack-graph generation trained on generator output (non-GNN, non-MulVAL-predicate, static): [Koo et al., Electronics 2022](https://doi.org/10.3390/electronics11091332).
- GNN attack-graph or attack-path generation (static):
  - [Zhang et al., Computer Networks 2025](https://doi.org/10.1016/j.comnet.2025.111736).
  - [Jmal et al., IEEE TIFS 2024](https://doi.org/10.1109/tifs.2023.3338965), compared against MulVAL.
  - [François et al., JCP 2025](https://doi.org/10.3390/jcp5020015).
- Learned attack-graph construction with online update (logs, not MulVAL): [Li et al., IEEE TDSC 2023 (DeepAG)](https://doi.org/10.1109/tdsc.2022.3143551).
- ML/LLM generating MulVAL rules or facts (the derivation is still MulVAL):
  - [Binyamini et al., KDD 2021](https://doi.org/10.1145/3447548.3467159).
  - [Stevanovic & Wachter, arXiv 2026 / ESORICS 2026 workshops (self-reported)](https://arxiv.org/abs/2609.15523).
  - [Tayouri et al., C&S 2026](https://doi.org/10.1016/j.cose.2026.105040).
- MulVAL graphs consumed by a GNN or RL agent (MulVAL as input):
  - [GNN-IDS, ARES 2024](https://doi.org/10.1145/3664476.3664515).
  - [Hu et al., EuroS&PW 2020](https://doi.org/10.1109/eurospw51379.2020.00010).
- Temporal GNNs on evolving enterprise graphs (LANL):
  - [Euler, NDSS 2022](https://doi.org/10.14722/ndss.2022.24107).
  - [Jbeil, IEEE S&P 2024](https://doi.org/10.1109/sp54263.2024.00009).

### Inferences
- **Novelty claim that appears safe:** "first learned (GNN) model of MulVAL logical-attack-graph semantics that predicts derived facts from primitive facts and supports incremental updates across time windows, evaluated against MulVAL and ThreatWeaver on AIT-LDS, LANL and CybORG CAGE 2." This rests on searches of the security literature up to Nov 2026, and the ML venues are covered separately.
- **Claims to avoid:**
  - "first ML-based attack-graph generation" (Koo 2022, Park 2023, Zhang 2025 contradict it);
  - "first GNN for attack paths" (SPGNN-API, PIGNN);
  - "first incremental logical attack graph" (Saha 2008, ThreatWeaver, Yang 2026);
  - "first learned attack graph with online update" (DeepAG);
  - "first LLM/agent construction of MulVAL inputs" (Stevanovic & Wachter 2026; Binyamini 2021 for ML-generated rules).
- **Positioning risk:** exact symbolic incremental engines already exist and claim large speed-ups (ThreatWeaver: 740×). A reviewer will ask why a GNN is needed when MulVAL semantics can be maintained exactly and incrementally. The researcher should foreground benefits a symbolic engine cannot give and report predicate-level fidelity to MulVAL. Candidate benefits:
  - inference under incomplete or noisy primitive facts extracted from logs;
  - generalization across topologies;
  - prediction of future-window derived facts;
  - differentiable integration with downstream decision models such as hypergame or RL defenders.
- **Must-cite set for reviewers in security venues:** ThreatWeaver (C&S 2026), Saha (CCS 2008), Ou et al. (CCS 2006), SPGNN-API (TIFS 2024), DeepAG (TDSC 2023), SAGE/S-PDFA (TDSC 2021), Koo et al. (2022), Binyamini et al. (KDD 2021), Stevanovic & Wachter (2026), Konsta et al. survey (C&S 2024), Tayouri et al. (IEEE Access 2023; C&S 2026).

### Gaps
- Paywalled full texts were not read: ThreatWeaver, Zhang 2025 Computer Networks, Boudermine 2023, MAGD 2023. Hidden overlap, such as a learned component inside ThreatWeaver, cannot be fully excluded, although every available description of ThreatWeaver is symbolic or attack-function based.
- dblp was unavailable (bot-protection block), so I could not do a systematic venue-by-venue sweep of S&P, USENIX, CCS, NDSS, EuroS&P, RAID, ACSAC, AsiaCCS, DSN, ESORICS and CNS proceedings. Coverage relies on web search, Crossref and OpenAlex. Papers from late 2026 may not be indexed yet.
- I did not search IEEE CNS or DSN specifically. I found no hits from those venues in general searches.
