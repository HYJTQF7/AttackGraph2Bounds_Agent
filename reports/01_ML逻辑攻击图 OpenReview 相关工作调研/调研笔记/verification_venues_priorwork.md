# Fact-check: venues, rankings, deadlines and prior-work citations (checked 2026-11-12)

Summary table (detail, quotes and URLs per claim below):

| # | Claim (short) | Verdict | Key correction / caveat |
|---|---|---|---|
| C1 | CCF 7th ed. (2026-03-31): ICLR new A, IJCAI A→B, other tiers; full-paper-only rule | CONFIRMED | WWW's A rating is in the 交叉/综合/新兴 section, not data mining. CCF's per-field HTML pages still show the 2022 list, so cite the PDF. |
| C2 | CORE newest round = ICORE2026; ICLR/NeurIPS/ICML/AAAI/IJCAI/KDD/WWW A* | CONFIRMED | none |
| C3 | AAAI main track on OpenReview from AAAI-25 (and -26, -27); AAAI-27 final notification Nov 30 2026; AICS on OpenReview 25/26/27; AICS-27 due Nov 20, notif. Dec 11 | CONFIRMED | The AICS site has typos in other dates |
| C4 | WWW: OpenReview 2024, 2025; EasyChair 2026; OpenReview 2027; short papers due Nov 16 2026 | CONFIRMED | Short-paper abstracts were due Nov 9. Short papers fall outside CCF's scope. |
| C5 | NeurIPS 2026 D&B renamed "Evaluations and Datasets Track" | CONFIRMED | none |
| C6 | ICLR-27 dates; ICML-27 ~Jan 14/22; IJCAI-27 Jan 4/11; KDD-27 C1 notif. Nov 14; IJCAI-26 not on OpenReview | ICLR, IJCAI, KDD and IJCAI-26 CONFIRMED. ICML-27 UNVERIFIABLE | The ICML 2027 CFP is not posted yet. Aggregators give different estimated dates. |
| C7 | threat-weaver / GchlDev/ThreatWeaver ↔ Gao et al., C&S 169:104982 (2026) | Metadata CONFIRMED; link INFERRED only | Neither PyPI nor GitHub cites the paper. The paper's full text was blocked (Cloudflare 403). |
| C8 | SPGNN-API: TIFS 2024 vs arXiv-only | RESOLVED: TIFS 2024 is correct ("arXiv-only" is wrong) | TIFS vol. 19, pp. 1601–1613, DOI 10.1109/TIFS.2023.3338965; arXiv 2305.19487 is the preprint. The MulVAL comparison is not confirmed. |
| C9a | Saha, CCS 2008, incremental MulVAL via XSB incremental tabling | Paper CONFIRMED; mechanism partly confirmed | The abstract confirms an incremental recomputation algorithm. "Incremental tabled evaluation in XSB" is not in the abstract and the full text was not accessible. |
| C9b | "Yang et al., Sci. Rep. 2026, Datalog + partial recomputation, matches MulVAL, 58 s vs 1073 s @100 hosts" | CONFIRMED (title/DOI supplied) | Agreement with MulVAL is only on the set of reachable hosts |
| C10 | Stevanovic & Wachter arXiv 2609.15523, LLM-written MulVAL rules; ESORICS 2026 workshop | arXiv CONFIRMED; workshop = author-stated only | The specific workshop is not named. The editor named in the comment (D. Hitaj) is the ESORICS-26 Workshop Chair. |
| C11 | Binyamini et al., KDD 2021, ML-generated MulVAL interaction rules from CVE text | CONFIRMED | Exact title supplied |
| C12 | DeepAG (TDSC 2023, logs, online update); PIGNN (JCP 2025, full-path GNN) | CONFIRMED | DeepAG is not MulVAL-based |

## C1. CCF 7th-edition list (2026-03-31): tiers and the full-paper rule

### Takeaway
All tier claims are correct per the official 2026 PDF: ICLR is CCF-A (AI), IJCAI is now CCF-B (AI, #14), and the full-paper-only scope rule is stated in the release notice. One caveat: CCF's per-field HTML pages (e.g., the AI page) still showed the old 2022 list on 2026-11-12, so readers must cite the PDF, not those pages.

### Cited Findings
- CCF release notice is titled "第七版《中国计算机学会推荐国际学术会议和期刊目录》正式发布", dated 2026-03-31, with the note "（目录于4月9日更新，修正了一个勘误）". Versus the 2022 edition it adds 14 journals and 23 conferences, upgrades 6 journals and 5 conferences, removes 1 conference, and downgrades 2 conferences and 1 journal (新增期刊14个，会议23个；升级期刊6个，会议5个；移除会议1个，降级会议2个，降级期刊1个) — [CCF By_category notice](https://www.ccf.org.cn/Academic_Evaluation/By_category/)
- Scope rule (verbatim): "会议论文指“Full paper”或“Regular paper”（正式发表的长文），对于会议上其他形式发表的论文如Short paper、Demo paper、Technical Brief、Summary、Findings以及作为伴随会议的Workshop等不计入目录考虑的范围". The same notice says the list should not simply be used as an academic-evaluation basis — [CCF notice](https://www.ccf.org.cn/Academic_Evaluation/By_category/)
- The official PDF is titled "中国计算机学会推荐国际学术会议和期刊目录（2026年）" (72 pages; file metadata dated 2026-04-09) — [CCF 7th-ed. PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)
  - 人工智能 conferences, A: 1 AAAI, 2 NeurIPS, 3 ACL, 4 CVPR, 5 ICCV, 6 ICML, **7 ICLR** (listed publisher "OpenReview"). B: 10 UAI, **14 IJCAI** (Morgan Kaufmann). C: **1 AISTATS**.
  - 数据库/数据挖掘/内容检索 conferences, A: SIGMOD, **SIGKDD**, ICDE, SIGIR, VLDB. B: **1 CIKM**, 2 WSDM, …
  - 交叉/综合/新兴 conferences, A: **1 WWW** ("The Web Conference（原 International World Wide Web Conference）", ACM), 2 RTSS.
  - 网络与信息安全 conferences, A: 1 CCS, 2 EUROCRYPT, 3 S&P, 4 CRYPTO, 5 USENIX Security, 6 NDSS. B: **1 ACSAC**, 3 ESORICS, …, **9 RAID**.
- Stale page caveat: on 2026-11-12, ccf.org.cn/Academic_Evaluation/AI/ still listed AI A-class conferences as "1 AAAI … 6 ICML 7 IJCAI", with no ICLR. This is the 2022 list — [CCF AI page (stale)](https://www.ccf.org.cn/Academic_Evaluation/AI/)

### Inferences
- "IJCAI moved from A to B" holds: the CCF site's 2022-era page has IJCAI as A#7, and the 2026 PDF has it as B#14. This is presumably one of the "降级会议2个".
- The claim calls KDD "data mining", which is correct. WWW, however, sits in CCF's 交叉/综合/新兴 field, not data mining.
- Under the scope rule, a WWW-2027 **short paper**, an AICS workshop paper, or an ESORICS workshop paper is not covered by the CCF list. Only full or regular research-track papers count.

### Gaps
- The PDF has no change markings, so the "newly A" status of ICLR rests on comparison with the 2022 list (ICLR was absent from the 2022 AI page), not on an explicit CCF annotation.

## C2. CORE "ICORE2026" ranks

### Takeaway
Confirmed. The CORE portal's newest source is "ICORE2026", and all seven venues are A* in it.

### Cited Findings
- Source dropdown order: ICORE2026, CORE2023, CORE2021, CORE2020, … — [CORE conf-ranks](https://portal.core.edu.au/conf-ranks/)
- ICORE2026 rows: "International Conference on Learning Representations | ICLR | ICORE2026 | A*" — [CORE ICLR](https://portal.core.edu.au/conf-ranks/?search=ICLR&by=all&source=ICORE2026&sort=arank&page=1)
- NeurIPS A* ("Advances in Neural Information Processing Systems (was NIPS)"), ICML A*, AAAI A*, IJCAI A*, KDD A* ("ACM International Conference on Knowledge Discovery and Data Mining"), WWW A* ("International World Wide Web Conference") — [CORE search, ICORE2026](https://portal.core.edu.au/conf-ranks/?search=IJCAI&by=all&source=ICORE2026&sort=arank&page=1)

### Inferences
- Under CORE, IJCAI is still A*, while CCF now rates it B. This divergence is worth stating explicitly to a CCF-focused reader.

### Gaps
- None.

## C3. AAAI on OpenReview; AAAI-27 notification; AICS workshop

### Takeaway
Confirmed. AAAI-25, -26 and -27 main conferences, and AICS 2025, 2026 and 2027, all have OpenReview venue groups. No AAAI-24 conference group exists. The AAAI-27 final notification is Nov 30, 2026. AICS-27 is due Nov 20, 2026 (AoE), with notification Dec 11, 2026.

### Cited Findings
- OpenReview groups:
  - AAAI.org/2025/Conference: "The 39th Annual AAAI Conference…", submission deadline Aug 16 2024.
  - AAAI.org/2026/Conference: "AAAI-26".
  - AAAI.org/2027/Conference: "AAAI 2027", submission deadline Jul 29 2026 11:59 UTC.
  - AAAI.org/2024/Conference returns "Group Not Found".
  - Sources: [OpenReview AAAI-25](https://openreview.net/group?id=AAAI.org/2025/Conference), [API AAAI-27](https://api2.openreview.net/groups?id=AAAI.org/2027/Conference), [API AAAI-24 (404)](https://api2.openreview.net/groups?id=AAAI.org/2024/Conference)
- AAAI-27 timetable: "June 30, 2026 OpenReview submission site opens for paper submission … November 30, 2026 Notification of final acceptance or rejection (Main Technical Track) … December 14, 2026 Submission of camera-ready files". Conference Feb 16–23, 2027 — [AAAI-27](https://aaai.org/conference/aaai/aaai-27/)
- AICS groups:
  - AAAI.org/2025/Workshop/AICS ("AICS 2025", deadline Dec 01 2024)
  - AAAI.org/2026/Workshop/AICS (deadline Oct 30 2025)
  - AAAI.org/2027/Workshop/AICS ("AAAI-27 Workshop on Artificial Intelligence for Cyber Security (AICS) 2027", Montreal)
  - Source: [OpenReview AICS 2027](https://openreview.net/group?id=AAAI.org/2027/Workshop/AICS)
- AICS-27 OpenReview submission invitation duedate is 2026-11-21 10:59 UTC, which equals Nov 20 23:59 AoE — [OpenReview API invitation](https://api2.openreview.net/invitations?id=AAAI.org/2027/Workshop/AICS/-/Submission)
- AICS site: "Paper Submission Deadline November 20, 2026 … Author Notification December 11, 2026 (AOE)" — [aics.site/AICS2027](https://aics.site/AICS2027/)

### Inferences
- The AICS page also shows obvious typos: "(Fast Track) Dec 02, 2025", "Camera-ready … December 15, 2016" and "AAAI-27 Conference Feb 16 – Jan 23, 2027". Rely on the OpenReview duedate and the Nov 20 / Dec 11 dates only.
- AICS is a workshop, so under the CCF scope rule it does not count as a CCF-A paper even though AAAI is CCF-A.

### Gaps
- I did not fetch an AAAI announcement text that says "first year on OpenReview". The "from AAAI-25" claim rests on the AAAI-25 group existing and the AAAI-24 group not existing.

## C4. The Web Conference: submission platform history; WWW-2027 short-paper deadline

### Takeaway
Confirmed:
- 2024 and 2025 research tracks were on OpenReview.
- WWW-2026 research tracks used EasyChair; only the 2026 Industry track and some workshops were on OpenReview.
- WWW-2027 is back on OpenReview.
- WWW-2027 short papers are due Nov 16, 2026 AoE, with abstracts due Nov 9.

### Cited Findings
- OpenReview groups exist for ACM.org/TheWebConf/2024/Conference and ACM.org/TheWebConf/2025/Conference — [OpenReview WWW 2024](https://openreview.net/group?id=ACM.org/TheWebConf/2024/Conference), [WWW 2025](https://openreview.net/group?id=ACM.org/TheWebConf/2025/Conference)
- The 2026 prefix holds only "ACM.org/TheWebConf/2026/Industry" plus workshops — [OpenReview API prefix 2026](https://api2.openreview.net/groups?prefix=ACM.org/TheWebConf/2026)
- WWW 2026 research call: "We will use EasyChair to manage the submissions and reviewing." — [WWW 2026 research tracks](https://www2026.thewebconf.org/calls/research-tracks.html)
- WWW 2027 research call: "We will use OpenReview to manage the submissions and reviewing."
  - Long papers: abstract 18 Oct 2026, full paper 25 Oct 2026, results 15 Dec, rebuttal 15–20 Dec, notification 04 Jan 2027.
  - Short papers: "Abstract Submission Deadline 09 November 2026 Full Paper Submission Deadline 16 November 2026 Notification 04 January 2027" (AoE).
  - Source: [WWW 2027 research call](https://www2027.thewebconf.org/?p=296)
- OpenReview groups ACM.org/TheWebConf/2027/Conference_Long_Papers and …/Conference_Short_Papers exist; the short-paper submission deadline is Nov 17 2026 13:00 UTC — [OpenReview WWW 2027 short](https://openreview.net/group?id=ACM.org/TheWebConf/2027/Conference_Short_Papers)

### Inferences
- With 4 days left (as of 2026-11-12), the WWW-27 short-paper track is the only WWW-27 option still open. Per C1, a short paper would not count toward CCF-A.

### Gaps
- A search-engine summary claimed WWW-2027 uses EasyChair conflicts. The fetched official 2027 call contradicts this, so that summary was wrong.

## C5. NeurIPS 2026 "Evaluations and Datasets Track"

### Takeaway
Confirmed.

### Cited Findings
- "NeurIPS Evaluations & Datasets (E&D) Track … Formerly the Datasets & Benchmarks Track, the E&D Track reflects a shift and broadening in scope" — [NeurIPS 2026 Call for E&D](https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets)
- OpenReview group "NeurIPS.cc/2026/Evaluations_and_Datasets_Track" is titled "…Evaluations and Datasets Track", with submission deadline May 07 2026 11:59 UTC — [OpenReview](https://openreview.net/group?id=NeurIPS.cc/2026/Evaluations_and_Datasets_Track)
- The official dates page lists "Evaluations and Datasets | Paper Abstract Submission Deadline May 04 '26 | Full Paper Submission Deadline May 06 '26" — [NeurIPS 2026 Dates](https://neurips.cc/Conferences/2026/Dates)

### Inferences
- The dates page still uses a "Datasets and Benchmarks" label for a camera-ready entry, so both names appear in official pages. Use "Evaluations & Datasets (E&D) Track" in the report.

### Gaps
- None.

## C6. ICLR-27, ICML-27, IJCAI-27, KDD-27 dates; IJCAI-26 platform

### Takeaway
ICLR-27, IJCAI-27, the KDD-27 Cycle-1 notification and the IJCAI-26 non-OpenReview claim are confirmed. The ICML-27 deadlines are UNVERIFIABLE: the official CFP is not yet posted, and the Jan 14/22 figures are unofficial estimates.

### Cited Findings
- ICLR 2027 dates:
  - "Abstract Deadline Sep 18 '26 (AoE) | Paper Deadline Sep 25 '26 (AoE)"
  - "Reviews Released Nov 05 '26 | Author-Reviewer Discussion Begins Nov 05 '26 | … Ends Nov 18 '26"
  - "Final Decisions Dec 16 '26"
  - Main conference April 26–28, workshops April 29–30
  - Source: [ICLR 2027 Dates](https://iclr.cc/Conferences/2027/Dates)
- ICML 2027:
  - The CFP page says "The ICML 2027 Call for Papers will be posted here soon." — [ICML 2027 CFP](https://icml.cc/Conferences/2027/CallForPapers)
  - The dates page shows only meeting dates (Expo Jul 31, tutorials Aug 1, main conference Aug 2–4, 2027) — [ICML 2027 Dates](https://icml.cc/Conferences/2027/Dates)
  - OpenReview group ICML.cc/2027/Conference ("ICML 2027", Rio de Janeiro) exists, but there is no Submission invitation yet — [OpenReview ICML 2027](https://openreview.net/group?id=ICML.cc/2027/Conference)
  - An aggregator gives abstract Jan 16 / paper Jan 22, 2027 and labels these "projected" estimates — [OpenCurious (unofficial)](https://www.opencurious.com/ai-conference-deadlines/icml-2027)
- IJCAI 2027: "Abstract Submission Deadline: January 4, 2027 Full Paper Submission Deadline: January 11, 2027 Paper Notification: April 21, 2027", all 23:59 AoE. Kyoto, Aug 7–13, 2027, with a satellite in Hengqin, Aug 15–17 — [IJCAI 2027](https://2027.ijcai.org/)
- KDD 2027 First Cycle:
  - "Abstract Deadline: July 19, 2026 Paper Deadline: July 26, 2026 Author Rebuttal Period: September 29–October 13, 2026 Notification: November 14, 2026"
  - "We will use OpenReview"
  - Source: [KDD 2027 Research Track CFP](https://kdd2027.kdd.org/research-track-call-for-papers/)
- IJCAI-ECAI 2026 main track: "Submission site : https://chairingtool.com/conferences/IJCAIECAI2026/main-track?role=author" — [IJCAI-ECAI 2026 main-track CFP](https://2026.ijcai.org/ijcai-ecai-2026-call-for-papers-main-track/)
  - The OpenReview prefix ijcai.org/IJCAI/2026 holds only workshops (GLOW, LM4UC) — [OpenReview API](https://api2.openreview.net/groups?prefix=ijcai.org/IJCAI/2026)

### Inferences
- Do not quote "Jan 14 / Jan 22, 2027" for ICML as fact. Say "late January 2027 expected; official CFP not yet posted (as of 2026-11-12)".

### Gaps
- The IJCAI-27 submission platform (OpenReview or Chairing Tool) is not stated on the homepage. No OpenReview group "ijcai.org/IJCAI/2027" existed at the time of checking.

## C7. ThreatWeaver package ↔ Gao et al., Computers & Security 2026

### Takeaway
The bibliographic metadata is fully confirmed. The package-to-paper correspondence is only INFERRED: it rests on the matching phrase "scalable logical attack graph generation" and on the handle "GchlDev", which plausibly abbreviates Gao Chengliang. No PyPI, GitHub or Crossref record cites the other side explicitly. The paper's full text could not be checked because ScienceDirect returned a Cloudflare 403.

### Cited Findings
- Crossref record:
  - Title "Scalable logical attack graph generation for enterprise networks through endpoint data"
  - Authors Chengliang Gao, Jing Qiu, Yifei Sun, Du Cheng, Lihua Yin
  - Computers & Security, vol. 169, article 104982, issued 2026-10
  - No abstract deposited; 36 references
  - Source: [Crossref](https://api.crossref.org/works/10.1016/j.cose.2026.104982)
- OpenAlex gives the online date 2026-05-27 and affiliations Guangzhou University (Gao, Qiu, Sun, Yin), Peng Cheng Laboratory (Qiu) and Tsinghua University (Cheng) — [OpenAlex](https://api.openalex.org/works/doi:10.1016/j.cose.2026.104982)
- DBLP key journals/compsec/GaoQSCY26 — [Semantic Scholar](https://api.semanticscholar.org/graph/v1/paper/DOI:10.1016/j.cose.2026.104982)
- PyPI record "threat-weaver":
  - Summary "A Scalable Logical Attack Graph Generation Approach"; author "GchlDev"; project URL "Github: https://github.com/GchlDev/ThreatWeaver"
  - Releases 0.7.14 (2025-07-14) and 1.0.0 (2025-10-31)
  - Proprietary non-commercial "Technical Usage Statement" licence that forbids modified or derivative versions
  - No paper or DOI is cited
  - Source: [PyPI threat-weaver](https://pypi.org/project/threat-weaver/)
- GitHub repo:
  - README: "extensible logical attack-graph generation and analysis tool… One of its main design goals is to overcome the limitations of static tools like MulVAL, which struggle to incrementally generate attack graphs in dynamic environments."
  - Files: 3H1G.P (MulVAL-format benchmark), interaction.yaml, main.py
  - Created 2025-07-14. The owner profile has no real name or affiliation. No paper is cited.
  - Source: [GitHub GchlDev/ThreatWeaver](https://github.com/GchlDev/ThreatWeaver)
- The ScienceDirect article page (PII S0167404826001586) was blocked with a Cloudflare 403 — [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S0167404826001586)

### Inferences
- The report should phrase this as "likely the code release of Gao et al. (2026)", not as an established fact.
- ThreatWeaver explicitly targets incremental attack-graph generation as a MulVAL alternative. That makes it a direct, non-learning baseline or competitor for the user's incremental-update contribution. Its licence restricts modification.

### Gaps
- Whether the paper text cites github.com/GchlDev/ThreatWeaver, or names the tool "ThreatWeaver", could not be checked because the full text is paywalled and was bot-blocked.

## C8. SPGNN-API venue

### Takeaway
"TIFS 2024" is correct and "arXiv-only" is wrong. The paper has an arXiv preprint (2305.19487, May 2023) and a journal version in IEEE TIFS vol. 19 (2024).

### Cited Findings
- Crossref record:
  - "SPGNN-API: A Transferable Graph Neural Network for Attack Paths Identification and Autonomous Mitigation"
  - IEEE Transactions on Information Forensics and Security, vol. 19, pp. 1601–1613, issued 2024
  - Authors Houssem Jmal, Firas Ben Hmida, Nardine Basta, Muhammad Ikram, Mohamed Ali Kaafar, Andy Walker
  - DOI 10.1109/TIFS.2023.3338965
  - Source: [Crossref](https://api.crossref.org/works/10.1109/TIFS.2023.3338965)
- arXiv 2305.19487 (published 2023-05-31) carries the comment "IEEE Transactions on Information Forensics & Security (TIFS)". The abstract reports ">= 95%" shortest-path accuracy and "outperforming the attack graph baseline by 47%" — [arXiv 2305.19487](https://arxiv.org/abs/2305.19487)

### Inferences
- Cite it as: Jmal et al., IEEE TIFS 19:1601–1613, 2024, DOI 10.1109/TIFS.2023.3338965.

### Gaps
- The abstract does not name MulVAL as the "attack graph baseline". The claim "compared against MulVAL" was not verified because the full text was not read.

## C9. Saha (CCS 2008) and the Scientific Reports 2026 paper

### Takeaway
Saha (CCS '08) is confirmed and its abstract states an incremental recomputation algorithm on MulVAL. The specific "incremental tabled evaluation in XSB" mechanism is not in the abstract and was not verified. The Scientific Reports paper is real: Mingsheng Yang et al., Sci. Rep. 16:6451 (2026), DOI 10.1038/s41598-026-37012-0. Its Table 8 shows 58 s vs 1073 s at 100 hosts. The "matches MulVAL" claim holds only at the level of reachable hosts.

### Cited Findings
- Saha bibliographic record: Diptikalyan Saha, "Extending logical attack graphs for efficient vulnerability analysis", Proc. 15th ACM CCS, 2008, pp. 63–74, DOI 10.1145/1455770.1455780 — [Crossref search](https://api.crossref.org/works?query.bibliographic=Extending%20logical%20attack%20graphs%20for%20efficient%20vulnerability%20analysis)
- Saha abstract: "we extend the MulVAL framework … present an expressive view of the attack graph by including negation … we present an incremental algorithm which efficiently recomputes the attack graph in response to the changes in the inputs… useful for mutation or 'what-if' analysis" — [OpenAlex](https://api.openalex.org/works/doi:10.1145/1455770.1455780). The ACM DL returned 403: [ACM DL](https://dl.acm.org/doi/10.1145/1455770.1455780)
- Sci. Rep. bibliographic record: "A self-evolution cyber attack scheme generation system for cybersecurity evaluation", Mingsheng Yang, Yan Jia, Yangyang Mei, Jie Yang, Weihong Han; Scientific Reports 16, 6451, published 2026-01-28 — [Nature](https://www.nature.com/articles/s41598-026-37012-0)
- Sci. Rep. method:
  - Rules are "stored in a structured format (Datalog)", and parsing "refers to the implementation method of the MulVAL system".
  - Self-evolution means updating "incrementally … without requiring a full recomputation from scratch", by recomputing "affected subgraphs".
  - Source: [Nature](https://www.nature.com/articles/s41598-026-37012-0)
- Sci. Rep. results:
  - On agreement with MulVAL: "the reachable host information obtained by the two systems is consistent".
  - Table 8 (system vs MulVAL): 10 hosts 62 ms vs 838 ms; 20 hosts 69 ms vs 62 s; 50 hosts 158 ms vs 264 s; 100 hosts **58 s vs 1073 s**; 200 hosts 71 s vs "–"; 500 hosts 1339 s vs "–".
  - Sources: [Nature article](https://www.nature.com/articles/s41598-026-37012-0), [Table 8](https://www.nature.com/articles/s41598-026-37012-0/tables/8)

### Inferences
- The Sci. Rep. system displays attack graphs at host granularity. "Matches MulVAL" should be worded as "same reachable-host set as MulVAL", not as an equivalent logical attack graph.

### Gaps
- Saha's use of XSB incremental tabling was not checked against the full text, which was paywalled (ACM 403). Treat it as plausible but unverified; the author has related work on incremental tabled evaluation.

## C10. Stevanovic & Wachter, arXiv 2609.15523

### Takeaway
The arXiv record is confirmed. The ESORICS 2026 workshop acceptance appears only in the authors' own arXiv comment. It is consistent with the ESORICS-26 Workshop Chair being D. Hitaj, but the specific workshop is not named and I could not independently confirm it.

### Cited Findings
- arXiv record:
  - 2609.15523v1, submitted 2026-09-14
  - "Automating Attack Graph Construction for Agentic Pentesting. Towards Neuro-Symbolic Vulnerability Hunting", Oliver Stevanovic, Jasmin Wachter; cs.CR (also cs.AI)
  - Method: parses Trivy, Semgrep and Nmap output into MulVAL predicates, uses an LLM-assisted process to build Datalog rules, then runs MulVAL/XSB inference
  - Evaluation on 54 CyBench web CTF tasks: mean coverage 53.7%, 51.9% with full coverage, noise-path rate 83.9%, median end-to-end time 24.9 s (MulVAL 2.7 s)
  - Source: [arXiv 2609.15523](https://arxiv.org/abs/2609.15523)
- arXiv comment: "Cite as: Stevanovic, O., & Wachter, J. (2026)… In D. Hitaj et al. (Eds.), ESORICS 2026 workshops. Springer Nature Switzerland AG" — [arXiv API](https://export.arxiv.org/api/query?id_list=2609.15523)
- ESORICS 2026 "Workshop Chair: Dorjan Hitaj"; workshops may opt into "the Springer workshop volume" — [ESORICS 2026 Call for Workshops](https://sites.google.com/di.uniroma1.it/esorics2026/call-for/workshops)

### Inferences
- Describe it as "to appear in the ESORICS 2026 workshops proceedings (Springer), per the authors". It is a workshop paper, so it is outside CCF scope even though the ESORICS main conference is CCF-B.

### Gaps
- Which ESORICS-26 workshop accepted it was not identified. It is not on the main-conference accepted-papers page, as expected for a workshop paper.

## C11. Binyamini et al., KDD 2021

### Takeaway
Confirmed. The exact title is "A Framework for Modeling Cyber Attack Techniques from Security Vulnerability Descriptions".

### Cited Findings
- Bibliographic record: Hodaya Binyamini, Ron Bitton, Masaki Inokuchi, Tomohiko Yagyu, Yuval Elovici, Asaf Shabtai; Proc. 27th ACM SIGKDD (KDD '21), pp. 2574–2583, 2021-08-14; DOI 10.1145/3447548.3467159 — [Crossref search](https://api.crossref.org/works?query.bibliographic=Binyamini%20Framework%20for%20Modeling%20Cyber%20Attack%20Techniques)
- Abstract: "derives a new interaction rule that models the attack; this new rule is then integrated within the MulVal attack graph tool". The pipeline is an NVD-trained cybersecurity language model, an RNN entity extractor, logistic regression to complete missing information, and a transition probability matrix to generate rules — [Semantic Scholar](https://api.semanticscholar.org/graph/v1/paper/DOI:10.1145/3447548.3467159?fields=title,abstract,venue,year)

### Inferences
- This is the closest KDD (CCF-A) precedent for learning to generate MulVAL rules. It generates interaction rules from text, not graphs, and does no incremental updating.

### Gaps
- None.

## C12. DeepAG (TDSC 2023) and PIGNN (JCP 2025)

### Takeaway
Both are confirmed. DeepAG builds attack graphs from system logs, using a transformer and LSTM rather than MulVAL, and has an "online update" mechanism. PIGNN is a physics-informed GNN that reports F1 0.9308 on full-path prediction.

### Cited Findings
- DeepAG bibliographic record: "DeepAG: Attack Graph Construction and Threats Prediction With Bi-Directional Deep Learning", Teng Li, Ya Jiang, Chi Lin, Mohammad S. Obaidat, Yulong Shen, Jianfeng Ma; IEEE TDSC vol. 20, pp. 740–757, 2023; DOI 10.1109/TDSC.2022.3143551 — [Crossref search](https://api.crossref.org/works?query.bibliographic=DeepAG%20attack%20graph%20construction)
- DeepAG abstract: "utilizing system logs to detect threats and predict the attack paths … constructs the attack graphs … offers the mechanisms of Out-Of-Vocabulary (OOV) word processor and online update" — [Semantic Scholar](https://api.semanticscholar.org/graph/v1/paper/DOI:10.1109/TDSC.2022.3143551?fields=title,abstract)
- PIGNN bibliographic record: "Physics-Informed Graph Neural Networks for Attack Path Prediction", Journal of Cybersecurity and Privacy 5(2), article 15, published 2025-04-10; DOI 10.3390/jcp5020015. Authors (Crossref): Marin François, Pierre-Emmanuel Arduin, Myriam Merad — [Crossref](https://api.crossref.org/works/10.3390/jcp5020015)
- PIGNN abstract: "its potential for full-path prediction remains largely untapped … dataset of 1033 detailed environment graphs … achieving an F1 score of 0.9308 for full-path prediction" — [Crossref](https://api.crossref.org/works/10.3390/jcp5020015)

### Inferences
- DeepAG's "online update" adapts the model to new log patterns. It does not incrementally update a MulVAL logical attack graph, so it is weak prior art for MulVAL-rule incremental updating.

### Gaps
- PIGNN first-author name order is unclear. Crossref gives given "Marin", family "François", but the DBLP key "MarinAM25" implies the surname is Marin (i.e., François Marin). Check the MDPI page before citing.
