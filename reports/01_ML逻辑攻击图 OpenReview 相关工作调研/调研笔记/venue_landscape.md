# OpenReview-based top venues (2024–2027) for ML-based generation and incremental update of MulVAL-rule logical attack graphs

Research date: 2026-11-12. Method: every venue/year was checked against the OpenReview API (`https://api2.openreview.net/groups?id=...` and `?parent=...`). The API returns the group's own header (title, location, submission dates). Official CFP pages, the official CCF 7th-edition PDF and the CORE portal were also checked. "OR" means OpenReview. Dates marked "UTC" come from OpenReview group headers. Dates marked "AoE" come from CFPs. A group that exists only proves the venue set up OpenReview for that track; it does not prove volume. OpenReview's notes endpoint returned a bot challenge (403), so submission counts were not pulled.

## Q1. Which venues actually review on OpenReview, per year (2024 / 2025 / 2026 / 2027)?

### Takeaway
On OpenReview in every year checked: ICLR, NeurIPS (main and D&B, renamed E&D in 2026), ICML, TMLR, KDD (all research/ADS/D&B tracks), ARR, COLM, UAI, LoG, and AISTATS (2025 onward). AAAI moved to OpenReview from AAAI-25. The Web Conference used OpenReview in 2024 and 2025, moved its research tracks to EasyChair in 2026, and returns to OpenReview in 2027. IJCAI, ECAI, CIKM and all the core security venues (S&P, USENIX Security, CCS, NDSS, ACSAC, RAID, AISec, SaTML from 2025, CAMLIS) do not use OpenReview for their main tracks. They use HotCRP, CMT, Chairing Tool or EasyChair. Some of them host workshops on OpenReview.

### Cited Findings

**A. Main ML/AI/DM venues: verification table (✓ = OpenReview group exists, with header shown; ✗ = not on OpenReview)**

| Venue / track | 2024 | 2025 | 2026 | 2027 | Evidence |
|---|---|---|---|---|---|
| ICLR (main) | ✓ deadline Sep 29 2023 UTC, Vienna | ✓ deadline Oct 02 2024 UTC, Singapore | ✓ deadline Sep 25 2025 UTC, Rio de Janeiro | ✓ group exists, San Francisco, CA; CFP paper deadline Sep 25 2026 AoE | [ICLR 2024](https://openreview.net/group?id=ICLR.cc/2024/Conference), [2025](https://openreview.net/group?id=ICLR.cc/2025/Conference), [2026](https://openreview.net/group?id=ICLR.cc/2026/Conference), [2027](https://openreview.net/group?id=ICLR.cc/2027/Conference), [ICLR 2027 CFP](https://iclr.cc/Conferences/2027/CallForPapers) |
| NeurIPS (main) | ✓ deadline May 22 2024 UTC, Vancouver | ✓ deadline May 16 2025 UTC, San Diego | ✓ deadline May 07 2026 UTC, Sydney; CFP "All authors must have an OpenReview profile" | ✗ no group yet (API 404 for `NeurIPS.cc/2027/Conference` on 2026-11-12) | [2024](https://openreview.net/group?id=NeurIPS.cc/2024/Conference), [2025](https://openreview.net/group?id=NeurIPS.cc/2025/Conference), [2026](https://openreview.net/group?id=NeurIPS.cc/2026/Conference), [NeurIPS 2026 CFP](https://neurips.cc/Conferences/2026/CallForPapers), [API check 2027](https://api2.openreview.net/groups?id=NeurIPS.cc/2027/Conference) |
| NeurIPS Datasets & Benchmarks, renamed **Evaluations and Datasets Track** in 2026 | ✓ D&B deadline Jun 06 2024 UTC | ✓ D&B deadline May 16 2025 UTC | ✓ `NeurIPS.cc/2026/Evaluations_and_Datasets_Track`, deadline May 07 2026 UTC. CFP: "Formerly the Datasets & Benchmarks Track", OpenReview portal "separate from the Main Track portal". `.../2026/Datasets_and_Benchmarks_Track` returns 404 | — | [D&B 2024](https://openreview.net/group?id=NeurIPS.cc/2024/Datasets_and_Benchmarks_Track), [D&B 2025](https://openreview.net/group?id=NeurIPS.cc/2025/Datasets_and_Benchmarks_Track), [E&D 2026](https://openreview.net/group?id=NeurIPS.cc/2026/Evaluations_and_Datasets_Track), [E&D 2026 CFP](https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets) |
| ICML | ✓ deadline Feb 02 2024 UTC, Vienna | ✓ deadline Jan 31 2025 UTC, Vancouver | ✓ deadline Jan 29 2026 UTC, Seoul; CFP "submitted through OpenReview" | ✓ group exists, Rio de Janeiro; dates page lists "Suggested OpenReview Account Creation Deadline Jan 08 '27" | [2024](https://openreview.net/group?id=ICML.cc/2024/Conference), [2025](https://openreview.net/group?id=ICML.cc/2025/Conference), [2026](https://openreview.net/group?id=ICML.cc/2026/Conference), [2027](https://openreview.net/group?id=ICML.cc/2027/Conference), [ICML 2026 CFP](https://icml.cc/Conferences/2026/CallForPapers), [ICML 2027 dates](https://icml.cc/Conferences/2027/Dates) |
| AAAI (main technical track) | ✗ no `AAAI.org/2024/Conference` group (API 404); only AAAI-24 *workshops* on OR. AAAI-24 main track reportedly used CMT (`cmt3.research.microsoft.com/AAAI2024`); **unverified**, the only source is a blog | ✓ AAAI-25, deadline Aug 16 2024 UTC, Philadelphia | ✓ AAAI-26, deadline Aug 02 2025 UTC | ✓ AAAI-27, deadline Jul 29 2026 UTC, Montréal; CFP "OpenReview submission site opens… June 30, 2026" | [API 404 2024](https://api2.openreview.net/groups?id=AAAI.org/2024/Conference), [AAAI-25](https://openreview.net/group?id=AAAI.org/2025/Conference), [AAAI-26](https://openreview.net/group?id=AAAI.org/2026/Conference), [AAAI-27](https://openreview.net/group?id=AAAI.org/2027/Conference), [AAAI-27 main track call](https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/) |
| IJCAI (main track) | ✗ OR has only `ijcai.org/IJCAI/2024/Workshop`; the main-track platform was not verified | ✗ CMT. CFP: keywords "called 'subject areas' in CMT"; only workshops on OR | ✗ IJCAI-ECAI 2026 used Chairing Tool (`chairingtool.com/conferences/IJCAIECAI2026/main-track`); only workshops on OR | Platform not stated on the main CFP page, which links a separate "Submission Process" page; no IJCAI 2027 group on OR (**unverified**) | [OR parent listing](https://api2.openreview.net/groups?parent=ijcai.org/IJCAI), [IJCAI 2025 CFP](https://2025.ijcai.org/?p=1068), [IJCAI-ECAI 2026 CFP](https://2026.ijcai.org/ijcai-ecai-2026-call-for-papers-main-track/), [IJCAI 2027 CFP](https://2027.ijcai.org/ijcai-2027-call-for-papers-main-track/) |
| KDD Research Track | ✓ `KDD.org/2024/Research_Track`, deadline Feb 09 2024 UTC | ✓ two cycles: `Research_Track_August` (Aug 09 2024 UTC) and `Research_Track_February` (Feb 11 2025 UTC) | ✓ `Research_Track_August` (Aug 01 2025 UTC) and `Research_Track_Cycle_2` (Feb 09 2026 UTC) | ✓ `Research_Track_Cycle_1` (deadline Jul 27 2026 UTC). CFP: "We will use OpenReview to manage the submissions and reviewing" | [2024](https://openreview.net/group?id=KDD.org/2024/Research_Track), [2025 Feb](https://openreview.net/group?id=KDD.org/2025/Research_Track_February), [2026 C2](https://openreview.net/group?id=KDD.org/2026/Research_Track_Cycle_2), [2027 C1](https://openreview.net/group?id=KDD.org/2027/Research_Track_Cycle_1), [KDD 2027 Research CFP](https://kdd2027.kdd.org/research-track-call-for-papers/) |
| KDD Applied Data Science (ADS) Track | ✓ `KDD.org/2024/Applied_Data_Science_Track` (Feb 09 2024 UTC) | ✓ `ADS_Track_August`, `ADS_Track_February` | ✓ `ADS_Track_August` (Aug 01 2025 UTC), `ADS_Track_Cycle_2` | ✓ `Applied_Data_Science_Track_Cycle_1` (Jul 27 2026 UTC) | [2024 ADS](https://openreview.net/group?id=KDD.org/2024/Applied_Data_Science_Track), [2027 ADS C1](https://openreview.net/group?id=KDD.org/2027/Applied_Data_Science_Track_Cycle_1), [KDD 2027 ADS CFP](https://kdd2027.kdd.org/applied-data-science-ads-track-call-for-papers/) |
| KDD Datasets & Benchmarks / AI4Sciences / Blue Sky | — | ✓ `Datasets_and_Benchmarks_Track_February` | ✓ `Datasets_and_Benchmark_Track_August`, `..._Cycle_2`, `AI4Sciences_Track_February`, `Blue_Sky_Ideas_Track` | ✓ `Datasets_and_Benchmarks_Track_Cycle_1` and `_Cycle_2`, `AI4Sciences_Track_Cycle_1` | [KDD.org/2027 children](https://api2.openreview.net/groups?parent=KDD.org/2027), [KDD.org/2026 children](https://api2.openreview.net/groups?parent=KDD.org/2026) |
| The Web Conference (WWW), research tracks | ✓ `ACM.org/TheWebConf/2024/Conference`, deadline Oct 13 2023 UTC, Singapore | ✓ `.../2025/Conference`, deadline Oct 15 2024 UTC, Sydney | ✗ **research tracks on EasyChair** (WWW 2026 CFP links "EasyChair"). Only `.../2026/Industry` (deadline Oct 08 2025 UTC, Dubai) and workshops are on OR | ✓ `.../2027/Conference_Long_Papers` (deadline Oct 26 2026 UTC, Dublin), plus `Conference_Short_Papers`, `Resource_Papers`, `Demos`, `PhD_Symposium`. CFP: "submissions and reviewing are managed through OpenReview" | [2024](https://openreview.net/group?id=ACM.org/TheWebConf/2024/Conference), [2025](https://openreview.net/group?id=ACM.org/TheWebConf/2025/Conference), [WWW 2026 research CFP](https://www2026.thewebconf.org/calls/research-tracks.html), [2026 Industry](https://openreview.net/group?id=ACM.org/TheWebConf/2026/Industry), [2027](https://openreview.net/group?id=ACM.org/TheWebConf/2027), [WWW 2027 research CFP](https://www2027.thewebconf.org/?p=296) |
| ACL Rolling Review (ACL/EMNLP/NAACL/EACL/COLING/AACL) | ✓ cycles February, April, June, August, October, December 2024 | ✓ cycles February, May, July, October 2025 | ✓ cycles January, March, May, August, October 2026 | 2027 cycles not yet created/posted | [ARR 2024 children](https://api2.openreview.net/groups?parent=aclweb.org/ACL/ARR/2024), [ARR 2025](https://api2.openreview.net/groups?parent=aclweb.org/ACL/ARR/2025), [ARR 2026](https://api2.openreview.net/groups?parent=aclweb.org/ACL/ARR/2026), [ARR dates](http://aclrollingreview.org/dates) |
| COLM | ✓ deadline Mar 30 2024 UTC, Philadelphia | ✓ deadline Mar 29 2025 UTC, Montreal | ✓ deadline Apr 01 2026 UTC, San Francisco | No 2027 group yet | [2024](https://openreview.net/group?id=colmweb.org/COLM/2024/Conference), [2025](https://openreview.net/group?id=colmweb.org/COLM/2025/Conference), [2026](https://openreview.net/group?id=colmweb.org/COLM/2026/Conference) |
| AISTATS | ✗ no `aistats.org/AISTATS/2024` group (the parent lists only 2025–2027); 2024 platform **unverified** | ✓ deadline Oct 11 2024 UTC, Mai Khao, Thailand | ✓ deadline Oct 03 2025 UTC, Tangier | ✓ group exists, Montréal; deadline not in header | [parent](https://api2.openreview.net/groups?parent=aistats.org/AISTATS), [2025](https://openreview.net/group?id=aistats.org/AISTATS/2025/Conference), [2026](https://openreview.net/group?id=aistats.org/AISTATS/2026/Conference), [2027](https://openreview.net/group?id=aistats.org/AISTATS/2027/Conference) |
| UAI | ✓ deadline Feb 10 2024 UTC, Barcelona | ✓ deadline Feb 11 2025 UTC, Rio de Janeiro | ✓ deadline Feb 26 2026 UTC | No 2027 group yet | [2024](https://openreview.net/group?id=auai.org/UAI/2024/Conference), [2025](https://openreview.net/group?id=auai.org/UAI/2025/Conference), [2026](https://openreview.net/group?id=auai.org/UAI/2026/Conference) |
| Learning on Graphs (LoG) | ✓ deadline Sep 12 2024 UTC, virtual | ✓ deadline Aug 30 2025 UTC, Arizona State Univ.; also a `NeurIPS_Fast_Track` group | ✓ group exists. Conference "November 20-22, 2026 Northeastern University, Boston"; the accepted-paper tab is already live | — | [2024](https://openreview.net/group?id=logconference.io/LOG/2024/Conference), [2025](https://openreview.net/group?id=logconference.io/LOG/2025/Conference), [2026](https://openreview.net/group?id=logconference.io/LOG/2026/Conference), [LoG site](https://logconference.org/) |
| CIKM | ✗ OR has only `ACM.org/CIKM/2024/Workshop` (main-track platform not verified) | ✗ only `ACM.org/CIKM/2025/Workshop` | ✗ main track on EasyChair ("CIKM 2026 Full Research Track", `easychair.org/my/conference?conf=cikm26`); only workshops on OR | — | [OR parent](https://api2.openreview.net/groups?parent=ACM.org/CIKM), [CIKM 2026 CFP](https://cikm2026.diag.uniroma1.it/full-research-papers/) |
| ECAI | No ECAI group on OR (2024 platform **unverified**) | ✗ ECAI 2025 used EasyChair (`easychair.org/conferences/?conf=ecai20250`) | Merged into IJCAI-ECAI 2026 (Chairing Tool, see the IJCAI row) | — | [ECAI 2025 CFP](https://ecai2025.org/call-for-papers/), [IJCAI-ECAI 2026 CFP](https://2026.ijcai.org/ijcai-ecai-2026-call-for-papers-main-track/) |

**B. Journals on OpenReview**
- TMLR (Transactions on Machine Learning Research) reviews on OpenReview with rolling submission: "We use the reviewing and publication systems on OpenReview", "We employ a rolling submission process". It announced a "Journal to Conference Certification" and joined the NeurIPS/ICML/ICLR Journal-to-Conference Track (news item dated 2025.10.21). In 2025 TMLR paused new submissions over the holidays and reopened January 6, 2026 — [TMLR homepage](https://jmlr.org/tmlr/); [OR group TMLR](https://openreview.net/group?id=TMLR)
- DMLR ("Journal of Data-centric Machine Learning Research", website data.mlr.press) has an OpenReview group with a `DMLR/-/Submission` invitation — [OR group DMLR](https://openreview.net/group?id=DMLR)
- The ICML 2027 site navigation includes a "Journal To Conference Track" link — [ICML 2027 Dates](https://icml.cc/Conferences/2027/Dates)

**C. Security venues: NOT on OpenReview (HotCRP or other)**

| Venue | Year checked | Platform | Evidence |
|---|---|---|---|
| IEEE S&P | 2027 | HotCRP. The CFP mentions "HotCRP issues currently affecting outgoing email" and "a HotCRP comment" during rebuttal | [S&P 2027 CFP](https://sp2027.ieee-security.org/cfpapers.html) |
| USENIX Security | 2026, 2027 | HotCRP (`sec26cycle1/2.usenix.hotcrp.com`, `sec27cycle1/2.usenix.hotcrp.com`) | [Sec '26 CFP](https://www.usenix.org/conference/usenixsecurity26/call-for-papers), [Sec '27 CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers) |
| ACM CCS | 2025, 2026 | HotCRP (`ccs2025a/b.hotcrp.com`, `ccs2026a/b.hotcrp.com`) | [CCS 2025 CFP](https://www.sigsac.org/ccs/CCS2025/call-for-papers/), [CCS 2026 CFP](https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html) |
| NDSS | 2026, 2027 | HotCRP (`ndss26-summer/fall.hotcrp.com`, `ndss27-fall.hotcrp.com`) | [NDSS 2026 CFP](https://www.ndss-symposium.org/ndss2026/submissions/call-for-papers/), [NDSS 2027 CFP](https://www.ndss-symposium.org/ndss2027/submissions/call-for-papers/) |
| IEEE SaTML | 2023, 2024 = **OpenReview**; 2025, 2027 = HotCRP | 2023: OR API v1 group "First IEEE Conference on Secure and Trustworthy Machine Learning", deadline Sep 02 2022. 2024: OR group, deadline Oct 12 2023 UTC. 2025: "Submission site: https://hotcrp.satml.org". 2027: `satml27.hotcrp.com`, with OR used only for SaTML 2027 workshops. 2026: **unverified** (page did not render) | [OR SaTML 2023](https://openreview.net/group?id=IEEE.org/SaTML/2023/Conference), [OR SaTML 2024](https://openreview.net/group?id=IEEE.org/SaTML/2024/Conference), [SaTML 2025 CFP](https://satml.org/2025/participate-cfp/), [satml.org (2027)](https://satml.org/) |
| ACM AISec (CCS workshop) | 2026 | HotCRP (`aisec26.hotcrp.com`) | [aisec.cc](https://aisec.cc/) |
| ACSAC | 2026 | HotCRP. `papers.submit.acsac.org` runs HotCRP and shows "98 of 641 submissions accepted" | [ACSAC 2026 papers CFP](https://www.acsac.org/2026/submissions/papers/), [ACSAC submit site](https://papers.submit.acsac.org/) |
| RAID | 2025 (2026 **unverified**, JS-rendered page) | HotCRP (`raid2025.hotcrp.com`) | [RAID 2025 CFP](https://raid2025.github.io/call.html) |
| CAMLIS | 2025 | Microsoft CMT (notifications "sent through Microsoft CMT"). Source is a CAMLIS CFP FAQ page on a squarespace mirror, so medium confidence | [CAMLIS CFP FAQ](https://keegan-hines-7fs2.squarespace.com/cfp-faq-1) |

### Inferences
- "Uses OpenReview" changes from year to year. WWW (✓ 2024, ✓ 2025, ✗ 2026, ✓ 2027), SaTML (✓ 2023–24, ✗ 2025+) and AAAI (✗ 2024, ✓ 2025+) all switched platforms. Check the target year's CFP before planning.
- The security community uses HotCRP almost without exception. A strictly OpenReview-only target list therefore leaves out the venues whose reviewers know MulVAL and attack graphs best (CCS, S&P, USENIX Security, NDSS, ACSAC, RAID).

### Gaps
- Platforms not individually verified: IJCAI 2024 and IJCAI 2027 main tracks, AISTATS 2024, ECAI 2024, CIKM 2024/2025 main tracks, SaTML 2026, RAID 2026. In each case OpenReview has no main-track group, which strongly suggests not-OR but does not confirm the actual platform.
- Submission volume could not be pulled because OpenReview's notes endpoint returned a bot challenge, which was not bypassed.
- Other OpenReview journals (for example the `ACM.org/JDS` group seen in the ACM namespace) were not examined.

## Q2. Rankings: CCF (2022 6th edition vs. 2026 7th edition) and CORE (CORE2023 vs. ICORE2026)

### Takeaway
CCF published its **7th edition list on 2026-03-31**, with an erratum update on 2026-04-09. Compared with 2022, **ICLR is newly added as CCF-A (AI)** and **IJCAI is now CCF-B (AI)**, down from A. NeurIPS, ICML, AAAI and ACL remain A. KDD remains A and CIKM B in the data-mining field. WWW remains A in 交叉/综合/新兴. S&P, CCS, USENIX Security and NDSS remain A in security, with ACSAC and RAID at B. COLM, LoG, TMLR, SaTML, AISec and CAMLIS are not listed. In CORE, the newest round is labelled **ICORE2026**. Every ML/AI top venue keeps its CORE2023 rank there; COLM, LoG, SaTML, AISec and CAMLIS are unranked.

### Cited Findings
- The official CCF announcement says the 7th edition was formally released on 2026-03-31. Compared with the 2022 edition it adds 14 journals and 23 conferences, upgrades 6 journals and 5 conferences, removes 1 conference, and downgrades 2 conferences and 1 journal. The review meeting was held 2026-01-11 and the president's meeting finalised results on 2026-01-27. The list was "updated 4月9日, 修正了一个勘误" — [CCF official page](https://www.ccf.org.cn/Academic_Evaluation/By_category/); [official PDF 第七版…（正式版）](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)
- Official 7th-edition PDF, 人工智能 conferences. A: AAAI, NeurIPS, ACL, CVPR, ICCV, ICML, **ICLR (#7, publisher "OpenReview")**. B: COLT, EMNLP, ECAI, ECCV, ICRA, ICAPS, ICCBR, COLING, KR, UAI, AAMAS, PPSN, NAACL, **IJCAI (#14)**. C includes AISTATS (#1) — [official PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F). Two independent copies match: [SZU copy](https://csse.szu.edu.cn/staff/CCF/International_Recommended_Directory.pdf) and [ccf.atom.im](https://ccf.atom.im/), which says "此目录为2026年3月中国计算机学会通过的第七版目录" and shows IJCAI as B.
- The official per-field HTML page for AI still showed the 2022 list on 2026-11-12: IJCAI is #7 in class A and ICLR is absent. This confirms the 2022 baseline: ICLR not listed, IJCAI A — [CCF AI page (2022 content)](https://www.ccf.org.cn/Academic_Evaluation/AI/)
- 7th-edition 数据库/数据挖掘/内容检索 conferences: A = SIGMOD, SIGKDD, ICDE, SIGIR, VLDB. B includes CIKM (#1), WSDM, ECML-PKDD, ICDM, SDM, RecSys — [official PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)
- 7th-edition 交叉/综合/新兴 conferences: A = WWW, RTSS — [official PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F); 2022 page also lists WWW in A — [CCF Cross_Compre_Emerging page](https://www.ccf.org.cn/Academic_Evaluation/Cross_Compre_Emerging/)
- 7th-edition 网络与信息安全 conferences. A: CCS, EUROCRYPT, S&P, CRYPTO, USENIX Security, NDSS. B: ACSAC (#1), ASIACRYPT, ESORICS, FSE, CSFW, SRDS, CHES, DSN, RAID (#9), PKC, TCC. C includes AsiaCCS, DIMVA, EuroS&P (#25), CODASPY. SaTML, AISec and CAMLIS do not appear — [official PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F); the 2022 security page shows the same A/B entries for ACSAC and RAID — [CCF NIS page](https://www.ccf.org.cn/Academic_Evaluation/NIS/)
- 7th-edition AI journals, class A: AI, TPAMI, IJCV, JMLR. TMLR and DMLR are not listed — [official PDF](https://www.ccf.org.cn/ccf/contentcore/resource/download?ID=112CF3BF7E1140ACEB271ADAED12A67ADFABB8FF099E40C2759502A85C8A281F)
- CORE portal: the newest ranking source is "ICORE2026" (others: CORE2023, CORE2021, …). Ranks were identical in CORE2023 and ICORE2026 for: ICLR A*, NeurIPS A*, ICML A*, AAAI A*, IJCAI A*, KDD A*, WWW A*, ACL A*, EMNLP A*, NAACL A, AISTATS A, UAI A, CIKM A, ECAI A, CCS A*, SP (IEEE S&P) A*, USENIX-Security A*, NDSS A*, ACSAC A, RAID A, EuroS&P A, AsiaCCS A. COLM, Learning on Graphs, SaTML, AISec and CAMLIS returned no rows — [CORE portal ICLR](https://portal.core.edu.au/conf-ranks/?search=ICLR&by=all&source=ICORE2026&sort=atitle&page=1); [CORE portal search (CORE2023)](https://portal.core.edu.au/conf-ranks/?search=ICLR&by=all&source=CORE2023&sort=atitle&page=1)

**Consolidated ranking table**

| Venue | CCF field | CCF 2022 (6th) | CCF 2026 (7th) | CORE2023 | ICORE2026 |
|---|---|---|---|---|---|
| ICLR | 人工智能 | not listed | **A (new)** | A* | A* |
| NeurIPS (incl. E&D track*) | 人工智能 | A | A | A* | A* |
| ICML | 人工智能 | A | A | A* | A* |
| AAAI | 人工智能 | A | A | A* | A* |
| IJCAI | 人工智能 | A | **B (downgraded)** | A* | A* |
| ACL / EMNLP / NAACL (via ARR) | 人工智能 | A / B / B | A / B / B | A* / A* / A | A* / A* / A |
| COLM | — | not listed | not listed | unranked | unranked |
| AISTATS | 人工智能 | C | C | A | A |
| UAI | 人工智能 | B | B | A | A |
| ECAI | 人工智能 | B | B | A | A |
| KDD (SIGKDD; Research, ADS, D&B tracks*) | 数据库/数据挖掘/内容检索 | A | A | A* | A* |
| CIKM | 数据库/数据挖掘/内容检索 | B | B | A | A |
| WWW (TheWebConf) | 交叉/综合/新兴 | A | A | A* | A* |
| LoG | — | not listed | not listed | unranked | unranked |
| TMLR / DMLR (journals) | — | not listed | not listed | n/a (CORE conference list) | n/a |
| IEEE S&P / CCS / USENIX Sec / NDSS | 网络与信息安全 | A | A | A* | A* |
| ACSAC / RAID | 网络与信息安全 | B / B | B / B | A / A | A / A |
| SaTML / AISec / CAMLIS | — | not listed | not listed | unranked | unranked |

*The CCF 2026 notes say that conferences count only "正式长文", not short papers, workshops or other tracks. Whether a given school treats NeurIPS E&D or KDD ADS/D&B papers as CCF-A therefore depends on local policy — summarised from [CCF 7th-edition reporting](https://www.scholat.com/orgPost.html?id=5214) and [the official page](https://www.ccf.org.cn/Academic_Evaluation/By_category/).

### Inferences
- For a Chinese evaluation context, the 2026 list shifts the priorities. ICLR now counts as CCF-A, which makes it as valuable as NeurIPS/ICML and strengthens the case for OpenReview-first targeting. IJCAI dropped to CCF-B and is not on OpenReview anyway, so it loses priority.
- Among OpenReview venues that can host a security application, AAAI (A), KDD (A) and WWW 2027 (A) are CCF-A. ICLR, NeurIPS and ICML are also A but are method-centric. LoG and TMLR carry no CCF value.

### Gaps
- The PDF's colour highlighting (new, upgraded or downgraded) is lost in text extraction. The "new" and "downgraded" labels for ICLR and IJCAI therefore come from comparing against the 2022 official page, not from the colour codes.
- I did not find an official per-venue changelog (which 23 conferences were added, which 2 downgraded).

## Q3. Fit: which tracks or areas would host ML generation and incremental update of MulVAL logical attack graphs?

### Takeaway
Best OpenReview fits:
- **AAAI-27/28 main track.** It has explicit keywords "APP: Security & Privacy Applications", "KRR: Neuro-Symbolic Reasoning", "KRR: Logic Programming & Description Logics", "ML: Graph-based Machine Learning" and "ML: Neuro-Symbolic Learning".
- **ICLR**, via the primary areas "neurosymbolic & hybrid AI systems (physics-informed, logic & formal reasoning, etc.)" or "learning on graphs and other geometries & topologies".
- **ICML**'s "application-driven machine learning" area.
- **NeurIPS Evaluations and Datasets Track**, if a MulVAL-labelled multi-dataset benchmark (AIT/LANL/CybORG) is the contribution.
- **KDD Research Track**: "Trustworthy and Responsible Data Science" or graph applications.

WWW 2027's "Security and Privacy" track is web-centric and a weaker fit. The ADS track requires post-deployment metrics.

### Cited Findings
- **ICLR 2027 topic list (verbatim excerpts):** "learning on graphs and other geometries & topologies"; "neurosymbolic & hybrid AI systems (physics-informed, logic & formal reasoning, etc.)"; "societal considerations including fairness, safety, privacy"; "datasets and benchmarks"; "applications to robotics, autonomy, planning"; "general machine learning (i.e., none of the above)" — [ICLR 2027 CFP](https://iclr.cc/Conferences/2027/CallForPapers)
- **NeurIPS 2026 main-track topics (verbatim excerpts):** "AI and network science", "Data-centric aspects of AI", "Decision-making, reinforcement learning, and control", "Deep learning", "Socio-technical aspects of AI", "General machine learning: core contributions in supervised and unsupervised methods". There is no explicit security topic. Tracks are "main, evaluations and datasets, position papers", and "papers cannot be submitted to multiple tracks" — [NeurIPS 2026 CFP](https://neurips.cc/Conferences/2026/CallForPapers)
- **NeurIPS 2026 Evaluations and Datasets Track** "invites submissions that advance the science and practice of evaluation in AI/ML". Datasets and benchmarks remain in scope, and submissions must state which evaluative claims they support — [E&D CFP](https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets)
- **ICML 2026 topic areas:** "application-driven machine learning (innovative techniques, problems, and datasets that are of interest to the machine learning community and driven by the needs of end-users in applications …)"; "trustworthy machine learning (reliability, causality, fairness, interpretability, privacy, robustness, safety, etc.)"; "deep learning"; "evaluation". The ICML 2027 CFP was not yet posted — [ICML 2026 CFP](https://icml.cc/Conferences/2026/CallForPapers); [ICML 2027 CFP placeholder](https://icml.cc/Conferences/2027/CallForPapers)
- **AAAI-27 keywords (verbatim):**
  - "APP: Security & Privacy Applications", "PEAI: Privacy & Security", "MAS: Agentic Safety, Security & Alignment"
  - "ML: Graph-based Machine Learning", "DMKM: Graph Mining & Social Network Analysis", "DMKM: Knowledge Graphs, Linked Data & Semantic Web"
  - "KRR: Neuro-Symbolic Reasoning", "ML: Neuro-Symbolic Learning", "KRR: Logic Programming & Description Logics", "KRR: Action, Change & Spatio-Temporal Reasoning", "KRR: Diagnosis, Abduction & Argumentation"
  - "PRS: Plan Execution, Monitoring, Replanning & Recognition", "GTEP: Game Theory, Equilibrium & Imperfect Information", "MAS: MAS under Uncertainty & Adversarial Agents"
  - No keyword names Datalog or cybersecurity explicitly — [AAAI-27 Areas and Topics](https://aaai.org/conference/aaai/aaai-27/areas-and-topics/)
- **AAAI-27 tracks:** Special Track on AI Alignment and Special Track on AI for Social Impact. Phase 1 uses "Two reviews supplemented by one AI-generated, non-decisional review" — [AAAI-27 page](https://aaai.org/conference/aaai/aaai-27/), [main track call](https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/)
- **KDD 2027 Research Track topic groups:** "Foundations of Knowledge Discovery and Data Science" (including "structured and relational learning from data"), "Modern AI and Big Data" (including reasoning and "knowledge graph construction"), "Trustworthy and Responsible Data Science" (including "data security", adversarial robustness), "Data Science Applications" (including "graphs"). Cybersecurity is not named — [KDD 2027 Research CFP](https://kdd2027.kdd.org/research-track-call-for-papers/)
- **KDD 2027 ADS:** "The emphasis is on papers that either solve or advance the understanding of issues related to deploying data science and AI technologies in real-world settings". "Submissions must include a quantification of the post-launch performance" — [KDD 2027 ADS CFP](https://kdd2027.kdd.org/applied-data-science-ads-track-call-for-papers/)
- **WWW 2027 research tracks (12)** include "Security and Privacy" and "Graph Algorithms and Modeling for the Web". Security and Privacy topics include "Cyber-crime defenses and forensics", "Security in Web-based applications and services", "Security and privacy of machine learning and AI applications", and security of AI agents on the Web — [WWW 2027 research CFP](https://www2027.thewebconf.org/?p=296). The WWW 2026 equivalent was "Security and privacy" — [WWW 2026 CFP](https://www2026.thewebconf.org/calls/research-tracks.html)
- **IJCAI 2027** accepts "any aspect of AI" and especially encourages papers that "cross discipline boundaries within AI". Special tracks: AI4Science, AI and Health, AI, the Arts and Creativity, and AI for Social Good. Limit 7 body pages + 2 reference pages — [IJCAI 2027 CFP](https://2027.ijcai.org/ijcai-2027-call-for-papers-main-track/)
- **LoG** "covers areas broadly related to machine learning on graphs and geometry, with a special focus on review quality" — [LoG site](https://logconference.org/)

**Fit assessment (my judgement, based on the scope text above)**

| Venue (OR) | Best track or area | Fit | Main reason / risk |
|---|---|---|---|
| AAAI-28 (next cycle; AAAI-27 closed) | Main track; keywords APP: Security & Privacy Applications + KRR: Neuro-Symbolic Reasoning / ML: Graph-based ML | **High** | The only OR venue that is CCF-A and has both a security-application keyword and logic-programming/neuro-symbolic keywords. AAAI-27's phased review adds an AI-generated review |
| ICLR 2028 | "neurosymbolic & hybrid AI systems (…logic & formal reasoning…)" or "learning on graphs…" | **Medium-high** | Now CCF-A. Needs a general ML claim, e.g. neural approximation of Datalog fixpoints or incremental reasoning that generalises beyond MulVAL |
| ICML 2027 | "application-driven machine learning" | **Medium-high** | This area exists for problem/dataset-driven work. Jan 22 '27 deadline is near |
| NeurIPS 2027 E&D (or main) | Evaluations and Datasets Track | **High if the benchmark is the contribution** | A benchmark of MulVAL-derived labels over AIT / LANL / CybORG time windows, with the MulVAL/ThreatWeaver baselines, fits "science of evaluation". A method-only paper fits the main track weakly (no security topic) |
| KDD 2027 Cycle 2 / KDD 2028 | Research Track ("Trustworthy and Responsible Data Science"; graph applications) or D&B track | **Medium-high** | CCF-A (DM). ADS is hard without a deployed system and post-launch metrics |
| WWW 2028 | "Security and Privacy" or "Graph Algorithms and Modeling for the Web" | **Medium-low** | CCF-A, but the topics are web/browser/agent-centric. Enterprise-network attack graphs need a web angle |
| LoG | main | Medium (community) / low (ranking) | Strong GNN audience; not CCF/CORE ranked |
| TMLR | rolling | Medium | No deadline pressure; J2C certification route; not CCF-listed |
| UAI / AISTATS | — | Low | Probabilistic/statistical focus |
| COLM / ARR | — | Low unless LLM-centric | Language-model and NLP venues |
| IJCAI 2027 (not OR) | main | Medium | Topic fits "any aspect of AI", but CCF-B now and platform unverified |
| CCS / S&P / USENIX Sec / NDSS / ACSAC / RAID (HotCRP) | — | **Highest topical fit** | Attack-graph experts review there, but these venues are not OpenReview |

### Inferences
- Framing decides the venue. If framed as "learning to perform/approximate incremental Datalog/logic-program inference on graphs", the paper fits ICLR's neurosymbolic area and AAAI KRR. If framed as "security-application GNN with real datasets", it fits AAAI APP, ICML application-driven ML and KDD. If framed as "benchmark/evaluation of attack-graph generation under drift", it fits NeurIPS E&D or KDD D&B.

### Gaps
- ICLR 2028, NeurIPS 2027, AAAI-28 and KDD 2027 Cycle-2 topic lists are not yet published. The notes assume they resemble the current ones (**unverified**).
- ICLR's exact submission-form "primary area" strings for 2027 were not pulled from the OR invitation (the API returned 400). The strings above are the CFP topic list.

## Q4. OpenReview-hosted workshops (2023–2026/27) relevant to ML for security, AI agents for security, neuro-symbolic reasoning, and graph learning

### Takeaway
The most directly relevant OpenReview workshop is **AICS (Artificial Intelligence for Cyber Security) at AAAI**, on OR for AAAI-25, -26 and -27. **AICS 2027's paper deadline is Nov 20, 2026**, with notification Dec 11, 2026. Other OR-hosted options:
- Neuro-symbolic: NeusymBridge (AAAI-26, AAAI-27), NeSy-FM (AAAI-27)
- Graph learning: TGL (NeurIPS'23, KDD'25), GLFrontiers (NeurIPS'23), NPGML (NeurIPS'25), GFM (ICML'26)
- Agent/security: MASEC (NeurIPS'23), SeT LLM (ICLR'24), AIWILD (ICLR'26, NeurIPS'26), FLMSec (NeurIPS'26), A2NetOps (AAAI-27), TrustAgent (AAAI-26)

### Cited Findings
(All titles and dates are from the OpenReview group headers.)

| Year / venue | Workshop (OR title) | Relevance | OR group |
|---|---|---|---|
| AAAI-25 | "The AAAI-25 Workshop on Artificial Intelligence for Cyber Security (AICS)"; deadline Dec 01 2024 UTC | ML for cyber | [AAAI.org/2025/Workshop/AICS](https://openreview.net/group?id=AAAI.org/2025/Workshop/AICS) |
| AAAI-26 | "The AAAI-26 Workshop on Artificial Intelligence for Cyber Security (AICS)"; deadline Oct 30 2025 UTC | ML for cyber | [AAAI.org/2026/Workshop/AICS](https://openreview.net/group?id=AAAI.org/2026/Workshop/AICS) |
| AAAI-27 | "AAAI-27 Workshop on Artificial Intelligence for Cyber Security (AICS) 2027". Site: submission Nov 20, 2026; notification Dec 11, 2026; "special focus on repurposing offensive cybersecurity for defensive use" | ML for cyber (**best match**) | [AAAI.org/2027/Workshop/AICS](https://openreview.net/group?id=AAAI.org/2027/Workshop/AICS), [AICS 2027 site](https://aics.site/AICS2027/) |
| AAAI-24 | AICS **not** among AAAI-24 OR workshops (15 workshops listed, none AICS) | — | [AAAI.org/2024/Workshop children](https://api2.openreview.net/groups?parent=AAAI.org/2024/Workshop) |
| AAAI-27 | "AAAI-27 Workshop on Agents for Autonomous Network Operations: Causal Reasoning, Uncertainty, and Safe Action" (A2NetOps) | agents for network ops | [AAAI.org/2027/Workshop/A2NetOps](https://openreview.net/group?id=AAAI.org/2027/Workshop/A2NetOps) |
| AAAI-27 | "NeSy-FM Workshop @ AAAI 2027: Neuro-Symbolic AI in Large Foundation Models" | neuro-symbolic | [AAAI.org/2027/Workshop/NeSy-FM](https://openreview.net/group?id=AAAI.org/2027/Workshop/NeSy-FM) |
| AAAI-26 / AAAI-27 | NeusymBridge: "Bridging Neurons and Symbols for NLP and Knowledge Graph Reasoning" (2026; deadline Dec 08 2025 UTC); "…for Reasoning over LLMs and Knowledge Graphs @ AAAI 2027" | neuro-symbolic + graphs | [2026](https://openreview.net/group?id=AAAI.org/2026/Workshop/NeusymBridge), [2027](https://openreview.net/group?id=AAAI.org/2027/Workshop/NeusymBridge) |
| AAAI-26 | "AAAI 2026 Workshop on Trust and Control in Agentic AI (TrustAgent)"; deadline Nov 04 2025 UTC | agent safety | [AAAI.org/2026/Workshop/TrustAgent](https://openreview.net/group?id=AAAI.org/2026/Workshop/TrustAgent) |
| AAAI-27 | "Third Workshop on Synthetic & Adversarial ForEnsics" (SAFE 2027) | adversarial/forensics (media-oriented, peripheral) | [AAAI.org/2027/Workshop/SAFE](https://openreview.net/group?id=AAAI.org/2027/Workshop/SAFE) |
| NeurIPS 2023 | "Multi-Agent Security Workshop @ NeurIPS'23" (MASEC); deadline Oct 08 2023 | multi-agent security | [NeurIPS.cc/2023/Workshop/MASEC](https://openreview.net/group?id=NeurIPS.cc/2023/Workshop/MASEC) |
| NeurIPS 2023 | "Temporal Graph Learning Workshop @ NeurIPS 2023"; "NeurIPS 2023 Workshop: New Frontiers in Graph Learning" | temporal/dynamic graphs (matches incremental update) | [TGL](https://openreview.net/group?id=NeurIPS.cc/2023/Workshop/TGL), [GLFrontiers](https://openreview.net/group?id=NeurIPS.cc/2023/Workshop/GLFrontiers) |
| NeurIPS 2024 | "The Third Workshop on New Frontiers in Adversarial Machine Learning" (AdvML-Frontiers); "Red Teaming GenAI: What Can We Learn from Adversaries?"; "The First Workshop on System-2 Reasoning at Scale" | adversarial ML / reasoning | [AdvML-Frontiers](https://openreview.net/group?id=NeurIPS.cc/2024/Workshop/AdvML-Frontiers), [Red_Teaming_GenAI](https://openreview.net/group?id=NeurIPS.cc/2024/Workshop/Red_Teaming_GenAI), [Sys2-Reasoning](https://openreview.net/group?id=NeurIPS.cc/2024/Workshop/Sys2-Reasoning) |
| NeurIPS 2025 | "New Perspectives in Graph Machine Learning" (NPGML; deadline Sep 08 2025); "Workshop on Scaling Environments for Agents" (SEA) | graph ML / agent environments | [NPGML](https://openreview.net/group?id=NeurIPS.cc/2025/Workshop/NPGML), [SEA](https://openreview.net/group?id=NeurIPS.cc/2025/Workshop/SEA) |
| NeurIPS 2026 (Dec 2026) | "Third Workshop on Agents in the Wild: Safety, Security, and Beyond" (AIWILD); "Foundations of Language Model Security: Theory, Practice, and Fundamental Limits" (FLMSec); "Who Verifies the Agents? Toward Reliable Agent Development" (Verify-Agents). Deadlines not in headers; most NeurIPS workshop deadlines fall around Aug–Sep, so these are probably closed (**unverified**) | agent security | [AIWILD](https://openreview.net/group?id=NeurIPS.cc/2026/Workshop/AIWILD), [FLMSec](https://openreview.net/group?id=NeurIPS.cc/2026/Workshop/FLMSec), [Verify-Agents](https://openreview.net/group?id=NeurIPS.cc/2026/Workshop/Verify-Agents) |
| ICLR 2024 | "ICLR 2024 Workshop on Secure and Trustworthy Large Language Models" (SeT LLM); "ICLR 2024 Workshop on Large Language Model (LLM) Agents" | LLM security / agents | [SeT_LLM](https://openreview.net/group?id=ICLR.cc/2024/Workshop/SeT_LLM), [LLMAgents](https://openreview.net/group?id=ICLR.cc/2024/Workshop/LLMAgents) |
| ICLR 2025 | "VerifAI: AI Verification in the Wild"; "ICLR 2025 Workshop on Building Trust in Language Models and Applications" | verification / trust | [VerifAI](https://openreview.net/group?id=ICLR.cc/2025/Workshop/VerifAI), [BuildingTrust](https://openreview.net/group?id=ICLR.cc/2025/Workshop/BuildingTrust) |
| ICLR 2026 | "Agents in the Wild: Safety, Security, and Beyond" (AIWILD); "VerifAI-2"; "Principled Design for Trustworthy AI…"; "Agentic AI in the Wild: From Hallucinations to Reliable Autonomy" | agent security / verification | [AIWILD](https://openreview.net/group?id=ICLR.cc/2026/Workshop/AIWILD), [VerifAI-2](https://openreview.net/group?id=ICLR.cc/2026/Workshop/VerifAI-2), [Trustworthy_AI](https://openreview.net/group?id=ICLR.cc/2026/Workshop/Trustworthy_AI), [Reliable_Autonomy](https://openreview.net/group?id=ICLR.cc/2026/Workshop/Reliable_Autonomy) |
| ICML 2024 | "ICML 2024 Next Generation of AI Safety Workshop"; "Geometry-grounded Representation Learning and Generative Modeling" (GRaM) | safety / geometric learning | [NextGenAISafety](https://openreview.net/group?id=ICML.cc/2024/Workshop/NextGenAISafety), [GRaM](https://openreview.net/group?id=ICML.cc/2024/Workshop/GRaM) |
| ICML 2025 | "Multi-Agent Systems in the Era of Foundation Models: Opportunities, Challenges and Futures" (MAS-2025) | multi-agent | [MAS](https://openreview.net/group?id=ICML.cc/2025/Workshop/MAS) |
| ICML 2026 | "Workshop on Graph Foundation Models: A New Era for Graph Machine Learning" (GFM; deadline May 09 2026); "Statistical Frameworks for Uncertainty in Agentic Systems" (AgenticUQ) | graph ML / agents | [GFM](https://openreview.net/group?id=ICML.cc/2026/Workshop/GFM), [AgenticUQ](https://openreview.net/group?id=ICML.cc/2026/Workshop/AgenticUQ) |
| KDD 2024 / 2025 / 2026 | "Fourth Workshop on Knowledge-infused Learning" (KiL 2024); "Temporal Graph Learning Workshop @ KDD 2025"; "Enterprise AI Agents: From Prototypes to Production" (KDD 2026) | neuro-symbolic / temporal graphs / agents | [KiL](https://openreview.net/group?id=KDD.org/2024/Workshop/KiL), [TGL@KDD25](https://openreview.net/group?id=KDD.org/2025/Workshop/TGL), [AI_Agents@KDD26](https://openreview.net/group?id=KDD.org/2026/Workshop/AI_Agents) |
| CIKM 2025 | "Workshop on Trustworthy Knowledge Discovery and Data Mining (TrustKDD) @CIKM2025" | trustworthy DM | [TrustKDD](https://openreview.net/group?id=ACM.org/CIKM/2025/Workshop/TrustKDD) |
| SaTML 2027 | "AdvML-Frontiers @ SaTML: Human-Centered Trustworthy Machine Learning" (main conference on HotCRP; workshop on OR) | adversarial ML | [SaTML 2027 AdvML-Frontiers](https://openreview.net/group?id=IEEE.org/SaTML/2027/Workshop/AdvML-Frontiers) |

- ICLR 2027 workshops had no OR groups yet on 2026-11-12 — [ICLR.cc/2027/Workshop children](https://api2.openreview.net/groups?parent=ICLR.cc/2027/Workshop)
- Data caveat: the OR group `NeurIPS.cc/2026/Workshop/A2NetOps` carries the header "SAPC2: The Second Speech Accessibility Project Challenge", so it is not the network-operations workshop. Only the AAAI-27 A2NetOps group is relevant — [OR group](https://openreview.net/group?id=NeurIPS.cc/2026/Workshop/A2NetOps)

### Inferences
- Under the CCF 2026 rules, workshops do not count toward CCF tiers ("不含…研讨会"). They are useful for early feedback and visibility, not for rank. AICS@AAAI-27 (Nov 20, 2026) and the AAAI-27 neuro-symbolic workshops are the most immediate options.
- No OR workshop found is specifically about attack graphs, autonomous cyber defence or CybORG. AICS is the closest; its 2027 site does not list specific topics.

### Gaps
- Deadlines for NeSy-FM, NeusymBridge 2027 and A2NetOps (AAAI-27) were not in the OR headers and were not fetched from their sites.
- The AICS 2027 site does not state its submission platform. The OR group exists, so OR is likely (**unverified**).
- I did not scan workshops at UAI, AISTATS, COLM or LoG, or ARR-affiliated workshops.

## Q5. Upcoming deadlines from 2026-11-12 (and the status of in-flight cycles)

### Takeaway
Open or upcoming:
- AICS@AAAI-27: Nov 20, 2026
- WWW 2027 short papers and demos: Nov 16, 2026
- **IJCAI 2027: Jan 4 / Jan 11, 2027** (not OR; CCF-B)
- **ICML 2027: Jan 14 / Jan 22, 2027 AoE** (OR; CCF-A)
- KDD 2027 Cycle 2: about Feb 2027 (unconfirmed)
- NeurIPS 2027: about May 2027 (unconfirmed)
- TMLR: rolling

Closed or in progress: ICLR 2027 (author–reviewer discussion now, decisions Dec 16, 2026), AAAI-27 (final decisions Nov 30, 2026), WWW 2027 long papers (closed Oct 25), KDD 2027 Cycle 1 (notification Nov 14, 2026), ARR October 2026 (reviews due Nov 16).

### Cited Findings

| Venue | Status / next deadline | Source |
|---|---|---|
| ICLR 2027 | Abstract Sep 18, 2026; paper Sep 25, 2026 (closed). Reviews released Nov 05, 2026; author–reviewer discussion Nov 05–18, 2026 (**under way on 2026-11-12**); reviewer–AC discussion Nov 19–Dec 16; final decisions Dec 16, 2026. Venue San Francisco (OR header) | [ICLR 2027 CFP](https://iclr.cc/Conferences/2027/CallForPapers), [OR group](https://openreview.net/group?id=ICLR.cc/2027/Conference) |
| AAAI-27 | Abstracts Jul 21, full papers Jul 28, 2026 (closed). Phase-1 rejections Sep 24. Author feedback window listed as both "October 19–25" and "October 24–31", 2026 (the page conflicts with itself). **Final notification Nov 30, 2026**. Camera-ready Dec 14, 2026. Conference Feb 16–23, 2027, Montréal | [AAAI-27 page](https://aaai.org/conference/aaai/aaai-27/), [main track call](https://aaai.org/conference/aaai/aaai-27/main-technical-track-call/) |
| ICML 2027 | Submission opens Jan 08 '27. **Abstract Jan 14 '27; full paper Jan 22 '27 (AoE)**. First-stage rejection Feb 23 '27. Rio de Janeiro (OR header). CFP "will be posted here soon" | [ICML 2027 Dates](https://icml.cc/Conferences/2027/Dates), [ICML 2027 CFP](https://icml.cc/Conferences/2027/CallForPapers), [OR group](https://openreview.net/group?id=ICML.cc/2027/Conference) |
| IJCAI 2027 (not OR) | **Abstract Jan 4, 2027; full paper Jan 11, 2027**; summary reject Feb 25; notification Apr 21; camera-ready May 7, 2027. Kyoto, Aug 7–13, 2027, with a satellite event in Hengqin, Aug 15–17 | [IJCAI 2027 CFP](https://2027.ijcai.org/ijcai-2027-call-for-papers-main-track/), [IJCAI 2027 home](https://2027.ijcai.org/) |
| KDD 2027 | Cycle 1 (Research & ADS): abstract Jul 19, paper Jul 26, 2026 (closed); rebuttal Sep 29–Oct 13; **notification Nov 14, 2026**. Cycle 2: OR group exists for D&B Cycle 2, but no Research/ADS Cycle-2 dates are published (**unverified**; KDD 2026 Cycle 2 was Feb 09 2026 UTC, which suggests early Feb 2027). Conference Aug 1–5, 2027, San Jose | [KDD 2027 Research CFP](https://kdd2027.kdd.org/research-track-call-for-papers/), [KDD 2027 home](https://kdd2027.kdd.org/), [KDD 2026 C2 OR](https://openreview.net/group?id=KDD.org/2026/Research_Track_Cycle_2) |
| WWW 2027 | Long papers: abstract Oct 18, full Oct 25, 2026 (closed); results Dec 15; rebuttal Dec 15–20; notification Jan 4, 2027. **Short papers: abstract Nov 9, full paper Nov 16, 2026**. Conference May 10–14, 2027, Dublin. A search-engine summary gave different dates (results Dec 21, rebuttal Dec 21–31); the official page fetch is used here | [WWW 2027 research CFP](https://www2027.thewebconf.org/?p=296) |
| NeurIPS 2027 | No OR group and no dates posted yet (**unverified**). Past main deadlines: May 22 2024, May 16 2025 (UTC), May 6 2026 (AoE) | [NeurIPS 2026 CFP](https://neurips.cc/Conferences/2026/CallForPapers), [NeurIPS 2025 OR](https://openreview.net/group?id=NeurIPS.cc/2025/Conference) |
| NeurIPS 2026 E&D (reference) | Abstract May 4, full May 6, 2026; notification Sep 24, 2026 (closed) | [E&D CFP](https://neurips.cc/Conferences/2026/CallForEvaluationsDatasets) |
| ACL ARR | October 2026 cycle: submission Oct 12; reviews due Nov 16; author response Nov 24–30; meta-reviews Dec 17; cycle end Dec 20. NAACL 2027 and COLING 2027 commitment Dec 23, 2026. ACL 2027 final ARR submission "January 2027". 2027 cycle table not posted | [ARR dates](http://aclrollingreview.org/dates) |
| TMLR | Rolling submissions. In 2025 there was a holiday pause, with submissions reopening Jan 6, 2026; whether this repeats for 2026/27 is **unverified** | [TMLR](https://jmlr.org/tmlr/) |
| AISTATS 2027 | OR group exists (Montréal); deadline not in header (**unverified**). AISTATS 2026's deadline was Oct 03 2025 UTC, so the 2027 deadline has probably passed | [OR 2027](https://openreview.net/group?id=aistats.org/AISTATS/2027/Conference), [OR 2026](https://openreview.net/group?id=aistats.org/AISTATS/2026/Conference) |
| UAI 2027 / COLM 2027 | No OR groups yet. UAI 2026's deadline was Feb 26 2026 UTC; COLM 2026's was Apr 01 2026 UTC (pattern only, **unverified** for 2027) | [UAI 2026 OR](https://openreview.net/group?id=auai.org/UAI/2026/Conference), [COLM 2026 OR](https://openreview.net/group?id=colmweb.org/COLM/2026/Conference) |
| LoG 2026 | Conference Nov 20–22, 2026 (submissions closed; accepted papers posted) | [LoG site](https://logconference.org/) |
| AICS @ AAAI-27 (workshop) | **Submission Nov 20, 2026; notification Dec 11, 2026** | [AICS 2027](https://aics.site/AICS2027/) |
| SaTML 2027 (HotCRP) | Mandatory abstract registration Sep 22, 2026 (closed) | [satml.org](https://satml.org/) |

### Inferences
- The most realistic OpenReview + CCF-A target in the next ~10 weeks is ICML 2027 (Jan 22, 2027). KDD 2027 Cycle 2 (about Feb 2027) comes next, then NeurIPS 2027 (about May 2027; main track or E&D). AAAI-28 (about late Jul/Aug 2027, by pattern) is the strongest topical OR fit. ICLR 2028 (about late Sep 2027) is CCF-A from 2026.
- AICS@AAAI-27 (Nov 20, 2026) suits a short or early version for feedback. Check its dual-submission/non-archival policy before using it ahead of a main-venue paper (not verified here).

### Gaps
- No official NeurIPS 2027, KDD 2027 Cycle-2, AAAI-28, ICLR 2028, UAI 2027, COLM 2027 or ARR 2027 dates were found. These are pattern-based estimates only.
- AISTATS 2027's exact deadline was not found.
