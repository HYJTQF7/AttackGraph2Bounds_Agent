# Datasets, data generators and preprocessing for learning to generate full MulVAL logical attack graphs from real network flows and config/log evidence, with cross-network generalization

Scope note: this file complements `ML逻辑攻击图 OpenReview 相关工作调研/security_venues_prior_work.md`, which already covers AIT-ADS + SAGE, the COMIDDS one-line description of AIT-LDS, the existence of CAM-LDS, the LANL label caveat, CybORG graph agents, and the PIGNN/SPGNN-API/Koo/GNN-IDS papers as related work. Those are not repeated here except where new dataset or preprocessing facts were verified. All "verified" facts below were read in this session from the official pages or papers linked. Items I inspected myself (for example, a MulVAL repo file) are marked "own inspection".

---

## Q1. AIT Log Data Sets (v1, v2, AIT-NDS, CAM-LDS): how many networks, how they differ, which config/inventory artifacts are released, and can they support cross-network generalization?

### Takeaway
AIT-LDSv2 has **eight scenarios**: fox, harrison, russellmitchell, santos, shaw, wardbeck, wheeler and wilson. All eight are **instances of one model-driven template** (Kyoushi), so they are not eight different network designs.
- **What is fixed across all eight:** the same three zones (intranet, DMZ, internet), the same server roles, the same software versions, and the same exploited CVE (wpDiscuz CVE-2020-24186).
- **What varies:** the number of mail servers, internal employees, remote employees and external users; random IP classes; random names and domains; and attack parameters.

Each scenario ships per-host configs, `facts.json`, and a host/IP inventory (`servers.yml`). Labeled netflows for all eight are available separately as AIT-NDS (about 274 MB, CC BY 4.0).

The eight scenarios therefore support a **leave-one-scenario-out test of within-family generalization** (size, IP and naming invariance), but not a test of generalization across topology families. A second, structurally different AIT topology does exist: **CAM-LDS on AttackBed**, with per-host configs, `facts.json`, netflows and 34 runs. It is the best candidate for a real "different network" held-out set from the same lab.

### Cited Findings
**AIT-LDSv2.0 (Zenodo 10.5281/zenodo.5789064):**
- The logs come from "eight testbeds that were built at the Austrian Institute of Technology". Per-scenario periods, attack windows and sizes:

  | Scenario | Period | Attack window | Scan volume | Size (unpacked) |
  |---|---|---|---|---|
  | fox | 2022-01-15 to 01-20 | 01-18 11:59–13:15 | high | 26 GB |
  | harrison | 2022-02-04 to 02-09 | 02-08 07:07–08:38 | high | 27 GB |
  | russellmitchell | 2022-01-21 to 01-25 | 01-24 03:01–04:39 | low | 14 GB |
  | santos | 2022-01-14 to 01-18 | 01-17 11:15–11:59 | low | 17 GB |
  | shaw | 2022-01-25 to 01-31 | 01-29 14:37–15:21 | low | 27 GB |
  | wardbeck | 2022-01-19 to 01-24 | 01-23 12:10–12:56 | low | 26 GB |
  | wheeler | 2022-01-26 to 01-31 | 01-30 07:35–17:53 | high | 30 GB |
  | wilson | 2022-02-03 to 02-09 | 02-07 10:57–11:49 | high | 39 GB |

  Caveats on the page: shaw has no DNS-visible exfiltration, and wheeler has no password cracking. — [Zenodo AIT-LDSv2.0](https://zenodo.org/records/5789064)
- **Released artifacts:**
  - Per-host configs in `gather/<host>/configs/`, plus `gather/<host>/facts.json`.
  - `processing/config/servers.yml`, which enumerates hosts and IPs.
  - `dataset.yml` with simulation times, and `gather/attacker_0/logs/attacks.log`.
  - Per-line JSON labels, labeling rules and labeling code.
  - Packet captures.
  - An `environment` directory with the deployment/simulation source code, built on the Kyoushi Testbed Environment.
  - License: CC BY-NC-SA 4.0. The page notes that a newer version of the record exists.

  — [Zenodo AIT-LDSv2.0](https://zenodo.org/records/5789064)
- **Software stack (identical design for all testbeds):**
  - Intranet: Linux hosts per employee (Ubuntu 20.04) and an intranet server running WordPress 5.8.2 and Samba 4.5.9.
  - DMZ: VPN (OpenVPN 2.4.4), proxy, mail (Horde Groupware 5.2.17) and cloud share (OwnCloud 10.5.0).
  - Internet: global DNS (MaraDNS 2.0.13 / Dnsmasq 2.79), remote employees, external employees with their own mail servers, and an attacker.
  - The zones are connected by a firewall (Shorewall 5.1.12.2) that also acts as internal DNS.

  — [Landauer et al., TDSC, arXiv 2203.08580, §3.2.1](https://arxiv.org/abs/2203.08580)
- **Table 2 of the paper (variations of the system environment):**
  - Number of user hosts: 9–27, from "between 3 and 9 hosts for internal, remote, and external employees respectively".
  - Number of mail servers: 2–4.
  - Network zone class: one of [a, b, c].
  - Host IPs: random within zones.
  - Network and zone names: random (Faker).

  — [arXiv 2203.08580](https://arxiv.org/abs/2203.08580)
- **Table 6 (realized infrastructure per dataset)**, as mail servers / internal employees / remote employees / external users:

  | Dataset | Mail | Internal | Remote | External |
  |---|---|---|---|---|
  | fox | 4 | 5 | 4 | 7 |
  | harrison | 2 | 3 | 6 | 6 |
  | russellmitchell | 2 | 4 | 3 | 3 |
  | santos | 2 | 9 | 3 | 6 |
  | shaw | 3 | 5 | 5 | 3 |
  | wardbeck | 3 | 6 | 7 | 4 |
  | wheeler | 4 | 8 | 6 | 8 |
  | wilson | 2 | 7 | 8 | 9 |

  russellmitchell is the smallest instance. — [arXiv 2203.08580, Table 6](https://arxiv.org/abs/2203.08580)
- **The attack chain is the same template in every scenario:** VPN access with stolen credentials, then nmap/DNS/service scans, then dirb and WPScan, then the wpDiscuz unrestricted-upload exploit (CVE-2020-24186) to get a webshell as www-data, then dumping the WordPress DB credentials, John the Ripper cracking, login as a system user, escalation to root, and DNSteal exfiltration from the file share.
  - Table 5 lists what varies: start time, scanned ports (100–2000 top ports), the random selection of scanned servers, WPScan mode, dirb flags, shell names and commands, online/offline cracking mode, cracking duration (30–90 min), reverse-shell port, and exfiltration parameters.

  — [arXiv 2203.08580, §3.2.3, Tables 4–5](https://arxiv.org/abs/2203.08580)
- **The paper describes the dataset collection as** "8 datasets" containing "repetitions of attack executions with variations of parameters". — [arXiv abstract](https://arxiv.org/abs/2203.08580)
- **Kyoushi environment README:**
  - "The Kyoushi Testbed comprises a network with three zones: Intranet, DMZ, and Internet."
  - "Testbed parameters that are subject to change include IP addresses of hosts, the number of simulated users, as well as their names and behavior profiles."
  - The generator turns the infrastructure models (TIM) into deployable testbed-specific models (TSM). Deployment uses OpenStack + Terragrunt + Ansible and needs "at least 30 VCPUs, 800 GB of disk space, and 60 GB of RAM".
  - In the current public template, `gen.random.randint(2, 2)` fixes the defaults at 2 internal, 2 remote and 2 external users, so regenerating with wider ranges requires editing `context.yml.j2`.

  — [GitHub ait-aecid/kyoushi-environment](https://github.com/ait-aecid/kyoushi-environment)
- **AIT Netflow Data Set v2 (AIT-NDS, Zenodo 10.5281/zenodo.13168643, published 2024-08-02, CC BY 4.0):**
  - Labeled TCP/UDP netflow CSVs derived from the AIT-LDSv2 pcaps, one zip per testbed. Sizes: fox 25.9 MB, harrison 31.2 MB, russellmitchell 20.8 MB, santos 25.7 MB, shaw 37.8 MB, wardbeck 34.6 MB, wheeler 41.2 MB, wilson 56.4 MB (about 273.7 MB in total).
  - It includes labeling notebooks and `label_info.txt`.
  - The page does not name the flow exporter or list the columns.

  — [Zenodo AIT-NDS v2](https://zenodo.org/records/13168643). An earlier record also exists: [Zenodo 6610489](https://zenodo.org/record/6610489).
- **AIT-LDSv1.0 (Zenodo 10.5281/zenodo.3723083):**
  - Four testbeds, each a Debian web server with Horde Webmail and OkayCMS: mail.cup.com, mail.spiral.com, mail.insect.com and mail.onion.com.
  - 11 Ubuntu user hosts (user-0 to user-10); 6-day simulation; attacks on 2020-03-04.
  - Exploited CVEs: CVE-2019-9858 (Horde webshell), CVE-2019-10149 (Exim privilege escalation) and CVE-2019-16885 (cookie webshell).
  - Logs: Apache, audit, Suricata, Exim, auth, syslog and others.
  - The page mentions no configuration files and no raw traffic (traffic is listed as a v2 feature).

  — [Zenodo AIT-LDSv1.0](https://zenodo.org/records/3723083)
- **CAM-LDS v2 (Zenodo 10.5281/zenodo.18861762, 2026-03-04, CC BY 4.0):**
  - Built on AttackBed, which models Internet, DMZ and LAN zones with file shares, video surveillance, a repository server, DNS, a firewall and user workstations. This is a different topology from Kyoushi.
  - Seven attack chains in 34 run archives: video-server exploit (18 runs), Linux malware (2), lateral movement (6), network attack (1), network sniffing (1), attack on client (5), Docker attack (1).
  - Artifacts: per-host logs, netflows, Wazuh and Suricata alerts, per-host configuration files and `facts.json`, and `attackmate.json` with time-based labels. Pcaps are in the separate record 18701095.
  - Coverage: 13 tactics and 81 techniques; about 7.4 GB.
  - Publication: Landauer et al., *Int. J. Inf. Security* 25(5), 2026.

  — [Zenodo CAM-LDS v2](https://zenodo.org/records/18861762); testbed code at [GitHub ait-testbed/attackbed](https://github.com/ait-testbed)

### Inferences
- **For MulVAL, the eight AIT-LDSv2 scenarios are near-isomorphic.**
  - They share the same zone graph, the same server roles behind the same Shorewall design, and the same software versions. That should give essentially the same vulExists set on servers.
  - Only the multiplicity of user hosts and mail servers, the IP plan and the attacker's scan targets differ.
  - Expected consequence: the number of netAccess derived facts scales with the host count, while execCode and principalCompromised stay structurally the same (one exploitable WordPress plugin, one credential-reuse step).
  - So leave-one-scenario-out mainly tests size, IP and naming invariance and robustness to flow noise. Calling it "generalization to unseen networks" would be overclaiming; it is "unseen instances of a seen network family".
- **Adding the other seven scenarios is cheap:** their flows are about 274 MB in total (AIT-NDS), and their configs, `facts.json` and `servers.yml` come from the same `gather/` layout already used for russellmitchell. Because the template is identical, the user's Shorewall→hacl and OVAL/CPE→vulExists pipeline should port with little change. That is an inference from the shared Kyoushi template, not checked per archive.
- **CAM-LDS/AttackBed is the most valuable addition** for a genuine cross-topology held-out test. It has a different zone and host composition, different software (video surveillance, repository server, Docker), many techniques, configs, facts and netflows, and it comes from the same lab with the same `gather` conventions.
- **AIT-LDSv1 adds a different vulnerability set** (an Exim remote-to-root chain) but appears to lack configs and traffic, so it is at most a weak vulExists/networkServiceInfo case study.

### Gaps
- I did not open the per-scenario zips, so I could not verify that every AIT-LDSv2 scenario contains the Shorewall rule files under `gather/<firewall>/configs/`. The record description implies a uniform layout.
- I did not verify whether CAM-LDS's `configs` include the AttackBed firewall ruleset, or which software versions and CVEs it uses beyond the attack-chain names.
- The "newer version" of the AIT-LDSv2 Zenodo record (noted on the page) was not inspected.
- The AIT-NDS flow exporter and column schema are not stated on the Zenodo page; the README inside the zip would need to be checked.

---

## Q2. Other public datasets with MulVAL ingredients (topology, firewall/ACL config, inventory, vulnerabilities, accounts, plus flows/logs over time): which suffice to compute MulVAL graphs?

### Takeaway
No public dataset other than the AIT family ships firewall configuration, a host inventory and per-host configs together with flows and labels. Most IDS datasets give traffic and an IP/OS list only, so MulVAL facts would have to be assumed.
- **CIC-IDS2017/2018 and UNSW-NB15:** no configs or vulnerability scans.
- **DARPA OpTC and LANL 2017:** host and network telemetry only, with no topology, ACLs or vulnerabilities.
- **VAST 2011 MC2:** the one classic public set with a Nessus report, firewall *logs*, IDS, syslog and a network diagram, for a single network.
- **Datasets used by GNN attack-path papers:** SPGNN-API's real networks (Nessus plus firewall rules) do not appear to be released. PIGNN's 1,033 graphs are Active Directory (BloodHound) graphs without flows or firewalls.
- **MulVAL repo:** ships only two toy inputs; the input generator used for one of them is not released.

### Cited Findings
- **CIC-IDS2017 (UNB):**
  - Victim network: 13 listed machines with OS and IP, from 192.168.10.3 (DNS/DC) to .50 (web server), plus a firewall at 205.174.165.80 / 172.16.0.1 doing NAT. 4 attacker machines.
  - 5 days of capture (Mon 3 Jul–Fri 7 Jul 2017).
  - Data: pcaps, labeled CICFlowMeter flows, and memory dumps and system calls.
  - The page does not state that firewall configs, vulnerability scans or an inventory are released.

  — [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
- **CSE-CIC-IDS2018 (AWS):**
  - "5 departments", "420 machines and 30 servers" (50 attacker machines); IT department on Ubuntu, servers on Windows 2012/2016.
  - Data: pcaps and event logs per machine, plus CICFlowMeter CSVs.
  - A vulnerable OpenSSL 1.0.1f was compiled for Heartbleed.
  - No firewall configs or scan outputs are mentioned, and the page itself has OS-version inconsistencies.

  — [UNB CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html)
- **UNSW-NB15:**
  - Generated with IXIA PerfectStorm in UNSW Canberra's Cyber Range Lab; 100 GB of pcap; Argus/Bro features (49), 2,540,044 records.
  - No topology, config, inventory or vulnerability info on the page.

  — [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- **DARPA OpTC:**
  - About 1,000 hosts in the exercise, but "data from five hundred hosts was collected". Two weeks; about 1 TB.
  - Data: eCAR endpoint events, Zeek ("bro") network data, and eCAR–bro links. A red-team ground-truth PDF is included.
  - The README mentions no topology, ACLs, inventory or vulnerability scans.

  — [GitHub FiveDirections/OpTC-data](https://github.com/FiveDirections/OpTC-data)
- **LANL Unified Host and Network Dataset (2017):**
  - About 90 days of router-level netflow (Time, Duration, SrcDevice, DstDevice, Protocol, SrcPort, DstPort, packets, bytes) plus Windows host events (logon, Kerberos, process start/stop).
  - The data is deidentified, but "The identities match across both the host and network data".
  - No topology, firewall, inventory, vulnerability or red-team data is mentioned.

  — [csr.lanl.gov/data/2017](https://csr.lanl.gov/data/2017/)
- **VAST Challenge 2011 Mini-Challenge 2 (All Freight Corporation):**
  - Data: a firewall log, an IDS log, aggregated syslogs for all hosts and a Nessus vulnerability scan report, plus a network diagram used by participants.
  - The answer guide says the Nessus scan was run on Day 0 and the relevant vulnerable hosts are 192.168.2.171–175. One entry (CMU/IBM) gives 192.168.1.x instead, which conflicts with the guide.

  — [VAST 2011 MC2 solution](https://vast.cs.umass.edu/VAST%20Challenge%202011/challenges/MC2%20-%20Computer%20Networking%20Operations/solution/MC2.pdf); [VSTI/SAS entry](https://vast.cs.umass.edu/VAST%20Challenge%202011/challenges/MC2%20-%20Computer%20Networking%20Operations/entries/VSTI); [CMU/IBM entry](https://vast.cs.umass.edu/VAST%20Challenge%202011/challenges/MC2%20-%20Computer%20Networking%20Operations/entries/CMU%20%20IBM)
- **Splunk BOTS v2:** includes Palo Alto NGFW and Suricata telemetry among many host sourcetypes. I found no evidence of Nessus or vulnerability-scan data. — [GitHub splunk/botsv2](https://github.com/splunk/botsv2); [Splunk blog](https://www.splunk.com/en_us/blog/security/boss-of-the-soc-2-0-dataset-questions-and-answers-open-sourced-and-ready-for-download.html)
- **Unraveled (Myneni et al., *Computer Networks* 2023) and DAPT2021:**
  - Semi-synthetic APT datasets with network flows and host logs, run on a cloud-hosted organizational network. DAPT2021 raw data is in host-logs, network-captures and nids folders.
  - I did not verify the topology or config details.

  — [dblp record](https://dblp.dagstuhl.de/rec/journals/cn/MyneniJSADCH23.html); [DAPT2021 README](https://dapt2021.s3.amazonaws.com/README.txt)
- **SPGNN-API data:**
  - Two synthetic sets, STD1/STD2 (about 864–865 nodes and about 5,020 edges each), built by defining "node configurations and network connections to cover all possible combinations of values".
  - Two real sets "from two-mid sized enterprises; a law firm and a university": RTD1 (221 nodes) and RTD2 (370 nodes). For these, the authors "rely on the Nessus scan output" and "enterprise-provided firewall rules, ZT policies".
  - MulVAL was run only on RTD2 because "no Nessus scan is available for the synthetic datasets".

  — [arXiv 2305.19487 (HTML v2)](https://arxiv.org/html/2305.19487v2)
- **PIGNN dataset:** the 1,033 environment–attack-path samples were "simulated using BloodHound" (Active Directory audit tool), with attack paths obtained via Caldera. The replication package is on GitHub (mbdlrocks/PhD_Replication_Package). — [IDEAS/RePEc listing](https://ideas.repec.org/p/hal/journl/hal-05323716.html); [OpenAlex](https://api.openalex.org/works/doi:10.3390%2FJCP5020015). The MDPI full text returned 403 in this session.
- **MulVAL repository testcases (own inspection):**
  - `testcases/` contains only `3host/input.P` and `h2v1s5.P`. The header of `h2v1s5.P` says `/*generated through input generator*/`, but no generator script is in the repo; `utils/` holds `graph_gen.sh`, which only runs MulVAL.
  - `h2v1s5.P` contains:
    - 50 `inSubnet` facts under 4 subnet labels (dmz, fileServers, subnet1, workStation);
    - an intra-subnet rule `hacl(X,Y,_,_):- inSubnet(X,S), inSubnet(Y,S).` plus 15 explicit cross-zone hacl facts;
    - 48 `vulExists` facts with `vulProperty` and `cvss` metrics;
    - 10 `hasAccount`/`inCompetent` facts and 8 `setuidProgramInfo` facts.

  — [GitHub risksense/mulval tree](https://github.com/risksense/mulval/tree/master/testcases); [raw h2v1s5.P](https://raw.githubusercontent.com/risksense/mulval/master/testcases/h2v1s5.P)
- **NetSPA (Ingols, Lippmann, Piwowarski, ACSAC 2006):**
  - Field test on "252 hosts, 3,777 ports, and 8,585 vulnerability instances" using Nessus scans of four links and the rulesets of two firewalls; the resulting graph had 8,901 nodes and 23,315 edges. Simulated networks went up to 50,000 hosts.
  - Neither the real nor the simulated data is public.

  — [ACSAC 2006 PDF](https://www.acsac.org/2006/papers/70.pdf)
- **CybORG CAGE 2:** three subnets (user; enterprise servers; operational: "the critical operational server and three user hosts"). Red B_line/Meander agents start from a Subnet-1 foothold. — [GitHub cage-challenge-2](https://github.com/cage-challenge/cage-challenge-2)
- **CybORG CAGE 4:**
  - Nine subnets; "each zone will have between 1-6 servers and 3-10 user hosts"; 1–5 services per host, randomized "to encourage the development of robust agents".
  - Mission phases change the communication policy (for example, "When mission A is active, Operational Zone A disconnects from all other networks").
  - Blue sees "the intended policy and actual firewall state".

  — [GitHub cage-challenge-4](https://github.com/cage-challenge/cage-challenge-4)

### Inferences
- **Ranking of public sources by how directly MulVAL primitive facts can be computed:**
  1. AIT-LDSv2 (8 instances) and CAM-LDS: configs, facts, inventory, flows and labels.
  2. CybORG CAGE 4/CAGE 2: full simulator state, so facts can be read out exactly; no real flows.
  3. VAST 2011 MC2: Nessus plus firewall logs plus diagram; one network; the hacl rules must be inferred from logs and the diagram.
  4. CIC-IDS2017/2018 and UNSW-NB15: IP/OS lists only; vulExists and hacl must be assumed.
  5. OpTC and LANL: rich dynamics and entity-consistent telemetry, but no vulnerability or ACL ground truth. Useful only for the dynamic "observed reachability" channel and for hasAccount-like facts from logons.
- **CAGE 4 is the only public environment where the allowed communication policy (hacl) changes over time by design** (mission phases), with both intended policy and actual firewall state exposed. It is a natural source of supervised examples for dynamic hacl changes, which AIT cannot provide (a single static policy per scenario).
- **SPGNN-API's RTD1/RTD2 is the closest published analogue of "real Nessus + firewall rules → MulVAL"**, but it is two networks and apparently private. It still shows that reviewers will accept two to four real networks as held-out tests if the synthetic training distribution is broad.

### Gaps
- I did not verify whether SPGNN-API's RTD datasets or the PIGNN graphs include anything beyond what the papers state, or under what licenses they are released.
- I did not verify the CIC-IDS2017 topology figure or whether UNB distributes any configuration files on request.
- Not checked in this session: KYPO/CyRIS cyber-range topology definitions, MITRE Caldera ranges, DARPA TC (provenance) and LANL 2015 (covered in prior notes). I have no verified statement on whether any of them exports firewall configs plus inventory.
- Ou et al. CCS 2006 (MulVAL scalability experiments) could not be retrieved (the K-State URL redirects to a people page), so I could not verify how its synthetic test networks were built.

---

## Q3. Synthetic network/attack-graph generators that can produce many topologies with MulVAL-compatible facts

### Takeaway
No public generator emits MulVAL `.P` inputs directly; the MulVAL input generator behind `h2v1s5.P` is not released. Several open generators produce exactly the entities needed and can be mapped to MulVAL primitives:
- **NASim ScenarioGenerator:** zones, correlated host OS/service/process configurations, firewall restrictiveness between zones, exploits and privilege escalations.
- **CyberBattleSim `generate_network`:** a traffic-first stochastic block model over SMB/HTTP/RDP, with credentials and vulnerabilities derived from traffic neighbors.
- **Continuous CyberBattleSim:** domain randomization calibrated with Shodan service distributions and NVD vulnerabilities.
- **CAGE 4:** randomized host counts and services, plus mission-phase policy changes.
- **Kyoushi generator:** randomized AIT-like testbeds that can actually be deployed, but very expensive to run.

### Cited Findings
- **NASim `ScenarioGenerator.generate` parameters:**
  - Size and content: `num_hosts`, `num_services`, `num_os`, `num_processes`, `num_exploits`, `num_privescs`.
  - Success probabilities: `exploit_probs` (random, fixed, per-exploit list, or "mixed"), `privesc_probs`.
  - Host-configuration correlation: `uniform`, `alpha_H`, `alpha_V`, `lambda_V`.
  - Firewall: `restrictiveness`, the "maximum number of services allowed through firewalls between zones" (default 5).
  - Other: `random_goal`, `seed`, `address_space_bounds`.

  — [NASim generator reference](https://networkattacksimulator.readthedocs.io/en/latest/reference/scenarios/generator.html)
- **NASim generation method:**
  - Firewalls sit between zones (internet, DMZ, sensitive, user).
  - Host configurations are drawn from a "Nested Dirichlet Process" so hosts share OSs and services.
  - Firewall rules block randomly chosen services between zones, while at least one service stays allowed so the goal remains reachable.
  - "Mixed" exploit probabilities are drawn from {0.3, 0.6, 0.9} based on CVSS attack complexity.
  - References: Sarraute, Buffet & Hoffmann (AAAI 2012) and Speicher et al. (arXiv 1705.05088).

  — [NASim scenario-generation explanation](https://networkattacksimulator.readthedocs.io/en/latest/explanations/scenario_generation.html)
- **CyberBattleSim procedural generator:**
  - `generate_random_traffic_network(n_clients, n_servers={"SMB","HTTP","RDP"}, seed, alpha, beta)` "Randomly generate[s] a directed multi-edge network graph representing fictitious SMB, HTTP, and RDP traffic". It uses a two-block (client/server) stochastic block model per protocol, with Beta-distributed edge probabilities.
  - `cyberbattle_model_from_traffic_graph` then assigns services, firewall rules, cached credentials (with password-reuse and rotation probabilities) and vulnerabilities based on traffic neighbors. Example: ScanWindowsCredentialManagerForRDP leaks RDP credentials for RDP neighbors, and Traceroute is a remote vulnerability.

  — [CyberBattleSim generate_network.py](https://raw.githubusercontent.com/microsoft/CyberBattleSim/main/cyberbattle/simulation/generate_network.py)
- **CyberBattleSim README:** "The simulation environment is parameterized by a fixed network topology and a set of vulnerabilities", and "modeling actual network traffic was not necessary". — [GitHub microsoft/CyberBattleSim](https://github.com/microsoft/CyberBattleSim)
- **Terranova et al. (RAID 2024) generator on CyberBattleSim:**
  - Scenarios vary "topology sizes, vulnerabilities, firewall conditions, and starting nodes", with parameters "selected from predefined probability distributions".
  - Communication graphs use per-protocol client/server blocks with "intra-beta" and "inter-beta" Beta distributions.
  - Vulnerability assignment uses probabilities such as `cached_rdp_password_probability` and `firewall_rule_outgoing_probability`.
  - The paper defines "discovery" and "access" graphs to measure topology difficulty.

  — [RAID 2024 PDF](https://raid2024.github.io/papers/raid2024-12.pdf)
- **Continuous CyberBattleSim (Terranova et al., RAID 2025, DOI 10.1109/RAID67961.2025.00029):** uses Shodan and NVD "to extract real-world service distributions and vulnerabilities", and creates synthetic scenarios "via domain randomization based on configurable parameters". — [C-CyberBattleSim docs](https://c-cyberbattlesim.readthedocs.io/en/latest/_sources/home.rst.txt)
- **NASimEmu (Janisch, Pevný, Lisý, 2023):** a NASim-based simulator plus a Vagrant/VirtualBox/Metasploit emulator behind one Gym interface. It argues against training and testing "in the same, static network", and generates scenario families such as `sm_entry_dmz_one_subnet`, `_two_subnets` and `_three_subnets`. — [arXiv 2305.17246](https://arxiv.org/abs/2305.17246)
- **CAGE 4:** randomized "1-6 servers and 3-10 user hosts" per zone, 1–5 services per host, and phase-dependent connectivity policies. — [GitHub cage-challenge-4](https://github.com/cage-challenge/cage-challenge-4)
- **Kyoushi generator:** TIM→TSM instantiation randomizes the IP plan, user counts, names and behavior profiles. It needs OpenStack with 30 vCPUs, 800 GB of disk and 60 GB of RAM. — [kyoushi-environment](https://github.com/ait-aecid/kyoushi-environment); [arXiv 2203.08580](https://arxiv.org/abs/2203.08580)
- **Large synthetic MulVAL-style scenarios** have been generated ad hoc for scaling studies, for example in a 2025 supply-chain logical-attack-graph paper: 1,000–5,000 packages per host, from 3K hosts / 4M predicates (53 s) to 15K hosts / 100M predicates (4 h 46 min). No reusable generator is described. — [arXiv 2511.11171](https://arxiv.org/pdf/2511.11171)
- **The MulVAL repo's own `h2v1s5.P`** shows the format such a generator produced (zones as `inSubnet`, an intra-subnet hacl rule, explicit cross-zone hacl, local/client/remote vulnerabilities with CVSS, and inCompetent users). — [raw h2v1s5.P](https://raw.githubusercontent.com/risksense/mulval/master/testcases/h2v1s5.P) (own inspection)

### Inferences
- **A practical MulVAL-label generator can be a thin layer over NASim's scenario model.** All mappings below are inference:

  | NASim entity | MulVAL primitive |
  |---|---|
  | zone | `inSubnet` |
  | firewall service sets between zones | `hacl(src, dst, proto, port)` per allowed service |
  | host services | `networkServiceInfo(host, program, proto, port, user/root)` |
  | OS/service exploits | `vulExists` + `vulProperty(remoteExploit, privEscalation)` |
  | processes / privescs | `vulExists` + `vulProperty(localExploit, privEscalation)` |
  | user hosts | `hasAccount` / `inCompetent` for client-side rules |

  Running MulVAL on the emitted `.P` gives exact labels.
- **CyberBattleSim's traffic-first SBM is the closest existing generator to "network state built from flows".** It generates who-talks-to-whom first and derives credentials and vulnerabilities from it, which matches a learning problem whose input is flows. Its vulnerabilities are not CVE/CPE-based, though; Continuous CyberBattleSim's Shodan/NVD calibration addresses this.
- **For training-distribution breadth, mix at least three structurally different generator families** (NASim zone/firewall, CyberBattleSim traffic-SBM, and an AIT/Kyoushi-like enterprise template), and hold one family out at test time. This follows the "different generating distributions over the same rule set" protocol noted in the prior neurosymbolic notes.

### Gaps
- I found no public generator that directly outputs MulVAL input facts together with synthetic flow time series consistent with those facts. This appears to be a genuine gap and a possible contribution.
- I did not check MAL/coreLang random-model generators or Yawning Titan's graph generator in detail.

---

## Q4. Published preprocessing methods from raw telemetry to each MulVAL primitive fact

### Takeaway
- **hacl from configs** is well established: NetSPA-style ruleset parsing with BDDs and reachability groups, or Batfish, which accepts Linux hosts as JSON files plus `iptables-save` output.
- **hacl from traffic** has only older firewall-log rule-mining work (NOMS 2006, IJIPT 2010, C-SWF) and a recent NSDI'25 flow-log microsegmentation-policy inference system. I found no paper that infers MulVAL hacl from NetFlow for attack-graph generation.
- **networkServiceInfo:** passive and active discovery are complementary (IMC 2007).
- **vulExists from CPE matching** is known to be noisy: more than 50% vendor-name inconsistencies in CPE/CVE data, plus version-range over-matching.
- **hasAccount:** NetSPA explicitly had "no readily available, automatable sources of credential data".
- **DHCP/VPN churn:** handled only in vendor practice (DHCP→device, VPN/802.1X/AD→user).
- **Time-windowed flow→attack-graph construction:** I found no published method; the nearest are alert-driven real-time attack-graph works.

### Cited Findings
**hacl from configuration**
- **MulVAL's inputs** include "network configurations (VLANs and firewall tables)", modelled as abstract host access-control facts. This wording comes from search-result snippets; I did not open the source to confirm the exact sentence. — snippets attributed to [ACSAC 2005 paper](https://www.acsac.org/2005/papers/87.pdf) and [arXiv 1906.09786](https://arxiv.org/pdf/1906.09786)
- **NetSPA preprocessing:**
  - The user supplies a small network "map" that says which Nessus scan belongs to which link. Original firewall rulesets are converted to an internal format.
  - Rulesets are "collapsed into Binary Decision Diagrams (BDDs)" (after FIREMAN), and the reachability matrix is collapsed into "reachability groups".
  - Scans must run inside each subnet, otherwise "the firewall could prevent Nessus from finding and reporting every host, port, and vulnerability".
  - The import stage for 252 hosts took 24 s.

  — [Ingols et al., ACSAC 2006](https://www.acsac.org/2006/papers/70.pdf)
- **Batfish:**
  - Fogel et al., "A General Approach to Network Configuration Analysis" (NSDI '15), derives "the data plane that would emerge from the configuration" declaratively and checks properties, producing "actual packets that violate checked properties". The USENIX page does not itself name Batfish; that this paper is Batfish's foundation is general knowledge I did not verify here. — [USENIX NSDI '15](https://www.usenix.org/conference/nsdi15/technical-sessions/presentation/fogel)
  - Linux hosts are modelled with `hosts/*.json`, using `hostname`, `iptablesFile` and `hostInterfaces` with prefix and gateway. The iptables files "should be in the format that is generated by iptables-save". — [Batfish wiki: packaging snapshots](https://github.com/batfish/batfish/wiki/Packaging-snapshots-for-analysis); [Batfish formats](https://batfish.readthedocs.io/en/stable/formats.html)

**hacl / effective policy from traffic or firewall logs**
- **Golnabi et al., "Analysis of Firewall Policy Rules Using Data Mining Techniques"** (IEEE NOMS 2006): mines traffic logs to deduce efficient firewall rules and detect anomalies. — [search record](https://search.isc.ac/inventory/49/2456890.htm)
- **Abedin et al., "Analysis of firewall policy rules using traffic mining techniques"** (*Int. J. Internet Protocol Technology*, 2010): uses only firewall log files, with aggregation and heuristics, to regenerate effective rules and compare them with the original rules. — [Inderscience](https://www.inderscience.com/filter.php?aid=32611)
- **C-SWF:** association-rule mining over firewall logs, with incremental mining for changing traffic. — [academia.edu](https://www.academia.edu/55300493/C_SWF_Incremental_Mining_Algorithm_for_Firewall_Policy_Management)
- **Mani et al., "Securing Public Cloud Networks with Efficient Role-based Micro-Segmentation"** (USENIX NSDI '25): processes large volumes of flow logs, infers endpoint roles, and builds micro-segmentation policies. — [USENIX NSDI '25](https://www.usenix.org/conference/nsdi25/presentation/mani)
- **An extended search for attack graphs built from NetFlow-inferred reachability returned nothing.** Standard practice computes reachability from configuration, not from observed traffic. — search across the [ACSAC 2006](https://www.acsac.org/2006/papers/70.pdf) and [survey arXiv 2302.14479](https://arxiv.org/pdf/2302.14479) results (negative finding)

**networkServiceInfo from flows, banners and scans**
- **Bartlett, Heidemann & Papadopoulos, "Understanding Passive and Active Service Discovery"** (ACM IMC 2007):
  - Passive monitoring "can find transient services, but misses services that are idle". Active probing misses services that are temporarily down or firewalled.
  - The authors recommend multiple active scans coupled with long-duration passive monitoring. One scan found 98% of services in two hours.

  — [ISI page](https://isi.edu/~johnh/PAPERS/Bartlett07d.html); [PDF](https://ant.isi.edu/~johnh/PAPERS/Bartlett07d.pdf)
- **Mirkovic et al. (TMA 2017):** adding active probing to passive observation greatly improves the visibility of servers and clients. — [TMA 2017 paper](https://dl.ifip.org/index.html/db/conf/tma/tma2017/tma2017_paper19.pdf)

**vulExists from scanners or CPE/OVAL matching**
- **NetSPA** imports Nessus vulnerability instances and classifies them with "a simple logistic regression classifier, trained on a hand-evaluated sample set", because NVD/Bugtraq text "is sometimes incorrect or out of date". — [ACSAC 2006](https://www.acsac.org/2006/papers/70.pdf)
- **VulCPE** (arXiv 2505.13895) attributes vulnerability-management false positives mainly to CPE data limitations.
  - It reports more than 50% vendor-name inconsistencies in CPE/CVEdetails data, and its own retrieval precision of 0.766 at 0.926 coverage (self-reported).
  - Related findings it cites: CPE granularity over-matching, and "X and all previous versions" ranges causing false positives.

  — [arXiv 2505.13895](https://arxiv.org/abs/2505.13895)
- **Sanguino & Uetz**, "Software Vulnerability Analysis Using CPE and CVE" (arXiv 1705.05347). — [arXiv 1705.05347](https://arxiv.org/pdf/1705.05347)
- **CPE sanitization plus fuzzy matching over osquery inventories** reports a 40% accuracy gain over FleetDM (self-reported). — [arXiv 2412.16607](https://arxiv.org/html/2412.16607v1)

**hasAccount / credentials**
- **NetSPA:** "We do not currently have any readily available, automatable sources of credential data, nor have we written importers that could automatically import credential-related data." — [ACSAC 2006](https://www.acsac.org/2006/papers/70.pdf)
- **PIGNN** obtains account/permission structure from BloodHound-simulated AD graphs. — [IDEAS](https://ideas.repec.org/p/hal/journl/hal-05323716.html)
- **LANL 2017** provides Windows logon events (LogonType, UserName, Source, Destination), with identities consistent across host and network data. — [csr.lanl.gov/data/2017](https://csr.lanl.gov/data/2017/)

**DHCP / VPN address churn and entity resolution** (vendor documentation only; no peer-reviewed method found)
- DHCP logs map an IP to a device (MAC and hostname) over time. User attribution requires a further pivot to VPN, 802.1X or AD logon logs.
- MAC randomization breaks persistence, and client-supplied hostnames are advisory.

  — [PSU network forensics notes](https://web.cecs.pdx.edu/~dmcgrath/courses/Su26/forensics/network_logs.html); [Rapid7 IP attribution](https://docs.rapid7.com/insightidr/ip-addresses/); [Vectra host naming](https://docs.vectra.ai/reference/understanding-vectra-host-naming); [Google SecOps DHCP aliasing](https://security.googlecloudcommunity.com/google-security-operations-66/adoption-guide-dhcp-asset-aliasing-in-google-secops-6676)
- In AIT-LDSv2, remote employees and the attacker enter via OpenVPN, and VPN logs are among the released log types. — [Zenodo AIT-LDSv2.0](https://zenodo.org/records/5789064); [arXiv 2203.08580](https://arxiv.org/abs/2203.08580)

**Time-windowing / dynamic graphs**
- **Alert-driven real-time or incremental attack-graph construction:**
  - A patent describes localized updates using a reachability table, without regenerating the whole graph. — [USPTO 8881288](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/8881288)
  - TU Delft thesis, "Real-time attack graph generation using intrusion alerts". — [TU Delft repository](https://repository.tudelft.nl/file/File_bb304abd-8c82-4ba5-8a1f-a75c3504b069)
- **Topology-driven dynamic reachability updates for IoT** (arXiv 2310.01689) update only the changed parts of the network. — [arXiv 2310.01689](https://arxiv.org/html/2310.01689v2)
- **"It Is Time To Steer"** (analysis-driven attack-graph generation, ESORICS 2024 per search snippet). — [arXiv 2312.16513](https://web3.arxiv.org/abs/2312.16513)
- I found no paper defining sliding windows over raw flows to drive MulVAL fact updates (negative finding from the searches above).

### Inferences
- **Recommended per-fact provenance for the AIT pipeline:**
  - **hacl:** compute the **policy hacl** from Shorewall via its compiled iptables ruleset. Shorewall compiles to iptables; this is an inference, so check for an `iptables-save` dump in the gather configs, or compile it. Feed it to Batfish host JSON for an independent cross-check against the custom parser.
  - **Observed reachability:** keep it as a separate relation, `flowSeen(src, dst, proto, port, window)`, with flowSeen ⊆ hacl as a consistency check. Violations are either parser errors or NAT/VPN artifacts.
  - **networkServiceInfo:** union of listening services from `facts.json` (static) and flows with server-side ports observed (passive), with a confidence tag. Per Bartlett 2007, passive-only evidence under-reports idle services.
  - **vulExists:** OVAL/CPE matching on `facts.json` package inventories, reporting both precision-oriented (exact-version) and recall-oriented (range) variants, because CPE over-matching is documented.
  - **hasAccount:** `/etc/passwd`-type facts plus auth, VPN and Horde logs.
  - **Entities:** resolve VPN-assigned IPs to users with time-stamped lease intervals before creating facts.
- **The researcher's own observation shows observed-flow evidence alone would systematically under-approximate hacl:** 377k flows over a 4-day window still cannot reveal allowed-but-unused services. A learned model fed only flows needs either config evidence or an explicit "unknown" state, the open-world issue.

### Gaps
- The Zeek software-framework documentation page returned 404, so passive banner-based software inventory (Zeek `software.log`) is not cited from a primary source here.
- I did not find accuracy numbers specific to OVAL-based matching on Ubuntu package inventories, or a peer-reviewed DHCP/VPN entity-resolution method for security datasets.
- Batfish's fidelity on iptables NAT/state rules (as produced by Shorewall) was not verified.

---

## Q5. How prior learning-on-attack-graph / attack-path work built training data and evaluated generalization

### Takeaway
Prior work trains on **procedurally generated topologies drawn from parameter distributions**, splits by topology, and tests on unseen and usually larger topologies:
- Terranova RAID 2024: 60/20/20 split by topology.
- NASimEmu: train on one- and two-subnet families, deploy on a three-subnet emulation.
- Continuous CyberBattleSim: Shodan/NVD-calibrated domain randomization.
- PIGNN: BloodHound/Caldera synthetic data.

Only SPGNN-API tests synthetic→real. Synthetic pre-training "slightly hurts" on real networks, and MulVAL ground truth was available only for the one real network with Nessus data. No work found trains on MulVAL labels from synthetic networks and tests MulVAL-fidelity on real telemetry-derived networks.

### Cited Findings
- **Terranova et al. (RAID 2024):**
  - Each run splits topologies into "a training set (60%) … a validation set (20%) … and test set (20%)". The split changes every run, with 20 training runs per algorithm.
  - Policies generalize to "entirely new topologies", discovering "80% ± 0.08%" of attack paths.

  — [RAID 2024 PDF](https://raid2024.github.io/papers/raid2024-12.pdf); [HAL](https://hal.univ-lorraine.fr/hal-04662428v1)
- **NASimEmu:** trained the invariant model in `sm_entry_dmz_one_subnet` and `sm_entry_dmz_two_subnets`, then deployed it to an emulated instance of `sm_entry_dmz_three_subnets`. — [arXiv 2305.17246](https://arxiv.org/abs/2305.17246)
- **Continuous CyberBattleSim:** domain randomization with Shodan/NVD-derived service and vulnerability distributions; the architecture is "independent of specific graph topologies or vulnerability sets". — [C-CyberBattleSim docs](https://c-cyberbattlesim.readthedocs.io/en/latest/_sources/home.rst.txt)
- **SPGNN-API:**
  - "We test the transferability by training the model using a dataset and testing it using a different unlabeled dataset". "training the model using a real dataset performs better on all datasets", while "pre-training the model with synthetic data and testing on a real dataset slightly hurts the accuracy".
  - Reported transfer ranges: 66–81% exact path accuracy (95–100% within ±1 hop); 92–100% edge classification.
  - MulVAL comparison on RTD2 only: 44 compromised assets found by SPGNN-API vs 21 by MulVAL; 713 critical edges vs 171 MulVAL steps.

  — [arXiv 2305.19487 HTML](https://arxiv.org/html/2305.19487v2)
- **PIGNN:** 1,033 BloodHound-simulated environments with Caldera attack paths. The authors state no existing dataset met their criteria. — [IDEAS](https://ideas.repec.org/p/hal/journl/hal-05323716.html)
- **GNN size generalization (Yehudai et al., ICML 2021):** generalization correlates with the discrepancy between the local structure distributions of small and large graphs; unseen "d-patterns" in test graphs cause failure. — [PMLR v139](https://proceedings.mlr.press/v139/yehudai21a/yehudai21a.pdf)
- **The Kyoushi/AIT authors themselves motivate multiple generated testbeds** so that "normal and malicious traces are slightly different". — [arXiv 2203.08580](https://arxiv.org/abs/2203.08580)

### Inferences
- **The accepted evaluation template is a topology-level split plus a size-extrapolation split.** The MulVAL-generation study should add three things on top:
  - generator-family holdout;
  - real held-out networks (AIT scenarios, CAM-LDS) where labels come from MulVAL run on the extracted facts;
  - a temporal split (later windows) for dynamics.
- **Yehudai et al. imply that a synthetic generator must reproduce AIT's local motifs:** a VPN gateway bridging internet and DMZ, a firewall-mediated three-zone star, many identical user hosts, and a few heterogeneous servers. Otherwise the real-data performance gap is expected, not surprising.
- **SPGNN-API's "synthetic pre-training slightly hurts on real"** is the main published warning to address with calibration or domain randomization.

### Gaps
- I could not read the PIGNN full text (MDPI 403), so its exact split and generalization protocol are unverified.
- The IEEE Big Data 2023 GCDQ generator and the Computers & Security 2026 incremental generator (mentioned in prior notes) were not re-checked for their training-data construction.

---

## Q6. Recommended data strategy for a generalization study, and what cannot be labeled on real data

### Takeaway
Treat the problem as two coupled stages.
- **Stage (a): telemetry/config → primitive facts.** This is noisy, so it should be learned or engineered and evaluated on real data.
- **Stage (b): primitive facts → full MulVAL AND/OR graph.** This is deterministic, so labels can be generated without limit by MulVAL on synthetic facts.

Recommended data plan:
- **Train:** a multi-family synthetic generator calibrated to AIT statistics, with MulVAL labels and synthetic flows consistent with hacl.
- **Within-family real tests:** all eight AIT-LDSv2 scenarios, leave-one-out (flows from AIT-NDS, configs from `gather/`).
- **Out-of-family real test:** CAM-LDS/AttackBed.
- **Dynamics:** CybORG CAGE 4 (phase-dependent policy, randomized hosts), with optional VAST 2011 MC2 as a Nessus-based single-network sanity check.

Real-data "ground truth" can only ever be "MulVAL applied to the facts we extracted". True exploitability beyond the scripted AIT attack path is not observable.

### Cited Findings
- AIT-LDSv2 variation ranges to calibrate a generator: 9–27 user hosts, 2–4 mail servers, random zone IP classes. Realized per-scenario counts are in Table 6 (see Q1). — [arXiv 2203.08580](https://arxiv.org/abs/2203.08580)
- AIT-NDS gives labeled flows for all eight scenarios at about 274 MB, which avoids reprocessing about 206 GB of raw logs and pcaps. — [Zenodo AIT-NDS v2](https://zenodo.org/records/13168643); [Zenodo AIT-LDSv2.0](https://zenodo.org/records/5789064)
- CAM-LDS provides a different topology with configs, `facts.json`, netflows and 34 labeled runs. — [Zenodo CAM-LDS v2](https://zenodo.org/records/18861762)
- CAGE 4 randomizes hosts and services per episode and changes the communication policy by mission phase, exposing both intended policy and firewall state. — [GitHub cage-challenge-4](https://github.com/cage-challenge/cage-challenge-4)
- NASim's knobs (`restrictiveness`, `alpha_H`/`alpha_V`/`lambda_V`, `num_services`, exploit/privesc counts) map directly onto hacl density, service heterogeneity and vulnerability density. — [NASim generator](https://networkattacksimulator.readthedocs.io/en/latest/reference/scenarios/generator.html)
- CyberBattleSim's SBM traffic generator offers a traffic-first way to synthesize who-talks-to-whom, with Beta-distributed edge probabilities. — [generate_network.py](https://raw.githubusercontent.com/microsoft/CyberBattleSim/main/cyberbattle/simulation/generate_network.py)
- A published attack-graph tool already handles the issue that scanner data is incomplete behind firewalls ("If scans are not carried out inside each subnet…"), which supports keeping an explicit unknown state. — [NetSPA, ACSAC 2006](https://www.acsac.org/2006/papers/70.pdf)

### Inferences (recommended plan)
1. **Synthetic training corpus (labels: exact MulVAL output).**
   - **Family A, "AIT-like enterprise":** a three-zone template with a VPN gateway, DMZ mail/VPN/proxy/cloud, intranet WordPress/Samba and N user hosts.
     - Sample counts beyond the AIT ranges (for example 5–200 user hosts) for size extrapolation.
     - Randomize the firewall policy around the Shorewall template: open or close services between zones.
     - Sample package inventories and CVEs from NVD/OVAL for the real stack versions, including injected vulnerable versions, so that execCode and principalCompromised are not as rare as in AIT. There, 30 execCode and 7 principalCompromised compare with 74,354 netAccess.
   - **Family B, "NASim-like":** random zones, correlated host configurations and restrictiveness-controlled firewalls.
   - **Family C, "CyberBattleSim-like traffic-first":** an SBM over protocols, with credentials and hasAccount derived from traffic.
   - **Flows:** for each synthetic network, synthesize flow time series consistent with hacl (observed ⊆ allowed). Use per-service activity rates fitted to AIT-NDS, plus scan bursts and noise such as NAT/VPN re-addressing and DHCP churn.
   - **Labels:** emit MulVAL `.P` and run MulVAL to get the full graph (primitive, derived and rule nodes) as the label. Store the per-window primitive-fact deltas so that incremental targets exist.
2. **Real held-out tests.**
   - **Within-family:** leave-one-scenario-out over the eight AIT-LDSv2 scenarios. Report separately: smallest (russellmitchell) → largest (wheeler or wilson) extrapolation; high- vs low-scan scenarios; and shaw/wheeler (missing attack steps).
   - **Out-of-family:** CAM-LDS/AttackBed, after porting the same fact-extraction pipeline.
   - **Report two metrics on real data:**
     - fidelity to "MulVAL on config-derived facts" (the reference);
     - agreement with the labeled attack steps. For AIT, the steps are VPN entry → intranet-server webshell → credential reuse → root, plus DNS exfiltration. This checks a recall of one positive chain only.
3. **Dynamics.** Use CybORG CAGE 4 episodes as fully observed dynamic ground truth, with phase-dependent hacl changes and host/service churn. Convert state to MulVAL facts per step and label each step with MulVAL. Use AIT time windows only for *observed-evidence* dynamics, since the AIT policy hacl is static.
4. **Optional external sanity checks.** VAST 2011 MC2 provides a Nessus-to-vulExists case with firewall *logs*, from which hacl has to be inferred. CIC-IDS2017 can serve as a "facts assumed from the IP/OS list" stress test. Both are single networks and should be reported as case studies.

**Not labelable on real data (state explicitly in the paper):**
- **True hacl when no config is released** (OpTC, LANL, CIC): flows give only a lower bound.
- **True vulExists:** CPE/OVAL matching has documented false positives and negatives, and AIT confirms only one exploited CVE.
- **Negative ground truth:** you cannot verify that MulVAL-derived paths not taken by the attacker were really infeasible or feasible.
- **hasAccount/credential relations on hosts without collected logs.**
- **Ground truth for policy changes over time in AIT:** a single static policy per scenario.
- **Entity identity under VPN/DHCP churn,** beyond what the logs record.

### Gaps
- I did not quantify how different the MulVAL graphs of the eight AIT scenarios would be (nodes and edges per scenario). This needs running the user's pipeline on the other seven scenarios.
- I found no published synthetic-to-real evaluation for MulVAL-semantic graph generation, so the size of the expected domain gap is unknown.
