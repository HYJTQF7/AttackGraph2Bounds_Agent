# Network Data Generation: Methodology

Training and evaluation bench for the probe agent (Paper A). Draft, 2026-12-14.

## 1. What this dataset is for

The probe agent works on an enterprise network that it only partly knows. Its job is to learn which attack-relevant facts are true, so that the gap between what we know is certainly attackable (the lower bound) and what might be attackable (the upper bound) gets smaller. To train and test such an agent we need many networks for which every fact is known exactly. We call this complete set of true facts the **ground truth**, written F*.

This document describes how we generate those networks. Each generated network contains:

- hosts placed in network zones behind a firewall;
- the operating system and the exact package versions on every host;
- the vulnerabilities that follow from those versions (real CVEs), plus a labelled layer of simulated vulnerabilities;
- the configuration facts that attack rules need (accounts, file permissions, shared folders, library dependencies);
- the firewall rules that decide which host can reach which service.

All of this is written as logic facts for MulVAL, a standard attack-graph tool. MulVAL rules then derive what an attacker can reach. A reader from AI can think of one network as one training instance: a set of input facts, a fixed rule set, and the derived conclusions as labels.

**Why generate instead of using real networks?** Public datasets give only a handful of real networks (8 AIT testbeds and one CAM-LDS topology). That is far too few to train an agent, and their full ground truth is not public. We therefore build a generator whose ingredients come from those real networks and from public vulnerability data, and randomise everything else in a controlled, recorded way.

## 2. Terms we define

Every name below was coined for this project. For each one we say what it is and why we need it.

**Network shape.** The layout of zones and which zone may talk to which (the zone-level allow graph), together with where the attacker enters and where the target sits. Why: agents should be tested on layouts they have never seen, so layouts must be a separate, nameable factor. Two shapes count as the same if their zone-level allow graph, entry zone and target zone are the same; host counts are ignored.

**Zone.** A group of hosts that the firewall treats alike (for example the DMZ, which holds public servers, or the user zone, which holds employee PCs). Hosts in the same zone can reach each other; traffic between zones needs an allow rule.

**Role.** What a host does (web server, mail server, file share, employee PC, ...). Each role comes with a set of services and programs taken from real hosts in AIT-LDS or CAM-LDS. Why: it keeps the software on each host realistic instead of random.

**Snapshot date T.** The day on which we "freeze" the network. Only software versions and fixes published on or before T exist in that network. Why: it lets us separate old and new vulnerability data in time, so that some CVEs are truly unseen at test time.

**OS major release.** The operating system version, such as Ubuntu 22.04 or Debian 12.

**Revision index k, k_max, release-day version.** For one package on one OS release, we list the versions in time order: the version shipped on the release day, then every security update published up to T. k is how many updates a host is behind the newest one (k = 0 means fully patched). k_max is the largest possible k, that is, the host still runs the release-day version. Why: k is the single number that controls how many real vulnerabilities a package has, and it can be fitted to real hosts.

**Patch habit.** A property of the whole host. A "stuck" host never updated, so every package sits at k_max. Any other host draws k for each package from the distribution measured on AIT and CAM hosts. Why: real data shows that some machines are simply never updated. Modelling this per host, not per package, reproduces the clustering of many old vulnerabilities on a few machines that internet-wide studies report (Kotzias et al., NDSS 2019).

**Real vulnerability.** A CVE that the vulnerability databases (OSV, which carries the Ubuntu and Debian security trackers) list as fixed in a version newer than the installed one, where that fix was published on or before T. Because only fixes published by T count, a fully patched host (k = 0) has no real vulnerabilities.

**Usable vulnerability.** A vulnerability whose effect, according to MulVAL's mapping, is that the attacker gains privileges: remote code execution, client-side code execution, or local privilege escalation. Denial-of-service-only effects do not count.

**Host vulnerability rate r.** The share of hosts inside the firewall that have at least one usable real vulnerability. It is a hyperparameter, drawn per network from 20–80%. Why: no public statistic gives this number, so we sweep it instead of fixing it. It also controls how hard a network is.

**Held-out band r1.** A 10%-wide interval inside 20–80%, chosen at random once from the master seed. Training networks never use an r inside it; test networks do. Why: it tests whether the agent generalises to a vulnerability density it has not seen. Separately, r = 10% and r = 90% are tested as extremes.

**Simulated (generated) vulnerability.** An abstract vulnerability with no CVE number. It is written with MulVAL's built-in hypothetical-bug fact, `bugHyp(host, program, range, consequence)`, and is always labelled as simulated. Why: real server-side vulnerabilities are few and monotonous. In our data the remotely exploitable ones on servers are almost all in two programs, sshd and apache2. Without a simulated layer the agent would only ever learn "old sshd or apache means remote access". Simulated vulnerabilities add the missing kinds of attack step while leaving every real fact unchanged.

**q.** The share of servers that receive one simulated vulnerability combination. It is drawn per network from 10–20%, independently of r ("two separate draws").

**Combination (combo).** One kind of attack step that a vulnerability creates: a step type × a service category × the account the service runs as. The step types are:

- remote: break into a network service;
- two-step: break into a service that runs as an ordinary account, then use a local privilege escalation on the same host;
- local: log in with stolen credentials, then escalate locally;
- library: a vulnerable shared library makes every service that uses it attackable.

Why: what the agent must learn is the variety of combinations, not the number of CVEs.

**KEV weight n_c.** How many entries in CISA's Known Exploited Vulnerabilities catalog (a US government list of vulnerabilities confirmed to be exploited in real attacks) fall into combination c's category and step type. Why: simulated vulnerabilities should appear about as often as real attackers use that kind of weakness.

**Floor λ.** A guaranteed minimum share, set to λ = 0.3. Why: KEV has only 1–3 entries for several categories, and pure KEV weighting would almost never pick them. The floor keeps every combination learnable.

**Library dependency (dependsOn).** A fact `dependsOn(host, program, library)` stating that a program uses a shared library (for example, apache2 uses OpenSSL). We take it from the Depends field of the official Ubuntu package index. Why we do it: many of the most damaging real vulnerabilities sit in shared libraries (Heartbleed in OpenSSL, Log4Shell in Log4j, Looney Tunables in glibc). One library flaw makes several services attackable at once. MulVAL already has a rule for this (rule 21), but without dependsOn facts that rule can never fire, so the agent could never learn that checking one library can change many attack paths.

**Firewall deviation.** A per-network rate at which the actual firewall differs from the intended policy: an extra allow (a rule that should not be there) or a missing allow. Why: real firewalls drift from their documentation. A rate parameter replaces the four fixed misconfiguration types of the earlier generator (S1), which an agent could learn to recognise as a template.

**Unreachable share.** The share of networks in which an outside attacker cannot reach the target at all. The target is 10%. If more than 15% of a shape's networks are unreachable, those networks get new version and vulnerability draws. Why: some unreachable networks are realistic and teach the agent to stop, but too many waste training.

**Layer seed.** Every random step uses its own random seed, derived from the master seed, the shape, the network index and the layer name. Why: any network can be regenerated exactly, and changing one layer (for example the vulnerability layer) leaves the topology unchanged.

**F*_real and F*.** F*_real is the ground truth without simulated vulnerabilities; F* includes them. Both are stored, and both kinds of fact can be checked by the agent with the same version probe.

## 3. Data sources

| Ingredient | Source | Version / date | Used for |
|---|---|---|---|
| Roles, services, programs per host | AIT-LDS v2 (Landauer et al., IEEE TDSC 2023); CAM-LDS / AttackBed (Landauer et al., arXiv 2603.04186, 2026) | 8 AIT testbeds (2022); 34 CAM runs (2025–26) | Host profiles, workstation share, accounts, shares, patch-lag fit |
| OS versions and Ubuntu security updates | Ubuntu archive Sources.xz (release pocket) and OSV Ubuntu feed | Ubuntu 20.04, 22.04, 24.04; downloaded 2026-12-14 | Release-day versions, update sequences, CVE–fix pairs |
| Debian security updates | OSV Debian feed (from the Debian security tracker, DSA/DLA) | Debian 11, 12; downloaded 2026-12-14 | Same as above |
| CVE effects | NVD descriptions and CVSS vectors (via S1), OSV text where NVD is missing | — | Mapping a CVE to a MulVAL effect |
| Post-2022 software | PyPI and Go module proxy (versions and dates); OSV PyPI/Go (vulnerabilities) | Open WebUI, Langflow, Ollama | AI application servers |
| KEV weights | CISA KEV catalog (cisagov/kev-data) | catalog 2026.12.11, 1826 entries | n_c for simulated combinations |
| Library dependencies | Ubuntu Packages.xz, Depends field | Ubuntu 20.04/22.04/24.04 | dependsOn facts |
| OS mix | W3Techs Linux usage statistics | 2026-12-14 | Ubuntu:Debian = 3:1 |
| Patch-lag shape (validation) | Kotzias et al., NDSS 2019; Edgescan 2025; Verizon DBIR 2025/2026 | — | Checking the realism of the k distribution |
| Attack rules | MulVAL (Ou et al., USENIX Security 2005), 25 active rules | upstream rule file | Deriving the ground truth |

## 4. The generation algorithm

One network is generated by the ten steps below. Each step uses its own layer seed.

### Step 0. Fix the held-out band and the seeds

Draw r1, the held-out 10%-wide band, once from the master seed. Every later random draw comes from a layer seed. Why: the test conditions must be decided before any data is generated, so that no choice can depend on results.

### Step 1. Choose the snapshot date T

Choose the old window (2022-01 to 2023-12) or the new window (2025-01 to 2026-06) with equal probability, then draw T uniformly inside it. Why: old-window networks are used for training. Part of the new window is held out, so some CVEs and some software (for example AI tools released after 2023) are genuinely new at test time.

### Step 2. Lay out the network

Pick the shape (Section 5). Set the number of hosts inside the firewall (100 in the pilot) and the number of databases (one per 50 hosts; databases are the attack targets). The share of workstations is copied from a randomly chosen AIT testbed (between 3/11 and 9/17). About 5% of workstations are administrator PCs, and 30–50% of the remaining servers are public-facing. Each host class is split over its roles, with at least one host per role. Hosts are spread over the zones of the shape, and databases go into the shape's target zone. Why: host mixes copied from real testbeds keep the role proportions realistic. Randomising the counts within a shape stops the agent from memorising one layout.

### Step 3. Choose the operating system for each role

For each role in the network, draw Ubuntu with probability 0.75 and Debian with 0.25. Within Ubuntu, pick one of the two releases allowed in the window with equal probability, skipping any release published after T:

- old window: Ubuntu 20.04 or 22.04, Debian 11;
- new window: Ubuntu 22.04 or 24.04, Debian 12.

All hosts of a role share the choice. Why: in both real testbeds each role uses one OS and a network mixes several OSes. NIST SP 800-123 recommends standard baseline configurations, which supports a shared image per role. W3Techs (2026-12) reports Ubuntu on 15.2% and Debian on 5.0% of websites, hence 3:1. We found no public statistic splitting usage by Ubuntu release, so the two releases get equal weight.

### Step 4. Give each host its software

Copy the services (with their ports and the account they run as), client programs and local programs from a randomly chosen real host of the same role. A database host gets SSH and MariaDB. Package names are mapped to the chosen OS. Why: realistic combinations of services, such as a mail server running Exim, Dovecot and Apache, come for free.

### Step 5. Install post-2022 software

Each internal application server receives one AI application (Ollama, Open WebUI or Langflow) with a probability drawn per network from 5–15%. Only applications and versions released by T are possible. For these applications the "release-day version" is the version current at the start of the snapshot window, or the first release if the application is newer. Why: real 2025–26 networks run software that did not exist in 2022. Its vulnerabilities are real and new, which is exactly what a test on unseen CVEs needs.

### Step 6. Versions and real vulnerabilities

1. Draw r for the network, rejecting values inside r1.
2. Mark each host "vulnerable" with probability r.
3. Draw a patch habit for each host: stuck with probability 0.15.
4. For every package on a vulnerable host, draw k. A stuck host takes k = k_max. Any other host draws k from the pooled AIT/CAM empirical distribution, capped at k_max. A non-vulnerable host takes k = 0 for every package.
5. Set the installed version to the version k steps below the newest one available at T.
6. List the host's real vulnerabilities: CVEs fixed in a newer version whose fix was published by T, and whose effect is known.
7. If a vulnerable host ends up without a usable vulnerability, redraw its k values, up to 20 times. The last try forces the host to be stuck.

Why: vulnerabilities come from versions, not from labels assigned directly, so their mix is as realistic as the version data. Choosing vulnerable hosts first and versions second keeps r under control. The achieved r is recorded, because some OS releases (for example Ubuntu 24.04 early in its life) have too few usable CVEs to reach a high target.

### Step 7. Simulated vulnerabilities

1. Draw q. Pick round(q × number of servers) servers uniformly, ignoring whether they already have real vulnerabilities.
2. For each picked server s, list the combinations C(s) that could exist on it. Remove the combinations already created by real vulnerabilities anywhere in the network. Draw one combination with probability

   P(c | s) = (1 − λ) · n_c / Σ_{c' ∈ C(s)} n_{c'} + λ / |C(s)|,   with λ = 0.3.

3. Write the corresponding `bugHyp` facts. For a library combination, the specific library is drawn uniformly among those the host's services depend on.
4. Give every simulated vulnerability a version range tied to the real installed version. If the package is behind (k ≥ 1), the "fixed in" version is a randomly chosen newer version. If it is fully patched (k = 0), the vulnerability is marked as not yet fixed at T.

Why: only missing combinations are filled, so the layer adds variety instead of repeating the sshd and apache steps that real data already supplies. KEV weights keep the frequencies realistic, and the floor keeps rare kinds learnable. Tying the layer to versions means the agent checks a simulated vulnerability with the same version probe as a real one. A simulated vulnerability on a fully patched host behaves like a not-yet-fixed flaw, so "k = 0 means no vulnerability" holds for real CVEs only. The paper states that these vulnerabilities are generated and labelled.

### Step 8. Configuration facts

The configuration facts are:

- each workstation has one employee account (hasAccount);
- a share of employees, copied from the chosen AIT testbed, have accounts on all servers (SSH administrators);
- remote employees have accounts on VPN servers;
- 30% of employees are careless and would open a malicious web page (inCompetent);
- web servers are marked as web servers (isWebServer); 30% have a web root that the web service account can write to (localFileProtection);
- file shares are exported to workstations and some application servers, and each client mounts them with probability 0.6 (nfsExportInfo, nfsMounted); a writable mount lets an attacker plant files (localFileProtection);
- dependsOn facts are added for every program and tracked library (OpenSSL, glibc, zlib, GnuTLS, libxml2, PCRE2, curl, xz). Debian hosts borrow the dependency lists of the Ubuntu release from the same period.

Why: these facts are what let attacks chain from host to host: stolen passwords, planted files, poisoned shares, and malicious web pages. The values follow AIT/CAM data, or the earlier generator's documented assumptions where the data give no number.

### Step 9. Firewall and reachability

From the shape's zone rules, compute for every pair of hosts and every service whether the connection is allowed (MulVAL fact `hacl`). Traffic inside a zone is always allowed, and the internet may reach only the web, mail and VPN services of public hosts. Then apply the firewall deviation: each host gets an extra allow from a random host in another zone with probability drawn from 2–8%, and loses one allowed service from one zone with probability drawn from 0–4%. Every deviation is recorded. Why: reachability is what turns vulnerabilities into attack paths, and deviations give the realistic "the documentation says no, the firewall says yes" cases.

### Step 10. Derive, check and control reachability

Write all facts. Compute the least model of the 25 MulVAL rules with our own Python engine, because the XSB engine MulVAL normally uses is incomplete for these rules (see S1). Do this for two attacker positions (outside, and one random employee PC) and for two fact sets (F* and F*_real). Record:

- which rules fired;
- how many hosts were compromised;
- whether the database was reached as root.

If more than 15% of a shape's networks are unreachable from outside, the unreachable ones beyond the 10% target get a new draw of the vulnerability layers (up to 5 times). The topology stays the same.

## 5. The ten network shapes

| Shape | Zones (host classes) | Main rules between zones | Target zone | Source |
|---|---|---|---|---|
| flat | one LAN | — | LAN | flat-network baseline |
| two_zone | DMZ (public); internal | internal → DMZ all; DMZ → internal database only | internal | two-tier DMZ → data |
| dmz_star | DMZ; LAN | LAN → DMZ all; DMZ → LAN none | LAN | AIT-LDS; CAM-LDS P1; Equifax-style |
| star_user | DMZ; servers; users; admin | admin → all; users → DMZ web/mail; users → servers web/file/mail | servers | CAM-LDS original; MHBench Enterprise A/B; Palma LAN |
| dmz_hub | DMZ; subnet 1; subnet 2 | subnets ↔ DMZ only | subnet 2 | NASimEmu md2 |
| chain | DMZ; users; operations | DMZ → users login/web/file; users → operations all | operations | AIT-LDS P2; CAGE Challenge 2 |
| admin_jump | DMZ; users; admin; servers | users → admin login/remote desktop; only admin → servers all | servers | CAM-LDS P5; MHBench Enterprise C |
| two_site | DMZ A; LAN A; LAN B | LAN A ↔ LAN B (VPN tunnel) | LAN B | AIT-LDS P4 |
| cage4 | public; HQ admin; HQ office; contractor; 2 × (restricted, operational) | HQ admin → all; restricted ↔ operational; contractor → restricted A web | operational B | CAGE Challenge 4 (one static mission phase) |
| nasim_tree | DMZ; tree of 6 subnets, depth 3 | parent → child login/web/file; child → parent all | deepest leaf | NASim generated scenarios |

Shapes are re-implemented from the papers' descriptions; no specification files are copied. Shapes that duplicate one of these ten under our definition were left out: the Palma mesh, star, ring, Erdős–Rényi and power-law topologies, Yawning Titan, and CyberBattleSim.

## 6. Splits and distribution shifts

A distribution shift is any way in which test data differ from training data. The table lists every shift the bench tests.

| Shift | How it is tested | Status |
|---|---|---|
| Network shape | whole shapes held out for testing only | covered |
| Scale | 400-host networks test-only (training uses 50/100/200) | covered (not in pilot) |
| Host vulnerability rate r | held-out band r1, plus r = 10% and 90% | covered (pilot: training range only) |
| Time / unseen CVEs and software | part of the new window held out | covered |
| Firewall rule density | per-shape parameters | covered |
| Attacker start | outside attacker and inside foothold | covered |
| Real-only networks | test block with q = 0, plus with/without simulated-layer ablation | covered |
| Patch-lag distribution | main model plus a days-based curve and a uniform-k baseline | sensitivity analysis |
| New-software share | swept | sensitivity analysis |
| OS release held out | not done this round | limitation |
| Simulated layer | same distribution in training and test by design | intended |

## 7. Randomness audit

| Random choice | Layer | Independent of | Recorded |
|---|---|---|---|
| r1 band | master | everything | yes |
| window, T, host counts, roles, zones, OS per role, deviation rates | topology | versions, simulated layer | yes |
| real host picked as profile | profiles | versions | yes |
| AI application installs and versions | apps (versions drawn in the versions layer) | r, q | yes |
| r, vulnerable hosts, patch habit, k per package | versions | q, topology | yes |
| q, chosen servers, combination, library, fixed-in version | generated | r (except that covered combos are removed) | yes |
| accounts, carelessness, writable web roots, mounts | config | versions | yes |
| individual firewall deviations | firewall | versions | yes |
| foothold workstation | scenario | everything | yes |
| resample attempts for unreachable networks | versions + generated (attempt number) | topology | yes |

Resampling unreachable networks slightly favours higher r. The attempt count is stored with each network so that this selection effect can be measured.

## 8. What is stored per network

- `network.json.gz`: all hosts, with role, zone, OS, services, packages, versions, k values, patch habit, real vulnerabilities and effects; the simulated vulnerabilities with their combinations and version ranges; accounts, files and shares; the firewall deviations; all parameters (T, r, q, AI share, deviation rates); the r1 band.
- `facts.P.gz`: all MulVAL facts (F*).
- `facts_real.P.gz`: the same facts without simulated vulnerabilities (F*_real).
- `rows.jsonl`: one line of statistics per network, including the derivation results for both attacker positions and both fact sets.

## 9. Known limitations of this version

The known limitations are:

- **Debian release-day versions are approximate.** They are inferred as the highest version without a Debian update suffix, so a few packages may be off by one revision. The Ubuntu ones are exact.
- **WordPress and Nextcloud are not included yet.** Their vulnerability data come from NVD, which cannot be downloaded from our environment.
- **KEV classification is by keyword rules.** The rules are listed in `kev_counts.json`, and every classified entry is written to `kev_classified.csv` for manual review, which is still pending.
- **The Ubuntu release split is 50/50 by assumption.**
- **Carelessness (30%) and writable web roots (30%) are modelling assumptions** carried over from S1, not measured values.
- **Debian dependency lists are borrowed from Ubuntu.**
- **Library vulnerabilities have no package version.** Simulated library vulnerabilities carry a library name, but no installed library version is modelled.
- **CAGE 4 uses one static mission phase.**

## 10. Pilot results (500 networks)

The pilot generated 50 networks for each of the 10 shapes, 100 hosts each: 241 networks in the old window and 259 in the new one. The held-out band drawn from the master seed is r1 = 33.9%–43.9%. All numbers below come from `rows.jsonl` and can be reproduced with `bench/report.py`.

| Measure | Result |
|---|---|
| Mean target r / achieved r | 54% / 44% (shortfall 6 points in the old window, 15 points in the new one) |
| Mean q achieved | 15.1% (target range 10–20%) |
| Distinct real CVEs per network | 39–54 on average, by shape |
| Distinct remotely exploitable real CVEs on servers per network | about 2.4; in sshd, apache2, exim, mysqld, Open WebUI and Langflow |
| Networks with an AI application | 230 of 500 |
| Rule types fired per network (outside attacker) | about 21 with real facts only, about 23.7 with simulated facts |
| Rules never fired | rule 16 (NFS read-only mount) |
| Unreachable for an outside attacker | 17.6% with F*; 39.4% with F*_real |
| Networks that needed resampling | 147 |

![Figure 1. Share of networks in which each MulVAL rule fired, per shape (outside attacker). Left: real facts only. Right: with simulated vulnerabilities.](../../generate_network/bench/pilot/report/fig_rule_coverage.png)

![Figure 2. Share of networks in which the database is reached as root by an outside attacker.](../../generate_network/bench/pilot/report/fig_reachability.png)

![Figure 3. Target r against achieved r. The shaded strip is the held-out band r1.](../../generate_network/bench/pilot/report/fig_r_target_vs_achieved.png)

![Figure 4. Attack-step combinations: covered by real CVEs, and added by the simulated layer.](../../generate_network/bench/pilot/report/fig_combos.png)

![Figure 5. Three example networks. Each dot is a host; colour shows whether it has a usable real CVE, a simulated vulnerability, or both.](../../generate_network/bench/pilot/report/fig_examples.png)

### Findings that need a decision

1. **Achieved r falls short of the target and leaks into the held-out band.** r1 is applied to the drawn r, but 93 of 500 networks end up with an achieved r inside r1. The shortfall comes from releases with few usable CVEs, mainly Ubuntu 24.04 and Debian 12. Proposed fix: apply the hold-out to the achieved r, and redraw versions until the achieved r is within ±5 points of the target.
2. **The unreachable share stays above the 15% cap** (17.6%), even after five redraws of the vulnerability layers. Real facts alone leave 39% of networks unreachable, and the simulated layer turns 109 networks (22%) from unreachable into reachable. The simulated layer is therefore a strong driver of difficulty. q should be reported next to every result, and the q = 0 test block is essential.
3. **Library combinations make up 46% of simulated placements.** Real CVEs already cover the common service combinations (sshd, apache, exim) and local privilege escalation (in 498 of 500 networks). After those are removed, a library flaw is often the only option left on a server. Options: lower the weight of covered combinations instead of removing them, or cap each step type at its KEV share.
4. **Networks are highly compromisable.** With real facts only, an outside attacker reaches about 70 of 100 hosts. The main reason is that SSH-administrator accounts exist on every server and a real local privilege escalation is almost always present, so one stolen administrator password opens most servers. This may make the task too easy. One option is to give administrators accounts on a subset of servers only.
5. **Real server-side diversity is as low as expected.** There are about 2.4 distinct remote server CVEs per network, which confirms why the simulated layer is needed.
