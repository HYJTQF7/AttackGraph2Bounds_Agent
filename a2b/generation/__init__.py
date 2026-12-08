"""Stage 1, generation: synthetic enterprise networks with exact ground truth.

Output per network: the network description (hosts, roles, zones, software, firewall rules, both
as documented and as actually deployed), the true MulVAL fact set T, and (via stage 5) the true
attack graph G_true = closure_R(T).
  network.py   network builder (NetworkBuilder) and template instantiation
  reach.py     reachability truth table + Shorewall rendering
  vuln.py      vulnerability DB (package versions -> CVEs -> MulVAL effects)
  netmodel.py  in-memory NetworkModel used only by the S1 round-trip check
Configs: configs/generation/.  Driver scripts: experiments/S1_generation/.
"""
