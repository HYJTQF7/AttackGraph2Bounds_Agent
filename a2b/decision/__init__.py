"""Stage 6, downstream decision: act on the interval [G_low, G_up].  NOT IMPLEMENTED YET.

Planned: min-cut remediation, i.e. choose the cheapest set of facts to remove (patch a
vulnerability, close a firewall rule) so that no target is reachable in G_up (robust plan) and
compare it with the plan computed on G_low / G_true.  The interface will take the two bound fact
sets from stage 4 and a stage-5 engine.
"""
