"""Compute derivation-depth statistics for a MulVAL AND/OR graph exported as GraphML.

stage(LEAF)=0; stage(AND)=1+max(stage(premises)); stage(OR)=min(stage(AND producers)).
This equals the semi-naive fixpoint round at which each fact first becomes derivable.
"""
import sys
import json
import collections
import xml.etree.ElementTree as ET

NS = "{http://graphml.graphdrawing.org/xmlns}"
path = sys.argv[1]

keymap = {}
ntype = {}
npred = {}
nrule = {}
premises = collections.defaultdict(list)   # and -> [fact]
producers = collections.defaultdict(list)  # fact -> [and]
consumers = collections.defaultdict(list)  # fact -> [and]
conclusion = {}                            # and -> fact
n_edges = 0

for ev, el in ET.iterparse(path, events=("end",)):
    tag = el.tag[len(NS):] if el.tag.startswith(NS) else el.tag
    if tag == "key":
        keymap[el.get("id")] = el.get("attr.name")
    elif tag == "node":
        nid = el.get("id")
        d = {keymap.get(c.get("key")): (c.text or "") for c in el if c.tag.endswith("data")}
        ntype[nid] = d.get("node_type", "")
        npred[nid] = d.get("predicate", "")
        if d.get("node_type") == "AND":
            nrule[nid] = d.get("rule_number", "")
        el.clear()
    elif tag == "edge":
        n_edges += 1
        s, t = el.get("source"), el.get("target")
        rel = None
        for c in el:
            if c.tag.endswith("data") and keymap.get(c.get("key")) == "relation":
                rel = c.text
        if rel == "premise":
            premises[t].append(s)
            consumers[s].append(t)
        elif rel == "conclusion":
            conclusion[s] = t
            producers[t].append(s)
        el.clear()

print("nodes", len(ntype), "edges", n_edges)
print("node types", collections.Counter(ntype.values()))
print("preds by type", collections.Counter((ntype[n], npred[n]) for n in ntype if ntype[n] != "AND"))
print("rules", collections.Counter(nrule.values()).most_common())

# Round-based forward chaining over the given graph
stage = {}
remaining = {a: len(set(premises[a])) for a in nrule}
frontier = [n for n in ntype if ntype[n] == "LEAF"]
for n in frontier:
    stage[n] = 0
# AND nodes with zero premises (should not exist)
zero = [a for a, r in remaining.items() if r == 0]
r = 0
cur = frontier
and_stage = {}
while cur:
    nxt_and = []
    for f in cur:
        for a in set(consumers[f]):
            remaining[a] -= 1
            if remaining[a] == 0:
                nxt_and.append(a)
    if r == 0:
        nxt_and += zero
    r += 1
    nxt = []
    for a in nxt_and:
        and_stage[a] = r
        c = conclusion.get(a)
        if c is not None and c not in stage:
            stage[c] = r
            nxt.append(c)
    cur = nxt

derived = [n for n in ntype if ntype[n] == "OR"]
unreached = [n for n in derived if n not in stage]
print("max stage", max(stage.values()) if stage else None, "unreached OR", len(unreached))
by_pred = collections.defaultdict(collections.Counter)
for n in derived:
    if n in stage:
        by_pred[npred[n]][stage[n]] += 1
for p, c in sorted(by_pred.items()):
    print("stage dist", p, sorted(c.items()))

# Alternative derivations per OR, AND arity
alt = collections.defaultdict(collections.Counter)
for n in derived:
    alt[npred[n]][min(len(producers[n]), 10)] += 1
for p, c in sorted(alt.items()):
    print("producers per OR (capped 10)", p, sorted(c.items()))
arity = collections.Counter(len(set(premises[a])) for a in nrule)
print("AND premise counts", sorted(arity.items()))

# Longest path (in rule applications) if the graph is acyclic: Kahn topological order
indeg = collections.Counter()
succ = collections.defaultdict(list)
for a, ps in premises.items():
    for p in set(ps):
        succ[p].append(a)
        indeg[a] += 1
for a, c in conclusion.items():
    succ[a].append(c)
    indeg[c] += 1
order = [n for n in ntype if indeg[n] == 0]
longest = {n: 0 for n in ntype}
i = 0
while i < len(order):
    n = order[i]; i += 1
    for m in succ[n]:
        w = 1 if ntype[m] == "AND" else 0
        if longest[n] + w > longest[m]:
            longest[m] = longest[n] + w
        indeg[m] -= 1
        if indeg[m] == 0:
            order.append(m)
print("acyclic", len(order) == len(ntype), "topo-sorted", len(order), "of", len(ntype))
if len(order) == len(ntype):
    lp = collections.defaultdict(collections.Counter)
    for n in derived:
        lp[npred[n]][longest[n]] += 1
    for p, c in sorted(lp.items()):
        print("longest-path (rule apps) dist", p, sorted(c.items()))
