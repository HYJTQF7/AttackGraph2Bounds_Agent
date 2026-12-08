import sys, collections, xml.etree.ElementTree as ET
NS="{http://graphml.graphdrawing.org/xmlns}"
keymap={}; ntype={}; npred={}; succ=collections.defaultdict(list)
for ev, el in ET.iterparse(sys.argv[1], events=("end",)):
    tag = el.tag[len(NS):]
    if tag=="key": keymap[el.get("id")]=el.get("attr.name")
    elif tag=="node":
        d={keymap.get(c.get("key")):(c.text or "") for c in el}
        ntype[el.get("id")]=d.get("node_type",""); npred[el.get("id")]=d.get("predicate",""); el.clear()
    elif tag=="edge":
        succ[el.get("source")].append(el.get("target")); el.clear()
# iterative Tarjan
index={}; low={}; onst=set(); st=[]; comp={}; idx=0; cid=0
for root in ntype:
    if root in index: continue
    work=[(root,iter(succ[root]))]; index[root]=low[root]=idx; idx+=1; st.append(root); onst.add(root)
    while work:
        v,it=work[-1]
        nxt=next(it,None)
        if nxt is not None:
            if nxt not in index:
                index[nxt]=low[nxt]=idx; idx+=1; st.append(nxt); onst.add(nxt); work.append((nxt,iter(succ[nxt])))
            elif nxt in onst: low[v]=min(low[v],index[nxt])
        else:
            work.pop()
            if work: low[work[-1][0]]=min(low[work[-1][0]],low[v])
            if low[v]==index[v]:
                while True:
                    w=st.pop(); onst.discard(w); comp[w]=cid
                    if w==v: break
                cid+=1
size=collections.Counter(comp.values())
big=[c for c,s in size.items() if s>1]
print("SCCs",cid,"nontrivial",len(big),"sizes",sorted((size[c] for c in big),reverse=True)[:10])
incyc=[n for n in ntype if size[comp[n]]>1]
print("nodes in nontrivial SCCs",len(incyc))
print("by type/pred in cycles",collections.Counter((ntype[n],npred[n]) for n in incyc).most_common())
