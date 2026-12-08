# AIT 攻击图统计脚本

第 03 轮报告"研究者的AIT图"一节的数字来自这两个只读脚本。它们只读 GraphML，不写任何文件，结果打印到终端。

| 脚本 | 作用 |
|---|---|
| `depth_stats.py` | 节点/边计数、各谓词数量、各规则触发次数；按轮前向链求每个派生事实的最早推导轮次（LEAF=0，AND=前提最大轮次+1，OR=产生它的 AND 中最小轮次）；每个 OR 的备选推导数、AND 的前提数；尝试拓扑排序判断是否有环 |
| `scc_stats.py` | 用迭代 Tarjan 算法求强连通分量，统计非平凡分量的大小和其中各谓词的节点数 |

`输出/` 下是 2026-11-13 在 russellmitchell 时间窗（2022-01-21 至 01-25）上跑出的原始输出。

在项目根目录运行（其余七个场景换成对应的 GraphML 路径即可）：

```bash
python3 "reports/03_完整MulVAL逻辑攻击图 生成可行性 与创新方向/分析脚本/depth_stats.py" "data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml"
```

```bash
python3 "reports/03_完整MulVAL逻辑攻击图 生成可行性 与创新方向/分析脚本/scc_stats.py" "data/derived_facts_check/graphml/topology_000_20220121T000000+0000_20220125T000000+0000.graphml"
```

依赖：只用 Python 标准库。GraphML 需要有 `node_type`、`predicate`、`rule_number` 节点属性和 `relation`（premise / conclusion）边属性，与 `data/derived_facts_check/graphml/` 下的导出格式一致。
