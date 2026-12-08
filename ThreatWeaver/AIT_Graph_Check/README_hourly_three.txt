window_3_update：固定1小时、3/4/5台主机、每组三张逐步增长图

本实验只在你从VS Code终端运行后处理数据，代码生成阶段不运行推理、不生成实验结果。

源码安装/更新（仅写源码，不运行实验、不搬运结果）：
  "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/Documents/Codex/2026-10-05/new-chat/AIT_Graph_Check/Ait_hourly_three.py" --install-only --update-code

启动新实验：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_Graph_Check/Ait_hourly_three.py" --host-counts 3 4 5 --max-nodes 30 --source-run "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_reproduce/results/20261021T112617_426448Z"

结果默认直接写入：
  /home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_Graph_Check/results/window_3_update/
  当前目录可以已经存在，但必须为空。非空时停止，不覆盖、不备份；可用--output指定新的空子目录。

实验范围
1. 三组实验分别有3、4、5台真实AIT资产主机，每组只有一个攻击起点。
2. 原始数据、版本匹配及CVE语义不修改，保留所选主机全部已有匹配漏洞事实。
3. 自动重新选择的attackerLocated是用户授权的场景假设，写在input_facts.jsonl中；不是入侵检测结论。
4. 每组引擎在全部小时之间连续保留，图始终累计；不重置、不删除早期前提。
5. 窗口固定UTC整点：[h:00,(h+1):00)，严格3600秒；三组覆盖共同完整时间范围。
6. 不改变日志时间、不跳过没有变化的小时、不把同一连接的重复日志算成新Facts。

选择方法与限制
1. 根据真实通信关系和首次观察的不同小时提出候选主机组，内存中调用官方引擎验证。
2. 每组所有小时的完整图都须不超过30节点；不裁图，不省略规则所需的前提。
3. 从确有图增长的小时中选择三张展示图，允许不连续，不强制选择最后一小时。
4. 三张图的最后一张需要包含该组所有主机，但不要求每个主机在每次更新中都变化。
5. P2相对P1必须有新增节点或边，P3相对P2同样必须有新增，且全部旧节点和边保留。
6. 优先有CVE参与推理的合格场景；若只有网络可达性场景满足限制，会明确记录图中漏洞节点数。
   输入漏洞事实存在不等于漏洞一定参与本次推导，不能为展示补造漏洞利用路径。
7. 每组默认最多尝试40个候选（--candidate-budget可调整）。预算内不足则报告selection_incomplete，
   不声称已穷举所有主机组合，不强行输出不合格PNG；失败原因见selection_report.json。
8. 这是离线、事后筛选的可读性展示，不能据此推断真实攻击发生或代表整数据集性能。

输出组织
  summary.json                    整体状态、时间范围、组别、验证范围
  selection_report.json           实际尝试候选及不合格原因
  atom_mapping.json               编码与原始主机/用户/CVE名称对应
  hosts_03/                      3台主机场景；hosts_04/与hosts_05/同结构
    input_facts.jsonl             本组实际输入，包含全部匹配漏洞和单个起点假设
    hourly_metrics.csv            每一小时的真实UTC边界、图规模、实际新增数量
    summary.json                  所选主机、起点、漏洞输入/图中数量、三个展示小时及检查结果
    hourly_graphml/hour_0001.graphml ...  覆盖所有小时，包括空图/无变化图
    selected_3_windows/p1_hour_XXXX/     第一张完整累计图
      attack_graph.png           直接查看，最多30节点
      attack_graph.svg           放大查看
      attack_graph.graphml       与该PNG颜色一致，可用yEd查看
      comparison.json            原始小时编号、UTC时间、与前张图的差异和全图标记
    selected_3_windows/p2_hour_YYYY/、p3_hour_ZZZZ/  同结构

颜色和显示
  图上方无标题/说明文字；节点为编号::事实或规则，边上标and/or。
  P1为灰色初始对照；P2/P3绿色为相对前一张展示图新增节点，红色为新增边。
  完整小时GraphML则与紧邻上一小时比较，比较基准与三张展示图不同，文件夹中明确区分。
  绿色是首次进入推理图，不一定是本小时首次采集的输入；早期前提可以在后期被规则激活。
  每组全部小时GraphML共用布局，布局来自最终完整图；只导出当前存在的节点和边。

正确性检查
  所选组最终已知Facts/推导/语义图与同一引擎完整重算一致；小时GraphML读回与内存图一致。
  所有输入都提交、所有旧图节点和边保留、所有小时图不超过上限、三张PNG确有累计增长。
  同时检查最终图LEAF来源、AND推导记录和边类型；不声称是独立MulVAL验证或漏洞利用确证。

可选纯逻辑回归（由你手动运行，不读取AIT或运行官方推理）：
  "/home/hongyi/下载/.venv/bin/python" -B -u "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame/ThreatWeaver/AIT_Graph_Check/test_hourly_three.py"
