ThreatWeaver图实验适配层

AIT公共前处理已移到项目根目录data_preprocessing/；统一说明见../../data_preprocessing/README.txt。
已分配漏洞统一读取../../data/vulnerability_facts.jsonl；由prepared清单核验SHA256，不重新抽样。
matching.py仅兼容旧调用；OVAL、CPE、Audit/Auth和概率采样的实现均在公共包。
common.py、oval.py和test_matching.py已移除，不再各维护一份。

先在VS Code Terminal运行公共前处理（本次只改代码，未执行）：
cd "/home/hongyi/桌面/Incremental_AttackGraph_Hypergame"
PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing prepare --reachability observed-allowed --probability 0.1 --seed 42 --include-host-logs
"/home/hongyi/下载/.venv/bin/python" -B -u -m data_preprocessing verify

再手动启动图实验：
PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u ThreatWeaver/AIT_reproduce/run.py --prepared data/ait/processed/current --windows 2 --repeats 2
图实验只读公共输入；输出仍在本目录results/<UTC时间>/。

--stage cve/--stage tests调用公共匹配/测试；--legacy-preprocessing显式复核旧方法。
configured模式全部为静态事实时，不能据此要求有跨窗口新分支。
10%抽样没有选中可利用漏洞、或没有跨窗口证据时，按实际情况报告缺口。
