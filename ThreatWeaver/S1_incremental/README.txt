三阶段历史结果与实验代码

run_incremental.py：复用已冻结的S1输入，运行3个36小时阶段，保存实际增量和10条日志。
新结果默认在项目 result/AITtest/S1_incremental/<时间戳>/；不覆盖本目录的历史结果。
build_report.py：显式运行后根据 --directory 指定的结果生成Word，不重新执行推理。

历史结果中的 graphs/、subgraphs/保留PNG及GraphML；logs10/records.jsonl统一保留原行和证据，
verification.csv记录逐条检查。facts/包含三阶段输入，phases/包含语义增量。
完整说明及A/B启动命令见上一级 README.txt。
