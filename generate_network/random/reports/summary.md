# S1 报告：random

只作报告，不作验收关卡。各表含义见 step8_report.py 开头的说明。

- 规则覆盖：任一场景下触发比例不在 30%–80% 的（模板, 档, 规则）共 154 组，见 rule_coverage.csv。
- 完全重复的网络：0 个（应为 0）。
- 模板可预测度 ait n25：平均 0.6463（角色级事实中在 ≥95% 网络里都出现的比例）。
- 模板可预测度 ait n50：平均 0.5539（角色级事实中在 ≥95% 网络里都出现的比例）。
- 模板可预测度 ait n100：平均 0.5508（角色级事实中在 ≥95% 网络里都出现的比例）。
- 模板可预测度 ait n200：平均 0.76（角色级事实中在 ≥95% 网络里都出现的比例）。
- 模板可预测度 attackbed n25：平均 0.7285（角色级事实中在 ≥95% 网络里都出现的比例）。
- 模板可预测度 attackbed n50：平均 0.6371（角色级事实中在 ≥95% 网络里都出现的比例）。
- 模板可预测度 attackbed n100：平均 0.5631（角色级事实中在 ≥95% 网络里都出现的比例）。
- 模板可预测度 attackbed n200：平均 0.5052（角色级事实中在 ≥95% 网络里都出现的比例）。
- 统计对照 ait services_per_host：真实 2.4696±0.2016（n=8）；random 2.6169±0.3069
- 统计对照 ait vulnerability_candidates_per_host：真实 193.3252±27.8434（n=8）；random 149.1858±40.162
- 统计对照 ait reachable_pair_fraction：真实 0.8287±0.0206（n=8）；random 0.8305±0.0214
- 统计对照 attackbed services_per_host：真实 3.1838±0.573（n=34）；random 3.25±0.0
- 统计对照 attackbed vulnerability_candidates_per_host：真实 46.8431±10.556（n=34）；random 78.6787±21.4672
- 统计对照 attackbed reachable_pair_fraction：真实 0.9485±0.1179（n=34）；random 0.7436±0.013
