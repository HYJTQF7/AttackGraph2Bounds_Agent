"""固定小时窗口与三图筛选的纯逻辑回归；用户手动运行，不读取AIT、不调用推理引擎。"""
from __future__ import annotations

import unittest
import networkx as nx

from Ait_hourly_three import HOUR_US,hour_range,hour_groups,candidates,choose_three


def snapshot(hour: int, nodes: int, changed: bool = True) -> dict:
    """目标：提供选择器的测试夹具；输入小时/节点数int、变化bool；输出合成dict，不用于实验数据。"""
    graph = nx.DiGraph()
    for i in range(nodes):
        graph.add_node(str(i),dtype='LEAF',fact=f'testFact({i})')
    if nodes>1:
        graph.add_edges_from((str(i),str(i+1)) for i in range(nodes-1))
    return {'hour':hour,'graph':graph,'new_nodes':int(changed),'new_edges':int(changed),
            'changed_nodes':0,'visible_hosts':['a','b','c']}


class HourlyTests(unittest.TestCase):
    """目标：保护小时长度、时间边界和完整小图约束；输入unittest；输出断言结果。"""

    def test_clock_hour_alignment_and_empty_hours(self) -> None:
        """目标：自然小时固定3600秒且保留空窗；输入两条稀疏记录；输出None/断言。"""
        rows = [{'fact':('p',('a',)),'initial':False,'timestamp_us':123},
                {'fact':('p',('b',)),'initial':False,'timestamp_us':2*HOUR_US+123}]
        start,end = hour_range(rows)
        self.assertEqual((start,end),(0,3*HOUR_US))
        _,groups = hour_groups(rows,start,end)
        self.assertEqual([len(g) for g in groups],[1,0,1])

    def test_boundary_belongs_to_next_hour(self) -> None:
        """目标：整点事件归下一窗且不重复；输入边界记录；输出None/断言。"""
        rows = [{'fact':('p',('a',)),'initial':False,'timestamp_us':HOUR_US-1},
                {'fact':('p',('b',)),'initial':False,'timestamp_us':HOUR_US}]
        _,groups = hour_groups(rows,0,2*HOUR_US)
        self.assertEqual([[r['fact'] for r in g] for g in groups],[[('p',('a',))],[('p',('b',))]])

    def test_three_changed_hours_need_not_be_consecutive_or_last(self) -> None:
        """目标：选取有增长的非连续小时而非强制最后窗；输入四张夹具；输出None/断言。"""
        result = choose_three([snapshot(2,4),snapshot(5,7),snapshot(9,10),snapshot(12,10,False)],3,30)
        self.assertIsNotNone(result)
        self.assertEqual([s['hour'] for s in result[0]],[2,5,9])

    def test_complete_hourly_node_limit(self) -> None:
        """目标：不能只选早期小图掩盖超限后期图；输入后期31节点夹具；输出None/断言。"""
        result = choose_three([snapshot(1,4),snapshot(2,7),snapshot(3,10),snapshot(4,31)],3,30)
        self.assertIsNone(result)

    def test_unchanged_frames_do_not_count_as_growth(self) -> None:
        """目标：同图重复不能凑够三次增长；输入无变化夹具；输出None/断言。"""
        self.assertIsNone(choose_three([snapshot(1,4),snapshot(2,4,False),snapshot(3,7)],3,30))

    def test_candidate_host_count_and_single_seed_position(self) -> None:
        """目标：候选恰有三台不同主机并保留一个首位起点；输入稀疏通信；输出None/断言。"""
        rows = [{'fact':('hacl',('a',dst,'tcp',str(80+i))),'initial':False,'timestamp_us':i*HOUR_US}
                for i,dst in enumerate(['b','c','b'])]
        groups = candidates(rows,{},['a','b','c'],3,20)
        self.assertIn(('a','b','c'),groups)
        self.assertTrue(all(len(g)==len(set(g))==3 for g in groups))


if __name__=='__main__':
    unittest.main(verbosity=2)
