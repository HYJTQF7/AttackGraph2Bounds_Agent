"""分窗、稳定身份和相邻窗口着色的回归检查；用户手动运行，不启动AIT实验。"""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

import networkx as nx

from Ait_graph_check import partition_records
from graph_view import stable_graph, graph_delta, mark_changes, write_yed, node_style, edge_label, dot_source, LEGEND


class WindowGraphTests(unittest.TestCase):
    """目标：检查图展示中易出错的边界；输入 unittest；输出断言结果，不读取真实AIT数据。"""

    def test_same_semantics_different_engine_ids(self) -> None:
        """目标：编号变化不得制造增量；输入同语义两图；输出 None/断言。"""
        first, second = nx.DiGraph(), nx.DiGraph()
        first.add_node('1', fact='attackerLocated(a)', dtype='LEAF')
        first.add_node('2', fact='hacl(a,b,tcp,80)', dtype='LEAF')
        first.add_node('3', fact='direct network access', dtype='AND')
        first.add_node('4', fact='netAccess(b,tcp,80)', dtype='OR')
        first.add_edges_from([('1','3'), ('2','3'), ('3','4')])
        for old, new in [('4','z'), ('2','y'), ('3','x'), ('1','w')]:
            second.add_node(new, **first.nodes[old])
        second.add_edges_from([('w','x'), ('y','x'), ('x','z')])
        delta = graph_delta(stable_graph(first), stable_graph(second))
        self.assertFalse(delta['new_nodes'] or delta['new_edges'] or delta['changed_nodes'])

    def test_highlight_only_since_previous_window(self) -> None:
        """目标：本轮新增在下一轮恢复普通颜色；输入连续图；输出 None/断言。"""
        first = nx.DiGraph()
        first.add_node('a', fact='attackerLocated(a)', dtype='LEAF')
        second = first.copy()
        second.add_node('b', fact='netAccess(b,tcp,80)', dtype='OR')
        initial = mark_changes(first, graph_delta(None, first), {})
        new = mark_changes(second, graph_delta(first, second), {})
        repeated = mark_changes(second, graph_delta(second, second), {})
        self.assertEqual(initial.nodes['a']['change'], 'initial')
        self.assertEqual(new.nodes['b']['change'], 'new')
        self.assertEqual(repeated.nodes['b']['change'], 'existing')

    def test_new_edge_between_existing_nodes(self) -> None:
        """目标：已有节点间新增边也必须标红；输入两图；输出 None/断言。"""
        first = nx.DiGraph()
        first.add_node('a', fact='rule', dtype='AND')
        first.add_node('b', fact='netAccess(b,tcp,80)', dtype='OR')
        second = first.copy()
        second.add_edge('a', 'b')
        delta = graph_delta(first, second)
        view = mark_changes(second, delta, {})
        self.assertFalse(delta['new_nodes'])
        self.assertEqual(view.edges['a', 'b']['change'], 'new')

    def test_leaf_becomes_OR_without_new_identity(self) -> None:
        """目标：类型升级标紫而非新增事实；输入同事实不同类型图；输出 None/断言。"""
        first, second = nx.DiGraph(), nx.DiGraph()
        first.add_node('1', fact='p(a)', dtype='LEAF')
        second.add_node('99', fact='p(a)', dtype='OR')
        delta = graph_delta(stable_graph(first), stable_graph(second))
        self.assertEqual(len(delta['changed_nodes']), 1)
        self.assertFalse(delta['new_nodes'] or delta['removed_nodes'])

    def test_label_only_contains_number_and_fact(self) -> None:
        """目标：新增文字标记不混入事实标签；输入带新增颜色的节点；输出 None/断言。"""
        data = {'fact': 'hacl(a,b,tcp,80)', 'display_fact': 'hacl(a,b,tcp,80)',
                'dtype': 'LEAF', 'change': 'new', 'display_id': '13'}
        fill, _border, label = node_style(data)
        self.assertEqual(label, '13::hacl(a,b,tcp,80)')
        self.assertEqual(fill, '#D7F5D2')
        rule = {**data, 'dtype': 'AND', 'display_id': '14',
                'fact': 'direct network access', 'display_fact': 'direct network access'}
        self.assertEqual(node_style(rule)[2], '14::direct network access')

    def test_and_or_are_edge_labels(self) -> None:
        """目标：逻辑关系显示在连线上；输入事实→规则→结论；输出 None/断言。"""
        graph = nx.DiGraph()
        graph.add_node('f', dtype='LEAF')
        graph.add_node('a', dtype='AND')
        graph.add_node('r', dtype='OR')
        graph.add_edges_from([('f', 'a'), ('a', 'r')])
        self.assertEqual(edge_label(graph, 'f', 'a'), 'and')
        self.assertEqual(edge_label(graph, 'a', 'r'), 'or')

    def test_partition_union_and_boundary(self) -> None:
        """目标：2/4/8分窗总输入相同且边界不重叠；输入微秒记录；输出 None/断言。"""
        initial = {'fact': ('attackerLocated', ('a',)), 'initial': True, 'timestamp_us': None}
        dynamic = [{'fact': ('hacl', ('a', 'b', 'tcp', str(80+i))),
                    'initial': False, 'timestamp_us': t} for i,t in enumerate([0,1,4,8,16])]
        for count in (2,4,8):
            static, groups, boundaries = partition_records([initial, *dynamic], count, 'equal-time')
            flat = [row for group in groups for row in group]
            self.assertEqual(static, [initial])
            self.assertEqual({r['fact'] for r in flat}, {r['fact'] for r in dynamic})
            self.assertEqual(len(flat), len(dynamic))
            self.assertEqual(boundaries[0]['begin_us'], 0)
            self.assertEqual(boundaries[-1]['end_us_exclusive'], 17)
            for i,group in enumerate(groups):
                self.assertTrue(all(boundaries[i]['begin_us'] <= r['timestamp_us'] <
                                    boundaries[i]['end_us_exclusive'] for r in group))

    def test_graph_event_partition_preserves_order_and_growth(self) -> None:
        """目标：每窗含真实变化时间点且不拆同一时间戳；输入稀疏时间样本；输出 None/断言。"""
        records = [{'fact': ('hacl', ('a', 'b', 'tcp', str(80+i))), 'initial': False,
                    'timestamp_us': t} for i,t in enumerate([0,1,4,8,8,16])]
        events = [{'timestamp_us': t} for t in [1,4,8,16]]
        for count in (2,4):
            _, groups, bounds = partition_records(records, count, 'graph-events', events)
            self.assertEqual([r['fact'] for g in groups for r in g], [r['fact'] for r in records])
            self.assertTrue(all(w['graph_change_events'] > 0 for w in bounds))
            self.assertEqual(sum(r['timestamp_us'] == 8 for r in next(
                g for g in groups if any(r['timestamp_us'] == 8 for r in g))), 2)
        with self.assertRaisesRegex(ValueError, '只有4个真实图变化时间点'):
            partition_records(records, 8, 'graph-events', events)

    def test_equal_time_can_have_empty_windows(self) -> None:
        """目标：稀疏等时长窗允许无输入，不伪造增长；输入两端事件；输出 None/断言。"""
        records = [{'fact': ('hacl', ('a', 'b', 'tcp', str(80+i))), 'initial': False,
                    'timestamp_us': t} for i,t in enumerate([0,16])]
        _, groups, _ = partition_records(records, 4, 'equal-time')
        self.assertEqual([len(g) for g in groups], [1,0,0,1])

    def test_graph_has_no_top_title_or_legend(self) -> None:
        """目标：图上方不绘制标题或颜色说明；输入带元数据标题的图；输出 None/断言。"""
        graph = nx.DiGraph()
        graph.add_node('a', fact='attackerLocated(a)', dtype='LEAF')
        view = mark_changes(graph, graph_delta(None, graph), {})
        source = dot_source(view, 'SHOULD_NOT_BE_DRAWN', 'TB')
        self.assertNotIn('SHOULD_NOT_BE_DRAWN', source)
        self.assertNotIn(LEGEND, source)
        self.assertIn('label=""', source)

    def test_yed_readback_keeps_change_and_semantics(self) -> None:
        """目标：yEd图形属性不能改变事实/颜色标记；输入最小图和平面坐标；输出 None/临时文件断言。"""
        graph = nx.DiGraph()
        graph.add_node('a', fact='attackerLocated(a)', dtype='LEAF')
        graph.add_node('b', fact='rule', dtype='AND')
        graph.add_edge('a', 'b')
        view = mark_changes(graph, graph_delta(nx.DiGraph(), graph), {})
        plain = 'graph 1 3 2\nnode a 0.5 1 1 0.5 x solid box black white\n' \
                'node b 2.5 1 1 0.5 y solid ellipse black white\n' \
                'edge a b 2 1 1 2 1 solid black\nstop\n'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'test.graphml'
            write_yed(view, plain, path, 'test')
            recovered = nx.read_graphml(path)
            self.assertEqual(recovered.nodes['a']['fact'], 'attackerLocated(a)')
            self.assertEqual(recovered.nodes['a']['change'], 'new')
            self.assertEqual(recovered.edges['a','b']['change'], 'new')
            self.assertEqual(recovered.edges['a','b']['logic'], 'and')


if __name__ == '__main__':
    unittest.main(verbosity=2)
