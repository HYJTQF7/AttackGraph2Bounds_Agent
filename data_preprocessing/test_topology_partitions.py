"""Small boundary/provenance checks; all fixtures stay in temporary directories."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import networkx as nx

from .common import sha256
from .topology_partitions import iter_partition_rows, topology_intervals
from MulVAL.render_topology_overview import append_graph_metadata, summarize_graphml
from MulVAL.generate_topology_graphs import retain_proven_conclusions


class TopologyPartitionChecks(unittest.TestCase):
    def prepare(self, folder: str, *, changed: bool = False, vpn: bool = False) -> Path:
        """目标：建立最小临时历史；输入目录str/开关bool；输出SQLite Path，仅用于边界检查。"""
        path = Path(folder) / 'test.sqlite'
        state = {'hosts': [{'host_id': 'h', 'ips': ['10.0.0.1']}],
                 'topology': {'subnets': [], 'links': [], 'routes': []}, 'firewall_rules': []}
        second = copy.deepcopy(state)
        second['vulnerabilities'] = ['a change unrelated to topology']
        if changed:
            second['hosts'][0]['ips'] = ['10.0.0.2']
        with sqlite3.connect(path) as db:
            db.executescript('CREATE TABLE states(state_version,payload); CREATE TABLE windows(start_us,end_us,base_state_version); '
                             'CREATE TABLE temporal_ip_bindings(binding_id,start_us,end_us,payload);')
            db.executemany('INSERT INTO states VALUES(?,?)', [('a', json.dumps(state)), ('b', json.dumps(second))])
            db.executemany('INSERT INTO windows VALUES(?,?,?)', [(0, 10, 'a'), (10, 20, 'b'), (20, 30, 'b')])
            if vpn:
                binding = {'binding_id': 'v', 'host_id': 'h', 'ip': '10.9.0.6', 'start_us': 10, 'end_us': 20}
                db.execute('INSERT INTO temporal_ip_bindings VALUES(?,?,?,?)', ('v', 10, 20, json.dumps(binding)))
        return path

    def test_vulnerability_update_does_not_split_topology(self):
        with tempfile.TemporaryDirectory() as folder, patch('data_preprocessing.topology_partitions.read_vpn_bindings', return_value=([], set())):
            periods, _, _, audit = topology_intervals(Path(folder), self.prepare(folder))
            self.assertEqual([(p['start_us'], p['end_us']) for p in periods], [(0, 30)])
            self.assertEqual(audit['physical_change_count'], 0)

    def test_changed_address_splits_at_exact_boundary(self):
        with tempfile.TemporaryDirectory() as folder, patch('data_preprocessing.topology_partitions.read_vpn_bindings', return_value=([], set())):
            periods, _, _, _ = topology_intervals(Path(folder), self.prepare(folder, changed=True))
            self.assertEqual([(p['start_us'], p['end_us']) for p in periods], [(0, 10), (10, 30)])

    def test_vpn_is_optional_and_end_is_exclusive(self):
        binding = {'binding_id': 'v', 'host_id': 'h', 'ip': '10.9.0.6', 'start_us': 10, 'end_us': 20}
        with tempfile.TemporaryDirectory() as folder, patch('data_preprocessing.topology_partitions.read_vpn_bindings', return_value=([binding], set())):
            db = self.prepare(folder, vpn=True)
            physical, _, _, _ = topology_intervals(Path(folder), db)
            overlay, _, _, _ = topology_intervals(Path(folder), db, 'vpn')
            self.assertEqual(len(physical), 1)
            self.assertEqual([(p['start_us'], p['end_us']) for p in overlay], [(0, 10), (10, 20), (20, 30)])
            self.assertEqual([len(p['active_vpn_bindings']) for p in overlay], [0, 1, 0])

    def test_replay_preserves_noncontiguous_rows_and_detects_changed_source(self):
        with tempfile.TemporaryDirectory() as folder:
            project, path = Path(folder), Path(folder) / 'flow.csv'
            path.write_text('value\na\nb\nc\n')
            index = {'flow.csv': {'sha256': sha256(path), 'rows': 2, 'line_ranges': [[2, 2], [4, 4]]}}
            rows = list(iter_partition_rows(project, index))
            self.assertEqual([(n, r['value']) for _, n, r in rows], [(2, 'a'), (4, 'c')])
            path.write_text('value\nchanged\nb\nc\n')
            with self.assertRaises(ValueError):
                list(iter_partition_rows(project, index))

    def test_overview_excludes_unbound_nodes_and_metadata_update_preserves_graph(self):
        with tempfile.TemporaryDirectory() as folder:
            graph, path = nx.DiGraph(), Path(folder) / 'graph.graphml'
            graph.add_node('leaf', node_type='LEAF', predicate='attackerLocated', arity=1, is_ground=True)
            graph.add_node('rule', node_type='AND', rule_number=7, rule_description='direct on-host access')
            graph.add_node('ground', node_type='OR', predicate='netAccess', arity=3, is_ground=True)
            graph.add_node('unbound', node_type='OR', predicate='netAccess', arity=3, is_ground=False)
            graph.add_edges_from([('leaf', 'rule'), ('rule', 'ground'), ('rule', 'unbound')])
            graph.graph['derived_fact_counts_json'] = json.dumps({'netAccess': {'derived_ground_facts': 1}})
            nx.write_graphml(graph, path)
            summary, meta = summarize_graphml(path)
            self.assertEqual(summary.graph['original_nodes'], 4)
            self.assertEqual(summary.graph['original_edges'], 3)
            self.assertIn('derived_fact_counts_json', meta)
            append_graph_metadata(path, {'audit_status': 'verified'})
            append_graph_metadata(path, {'second_audit': 'also verified'})
            loaded = nx.read_graphml(path)
            self.assertEqual(set(loaded.nodes), set(graph.nodes))
            self.assertEqual(set(loaded.edges), set(graph.edges))
            self.assertEqual(loaded.graph['audit_status'], 'verified')
            self.assertEqual(loaded.graph['second_audit'], 'also verified')

    def test_unproven_trace_removes_dependent_proofs_but_keeps_valid_alternative(self):
        graph = nx.DiGraph()
        graph.add_node('input', node_type='LEAF')
        graph.add_node('good', node_type='OR', predicate='execCode', engine_term='execCode(a,root)', is_ground=True)
        graph.add_node('bad', node_type='OR', predicate='execCode', engine_term='execCode(b,root)', is_ground=True)
        for name in ('valid_proof', 'bad_proof', 'dependent_proof'):
            graph.add_node(name, node_type='AND')
        graph.add_edges_from([('input', 'valid_proof'), ('valid_proof', 'good'),
                              ('input', 'bad_proof'), ('bad_proof', 'bad'),
                              ('bad', 'dependent_proof'), ('dependent_proof', 'good')])
        audit = retain_proven_conclusions(graph, ['execCode(a,root)'])
        self.assertEqual(audit['removed_conclusions'], 1)
        self.assertEqual(audit['removed_rule_instances'], 2)
        self.assertEqual(set(graph), {'input', 'valid_proof', 'good'})


if __name__ == '__main__':
    unittest.main()
