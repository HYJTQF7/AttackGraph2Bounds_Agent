"""历史AIT复现的输入组装入口；仅旧实验显式调用时执行，沿用原验收依赖。"""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from pathlib import Path

from .common import write_json


def prepare_base(raw: Path, output: Path, attacker: str, start: str | None,
                 end: str | None, hosts: list[str]) -> tuple[Path, dict]:
    """目标：复用已审计AIT适配器生成一次共享基础库；输入路径/起点/时间/主机列表；输出数据库Path和审核dict。"""
    from ait.facts import build, add_fact, atom, iso_us
    from baseline.host_adapter import ingest_host_records, iter_host_events, derive_host_facts
    from baseline.host_validation import verify_host_ingestion, verify_host_facts
    from baseline.validation import audit_input_coverage, check_fact_provenance
    config = {'raw':str(raw), 'attacker_host':attacker, 'hosts':hosts,
              'seed_reason':'明确实验假设：以指定AIT场景主机作为攻击起点，不从攻击标签反推',
              'start_us':iso_us(start) if start else None, 'end_us':iso_us(end) if end else None,
              'max_flows':0, 'include_incomplete':False, 'include_audit':False,
              'observed_file_access':False, 'max_audit_lines':0, 'max_auth_lines':0, 'auth_year':2022,
              'configuration_time':'initial', 'declared_app_services':True, 'cve_mode':'none',
              'scope':'快照作固定F0的离线回顾性实验；动态连接/访问按真实日志时刻分窗'}
    database = build(raw, output / 'prepared', config)
    config.update(include_audit=True, observed_file_access=True)
    write_json(database.parent / 'preparation_config.json', config)
    mapping = json.loads((database.parent / 'atom_mapping.json').read_text())
    with sqlite3.connect(database) as db:
        counts = Counter(ingest_host_records(raw, db, config, output))
        for fact in derive_host_facts(iter_host_events(db, counts), raw, config, db, counts):
            fact.validate()
            add_fact(db, fact.predicate, list(fact.arguments), fact.timestamp_us, fact.evidence, mapping)
        # 后读的认证日志可能比最早网络流更早。F0为明确回顾性假设，统一放在真实输入最早时刻。
        origin = db.execute('SELECT MIN(ts) FROM facts').fetchone()[0]
        db.execute("UPDATE facts SET ts=? WHERE predicate='attackerLocated' OR json_extract(evidence,'$.confidence')='snapshot_configuration'",(origin,))
        db.commit()
        distribution = dict(db.execute('SELECT predicate,COUNT(*) FROM facts GROUP BY predicate'))
        ledger = db.execute('SELECT COUNT(*) FROM source_ledger').fetchone()[0]
    write_json(database.parent / 'atom_mapping.json', mapping)
    host_coverage = {'counts':dict(counts), 'facts_without_cve':distribution,
                     'all_read_host_lines_classified':ledger == counts['audit_lines_read'] + counts['auth_lines_read'],
                     'truncated':False}
    write_json(output / 'host_fact_coverage.json', host_coverage)
    ingestion = verify_host_ingestion(database, config, output)
    quality = verify_host_facts(database, host_coverage, output)
    provenance = check_fact_provenance(database, config, output / 'input_provenance')
    coverage = audit_input_coverage(raw, database, config, output / 'network_audit')
    # 全量网络逐行核对后只保留统计；失败时保留明细供定位。
    detail = output / 'network_audit/flow_audit.csv'
    if coverage['passed'] and detail.exists(): detail.unlink()
    checks = {'host_ingestion':ingestion['passed'], 'host_fact_provenance':quality['passed'],
              'all_input_provenance':provenance['passed'], 'network_rows':coverage['passed'],
              'host_ledger':host_coverage['all_read_host_lines_classified']}
    write_json(output / 'input_checks.json', checks)
    return database, checks

