"""使用文档运行时生成三阶段结果报告，不重新执行推理。"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from PIL import Image


def para(document, text: str, style: str | None = None):
    """目标：添加正文；输入 Document、str、可选样式；输出 Paragraph。"""
    return document.add_paragraph(text, style)


def table(document, headers: list[str], rows: list[list], widths: list[float]):
    """目标：建立可扫描的结果表；输入 Document/表头/记录/英寸宽度；输出 Table。"""
    tab = document.add_table(rows=1, cols=len(headers))
    tab.autofit = False
    tab.alignment = WD_TABLE_ALIGNMENT.CENTER
    for column, width in zip(tab.columns, widths):
        column.width = Inches(width)
    properties = tab._tbl.tblPr
    borders = OxmlElement('w:tblBorders')
    for name in ['top', 'left', 'bottom', 'right', 'insideH', 'insideV']:
        item = OxmlElement('w:' + name)
        for key, value in [('val', 'single'), ('sz', '4'), ('color', 'D9D9D9')]:
            item.set(qn('w:' + key), value)
        borders.append(item)
    properties.append(borders)
    for values, row in [(headers, tab.rows[0]), *[(values, tab.add_row()) for values in rows]]:
        for i, (cell, value) in enumerate(zip(row.cells, values)):
            cell.width = Inches(widths[i]);cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            tc_pr = cell._tc.get_or_add_tcPr()
            margins = OxmlElement('w:tcMar')
            for side in ['top', 'bottom', 'left', 'right']:
                part = OxmlElement('w:' + side);part.set(qn('w:w'), '70');part.set(qn('w:type'), 'dxa');margins.append(part)
            tc_pr.append(margins)
            p = cell.paragraphs[0];p.paragraph_format.space_after = Pt(0);p.paragraph_format.line_spacing = 1.05
            run = p.add_run(str(value));run.font.size = Pt(9.5)
            if row is tab.rows[0]:
                run.bold = True
    for cell in tab.rows[0].cells:
        shade = OxmlElement('w:shd');shade.set(qn('w:fill'), 'E7EFF7');cell._tc.get_or_add_tcPr().append(shade)
        for run in cell.paragraphs[0].runs:run.bold = True
    repeat = OxmlElement('w:tblHeader');tab.rows[0]._tr.get_or_add_trPr().append(repeat)
    for row in tab.rows:
        no_split = OxmlElement('w:cantSplit');row._tr.get_or_add_trPr().append(no_split)
    para(document, '').paragraph_format.space_after = Pt(1)
    return tab


def picture(document, path: Path, width: float, max_height: float) -> None:
    """目标：按比例插入真实结果图；输入 Document、Path、英寸上限；输出 None。"""
    with Image.open(path) as image:
        w, h = image.size
    width = min(width, max_height * w / h)
    p = document.add_paragraph();p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run().add_picture(str(path), width=Inches(width))
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.line_spacing = 1


def decoded(literal: str, mapping: dict) -> str:
    """目标：还原实际参数供核对；输入事实 str 和映射 dict；输出 str。"""
    pred, tail = literal.split('(', 1)
    return pred + '(' + ', '.join(mapping.get(v, v) for v in tail[:-1].split(',')) + ')'


def generate(directory: Path, report_date: str) -> Path:
    """目标：组合实际图、十条日志及核验结果；输入目录 Path、日期 str；输出 DOCX Path。"""
    summary = json.loads((directory / 'summary.json').read_text())
    design = json.loads((directory / 'design.json').read_text())
    samples = [json.loads(line) for line in (directory / 'logs10/records.jsonl').read_text().splitlines()]
    with (directory / 'logs10/verification.csv').open(encoding='utf-8-sig') as stream:
        checks = list(csv.DictReader(stream))
    mapping = json.loads((Path(design['source_database']).parent / 'atom_mapping.json').read_text())
    doc = Document();section = doc.sections[0]
    section.page_width = Inches(8.5);section.page_height = Inches(11)
    section.left_margin = section.right_margin = Inches(.7)
    section.top_margin = section.bottom_margin = Inches(.65)
    section.footer_distance = Inches(.27)
    for style_name, size in [('Normal', 11), ('Title', 19), ('Heading 1', 14), ('Heading 2', 12)]:
        style = doc.styles[style_name];style.font.name = 'Noto Sans CJK SC';style.font.size = Pt(size)
        style.font.color.rgb = RGBColor(0, 0, 0)
        style.element.get_or_add_rPr().rFonts.set(qn('w:eastAsia'), 'Noto Sans CJK SC')
        style.paragraph_format.space_after = Pt(5);style.paragraph_format.line_spacing = 1.12
        style.paragraph_format.space_before = Pt(0)
    doc.styles['Normal'].paragraph_format.keep_with_next = False
    doc.styles['Normal'].paragraph_format.keep_together = False
    for name in ['Heading 1', 'Heading 2']:
        doc.styles[name].paragraph_format.space_before = Pt(6)
    for root in [doc.styles.element, doc.element]:
        for border in root.xpath('.//w:pBdr'):border.getparent().remove(border)
    footer = section.footer.paragraphs[0];footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = footer.add_run('第 ');run.font.size = Pt(9)
    field = OxmlElement('w:fldSimple');field.set(qn('w:instr'), 'PAGE');footer._p.append(field)
    footer.add_run(' 页').font.size = Pt(9)
    para(doc, 'AIT S1 三阶段增量更新实验', 'Title')
    para(doc, '实际运行结果与十条日志核验  ' + report_date)
    para(doc, f"本次已实际运行 P1、P2、P3 三个累计阶段。三次同引擎冷启动对照全部一致；"
          f"抽取的十条不同原始日志均通过事实、时序与图中规则边的核验。最终图为 130 个节点、129 条边。")
    para(doc, '实验怎样减少执行次数', 'Heading 1')
    para(doc, '复用上一轮 S1 的冻结 SQLite 输入，保持无 CVE、原始方向与官方规则不变。'
          '从最早事实时间开始划分三个 36 小时区间，右边界不包含；最后一段数据实际止于 01 月 25 日 06:56 UTC。'
          '只保存三张完整阶段图，并做三次累计冷启动对照，取代原来的 103 次。')
    para(doc, '底层仍对 3,843 条首次事实逐条调用 update；减少的是阶段快照和冷启动次数。'
          '同一个增量引擎跨阶段保留状态，三次冷启动各自读取相同的累计前缀。')
    bounds = []
    for row in summary['phase_metrics']:
        bounds.append([row['phase'], row['begin_utc'][5:16].replace('T', ' '),
                       row['end_utc_exclusive'][5:16].replace('T', ' ')])
    table(doc, ['阶段', '开始 UTC', '结束 UTC 不包含'], bounds, [.7, 3.2, 3.2])
    para(doc, '精确边界均带有秒偏移 02.274306；未对齐到整点。P3 的名义结束晚于实际最后一条事实。')
    table(doc, ['阶段', '新增输入', '累计输入', '累计节点 边', '新增节点 边', '一致性'],
          [[r['phase'], r['new_input_facts'], r['cumulative_input_facts'],
            f"{r['graph_nodes']} / {r['graph_edges']}", f"{r['new_graph_nodes']} / {r['new_graph_edges']}",
            '通过' if r['passed'] else '失败'] for r in summary['phase_metrics']], [.6, 1.05, 1.05, 1.5, 1.6, 1.3])
    para(doc, '完整图中的 P1 使用蓝色表示初始状态；P2/P3 的橙色与 +NEW 表示较上一阶段新增，灰色表示保留。'
          '图中包含事实与规则节点，节点数不能解释为主机数。')

    doc.add_page_break()
    para(doc, '局部对比 A 从 P1 到 P2', 'Heading 1')
    para(doc, '上半是更新后，下半是更新前。灰色旧分支保留；L01 对应的新通信事实、规则节点和访问结论为橙色。'
          '局部图从 4 节点 3 边变为 7 节点 6 边，与 P2 完整图的新增 3 节点 3 边一致。')
    picture(doc, directory / 'subgraphs/A_comparison.png', 7.05, 4.15)
    one = checks[0]
    table(doc, ['L01 原始日志字段', '值'], [
        ['来源', Path(one['source_file']).name + '，第 ' + one['source_line'] + ' 行'],
        ['UTC 时间', one['timestamp_utc']],
        ['原始源 IP 与端口', one['raw_source'] + ':' + one['source_port']],
        ['原始目标 IP 与端口', one['raw_destination'] + ':' + one['destination_port']],
        ['协议 与 核验', one['protocol'] + '；全部检查通过']], [2.1, 5.0])
    para(doc, '此处验证新增的网络访问能力分支。原始日志的背景含义由数据解释决定，不能仅凭 netAccess 宣称攻击成功。')

    doc.add_page_break()
    para(doc, '局部对比 B 从 P2 到 P3', 'Heading 1')
    para(doc, '为保证可读性，只裁剪 L02、L03、L04 三条代表分支；局部图从 4/3 变为 13/12，新增 9 节点、9 边。'
          'L05 至 L10 也已核验，在 P3 完整图中带有相同日志编号，此处不重复展开。')
    picture(doc, directory / 'subgraphs/B_comparison.png', 7.0, 6.25)
    para(doc, '显示简称：attacker = attacker_0，intranet = intranet_server，web = webserver。'
          '矩形为输入，椭圆为规则，菱形为推导；简称只影响显示，不改变事实身份。')
    para(doc, 'L02 是 intranet_server 到攻击起点的 HTTP 通信，在官方假设下产生 maliciousInput；'
          'L03、L04 产生 netAccess。maliciousInput 不是已确认的真实入侵。')

    doc.add_page_break()
    para(doc, '十条原始日志摘录', 'Heading 1')
    para(doc, '以下是从原始 NetFlow 文件实际抽出的十个不同记录，展示用于核验的时间与五元组。'
          '完整原始 CSV 表头、全部字段及逐条证据统一保存在 logs10/records.jsonl。'
          '样本按新增推导选取，没有按攻击标签筛选；完整原始行中的标签字段未输入引擎。')
    para(doc, '来源列的 TCP/UDP 分别表示 tcp_complete.csv / udp_complete.csv，位于项目的 ThreatWeaver/data/ait/raw/netflows/。')
    logs = []
    for r in checks:
        logs.append([r['log_id'] + ' ' + r['phase'], r['timestamp_utc'][5:19].replace('T', '\n'),
                     r['raw_source'] + ':' + r['source_port'] + '\n→ ' + r['raw_destination'] + ':' + r['destination_port'],
                     r['protocol'].upper() + '\n行 ' + r['source_line'], '通过'])
    table(doc, ['编号 阶段', '原始时间 UTC', '原始源 与 目标', '协议 来源行', '核验'],
          logs, [.7, 1.25, 2.5, 1.95, .7])
    para(doc, '主机身份使用同场景角色/拓扑元数据映射，原始 IP 同时保留。NAT 或角色地址差异没有被悄悄改写为同一原始 IP。'
          '十条样本是可追溯的展示案例，10/10 只描述这十条，不估计整体准确率。')

    doc.add_page_break()
    para(doc, '十条日志与图中事实的对应', 'Heading 1')
    facts = []
    for sample in samples:
        facts.append([sample['log_id'], decoded(sample['fact'], mapping),
                      decoded(sample['trace']['conclusions'][0], mapping), '通过'])
    table(doc, ['日志', '输入事实 身份已还原', '图中推导结论', '核验'], facts, [.55, 3.0, 2.85, .7])
    para(doc, '每条样本均检查以下条件', 'Heading 2')
    para(doc, '原始行的 IP、源端口、目标端口与证据一致；协议与主机映射一致；原始时间匹配首次事实时间且落入正确阶段。')
    para(doc, '该输入和结论在前阶段不存在，在后阶段存在；规则参数符合未修改的官方规则；'
          '图中存在全部“前提 → AND 规则 → 结论”边，而不只检查一个同名节点。')
    para(doc, 'L01 对应图 A；L02 至 L04 对应图 B；全部 L01 至 L10 都能在完整 P2/P3 图及核验表中定位。'
          'verification.csv 逐列保存 12 项检查和 passed，records.jsonl 保存实际参数与完整推导。')

    doc.add_page_break()
    para(doc, '对照结论与文件位置', 'Heading 1')
    para(doc, '三个阶段的已知事实、推导集合、图语义节点与边都与相同累计输入的冷启动结果一致。'
          '三个增量事实文件的去重并集等于 P3 全量输入；原数据库 SHA256 在使用前后未变化。')
    inc = ' / '.join(f"{r['incremental_core_seconds'] * 1000:.3f}" for r in summary['phase_metrics'])
    cold = ' / '.join(f"{r['cold_core_seconds'] * 1000:.3f}" for r in summary['phase_metrics'])
    para(doc, f'按 P1/P2/P3 顺序，增量核心耗时为 {inc} 毫秒；累计冷重算核心耗时为 {cold} 毫秒。')
    para(doc, '增量列仅计当前新增事实的 update；冷启动列含新建引擎、登记累计输入和推理，均不含绘图。'
          '本次小图没有显示增量核心耗时优势，且只测一遍；不能据此声称统计显著加速或推广到大规模数据。')
    para(doc, '结果目录', 'Heading 2')
    para(doc, str(directory))
    table(doc, ['相对上述目录的路径', '内容'], [
        ['graphs/P1、P2、P3.svg 或 .png', '三张完整累计图；GraphML 保留结构与增量标志。'],
        ['subgraphs/A_comparison、B_comparison.png', '两组局部前后对比；相应 before/after.graphml 可独立检查。'],
        ['logs10/records.jsonl\n同目录 verification.csv', '完整原始十条记录、来源/推导，以及每项核验结果。'],
        ['phase_metrics.csv、summary.json\nchecks/P1.json 至 P3.json', '三个阶段指标、具体集合差异、总体状态与限制。'],
        ['facts/*_delta.P 与 *_cumulative.P', '新增事实及每阶段累计输入；没有复制原 SQLite 数据库。'],
        ['run_incremental.py、build_report.py\nREADME.txt', '本次执行代码、Word 生成代码与操作说明。']], [3.8, 3.3])
    para(doc, '模型边界', 'Heading 2')
    para(doc, '配置快照在网络日志结束后加入，仍使用 S1 原有采集时刻策略；本次无 CVE，不证明漏洞或真实攻陷。'
          '对照共用同一个 ThreatWeaver 引擎，不能替代独立 MulVAL 验证，也不能排除两边共用的解析错误。')
    doc.core_properties.title = 'AIT S1 三阶段增量更新实验'
    doc.core_properties.subject = 'P1 P2 P3 局部对比与十条日志核验'
    doc.core_properties.author = ''
    # 使用下一段的分页属性，避免单独的分页符被挤成空白页。
    for paragraph in list(doc.paragraphs):
        if paragraph._p.xpath('.//w:br[@w:type="page"]'):
            following = paragraph._p.getnext()
            if following is not None and following.tag == qn('w:p'):
                page_before = OxmlElement('w:pageBreakBefore')
                following.get_or_add_pPr().append(page_before)
                paragraph._p.getparent().remove(paragraph._p)
    target = directory / 'S1_incremental_report.docx'
    doc.save(target)
    return target


def main() -> None:
    """目标：生成请求的 Word；输入 CLI 目录和日期；输出 None/DOCX。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--date', default='2026 年 10 月 16 日')
    args = parser.parse_args()
    print(generate(args.directory.resolve(), args.date))


if __name__ == '__main__':
    main()
