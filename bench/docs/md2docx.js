// Convert the simple Markdown used in methodology_*.md into a Word file.
// Supports: # title, ## / ### headings, paragraphs with **bold**, "- " bullets, "1. " numbered items,
// pipe tables, indented formula lines (3+ leading spaces), and images "![caption](path)".
// Usage: node md2docx.js input.md output.docx [fontName]
const fs = require('fs');
const path = require('path');
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, Table, TableRow, TableCell, WidthType,
  ShadingType, LevelFormat, AlignmentType, ImageRun, BorderStyle,
} = require('docx');

const [input, output, font = 'Arial'] = process.argv.slice(2);
const lines = fs.readFileSync(input, 'utf8').split('\n');
const PAGE_WIDTH = 9360; // US Letter content width in DXA (1" margins)

function runs(text, extra = {}) {
  text = text.replace(/`/g, '');
  const parts = text.split(/(\*\*.+?\*\*)/g).filter(Boolean);
  return parts.map((p) => (p.startsWith('**')
    ? new TextRun({ text: p.slice(2, -2), bold: true, font, ...extra })
    : new TextRun({ text: p, font, ...extra })));
}

function table(rows) {
  const cells = rows.map((r) => r.replace(/^\||\|$/g, '').split('|').map((c) => c.trim()));
  const header = cells[0];
  const body = cells.slice(2);
  const n = header.length;
  const widths = Array(n).fill(Math.floor(PAGE_WIDTH / n));
  widths[n - 1] += PAGE_WIDTH - widths.reduce((a, b) => a + b, 0);
  const border = { style: BorderStyle.SINGLE, size: 4, color: 'BFBFBF' };
  const make = (row, isHeader) => new TableRow({
    tableHeader: isHeader,
    children: row.map((text, i) => new TableCell({
      width: { size: widths[i], type: WidthType.DXA },
      borders: { top: border, bottom: border, left: border, right: border },
      shading: isHeader ? { type: ShadingType.CLEAR, fill: 'E7EEF7', color: 'auto' } : undefined,
      margins: { top: 60, bottom: 60, left: 80, right: 80 },
      children: [new Paragraph({ children: runs(text, { size: 18, bold: isHeader || undefined }) })],
    })),
  });
  return new Table({ width: { size: PAGE_WIDTH, type: WidthType.DXA }, columnWidths: widths,
    rows: [make(header, true), ...body.map((r) => make(r, false))] });
}

const children = [];
let numberedInstance = 0;
let inNumbered = false;
for (let i = 0; i < lines.length; i += 1) {
  const line = lines[i];
  if (!line.trim()) { inNumbered = false; continue; }
  if (line.startsWith('|')) {
    const block = [];
    while (i < lines.length && lines[i].startsWith('|')) { block.push(lines[i]); i += 1; }
    i -= 1;
    children.push(table(block));
    children.push(new Paragraph({ children: [] }));
    continue;
  }
  const image = line.match(/^!\[(.*)\]\((.*)\)$/);
  if (image) {
    const data = fs.readFileSync(path.resolve(path.dirname(input), image[2]));
    const w = data.readUInt32BE(16); const h = data.readUInt32BE(20);
    const width = 600; const height = Math.round((h / w) * width);
    children.push(new Paragraph({ alignment: AlignmentType.CENTER,
      children: [new ImageRun({ type: 'png', data, transformation: { width, height } })] }));
    children.push(new Paragraph({ alignment: AlignmentType.CENTER,
      children: runs(image[1], { italics: true, size: 18 }) }));
    continue;
  }
  if (line.startsWith('# ')) {
    children.push(new Paragraph({ heading: HeadingLevel.TITLE, children: runs(line.slice(2)) }));
  } else if (line.startsWith('## ')) {
    children.push(new Paragraph({ heading: HeadingLevel.HEADING_1, children: runs(line.slice(3)) }));
  } else if (line.startsWith('### ')) {
    children.push(new Paragraph({ heading: HeadingLevel.HEADING_2, children: runs(line.slice(4)) }));
  } else if (line.startsWith('- ')) {
    children.push(new Paragraph({ numbering: { reference: 'bullets', level: 0 }, children: runs(line.slice(2)) }));
  } else if (/^\d+\. /.test(line)) {
    if (!inNumbered) { numberedInstance += 1; inNumbered = true; }
    children.push(new Paragraph({ numbering: { reference: 'numbers', level: 0, instance: numberedInstance },
      children: runs(line.replace(/^\d+\. /, '')) }));
  } else if (/^ {3,}/.test(line)) {
    children.push(new Paragraph({ indent: { left: 720 }, children: runs(line.trim(), { italics: true }) }));
  } else {
    children.push(new Paragraph({ children: runs(line) }));
  }
}

const doc = new Document({
  styles: {
    default: { document: { run: { font, size: 22 }, paragraph: { spacing: { after: 120, line: 300, lineRule: 'auto' } } } },
    paragraphStyles: [
      { id: 'Title', name: 'Title', basedOn: 'Normal', run: { font, size: 40, bold: true, color: '1F3864' },
        paragraph: { spacing: { before: 0, after: 240 }, keepNext: true } },
      { id: 'Heading1', name: 'Heading 1', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font, size: 30, bold: true, color: '1F3864' }, paragraph: { spacing: { before: 320, after: 120 }, keepNext: true, outlineLevel: 0 } },
      { id: 'Heading2', name: 'Heading 2', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font, size: 25, bold: true, color: '2E5597' }, paragraph: { spacing: { before: 220, after: 100 }, keepNext: true, outlineLevel: 1 } },
    ],
  },
  numbering: { config: [
    { reference: 'bullets', levels: [{ level: 0, format: LevelFormat.BULLET, text: '•', alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
    { reference: 'numbers', levels: [{ level: 0, format: LevelFormat.DECIMAL, text: '%1.', alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
  ] },
  sections: [{ properties: { page: { size: { width: 12240, height: 15840 },
    margin: { top: 1440, right: 1440, bottom: 1440, left: 1440 } } }, children }],
});
Packer.toBuffer(doc).then((buffer) => fs.writeFileSync(output, buffer));
