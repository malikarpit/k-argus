"""Build a local printable handbook from the Markdown token snapshot and figures."""
import html
import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate, Frame, Image, LongTable, PageBreak, PageTemplate,
    Paragraph, Preformatted, Spacer, TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parent.parent
BOOK = json.loads((ROOT / 'output/book-data.json').read_text())
DEST = ROOT / 'output/pdf/kargus-learning-handbook.pdf'
DEST.parent.mkdir(parents=True, exist_ok=True)
FONT_ROOT = Path('/System/Library/Fonts/Supplemental')
for name, filename in [('Guide', 'Arial.ttf'), ('Guide-Bold', 'Arial Bold.ttf'), ('Guide-Italic', 'Arial Italic.ttf')]:
    pdfmetrics.registerFont(TTFont(name, str(FONT_ROOT / filename)))
pdfmetrics.registerFontFamily('Guide', normal='Guide', bold='Guide-Bold', italic='Guide-Italic', boldItalic='Guide-Bold')
styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name='GuideBody', fontName='Guide', fontSize=10, leading=14.5, spaceAfter=7))
styles.add(ParagraphStyle(name='GuideH1', fontName='Guide-Bold', fontSize=22, leading=27, spaceAfter=16, keepWithNext=True))
styles.add(ParagraphStyle(name='GuideH2', fontName='Guide-Bold', fontSize=14, leading=18, spaceBefore=16, spaceAfter=8, keepWithNext=True))
styles.add(ParagraphStyle(name='GuideH3', fontName='Guide-Bold', fontSize=11, leading=15, spaceBefore=10, spaceAfter=6, keepWithNext=True))
styles.add(ParagraphStyle(name='GuideCell', fontName='Guide', fontSize=8.3, leading=11.5, spaceAfter=0))
styles.add(ParagraphStyle(name='GuideCaption', fontName='Guide-Italic', fontSize=8, leading=11, spaceAfter=12, textColor=colors.HexColor('#526a7c')))
styles.add(ParagraphStyle(name='GuideCode', fontName='Courier', fontSize=7.6, leading=10.5, spaceAfter=9, backColor=colors.HexColor('#f1f4f6'), borderPadding=7))
PAGE_W, PAGE_H = 210 * mm, 297 * mm
LEFT, RIGHT, TOP, BOTTOM = 19 * mm, 19 * mm, 20 * mm, 19 * mm
WIDTH = PAGE_W - LEFT - RIGHT
CHAPTER_IDS = {row['file']: row['id'] for row in BOOK}

def plain(text):
    value = html.unescape(text)
    for a, b in {'\u2014':' - ', '\u2013':'-', '\u2011':'-', '\u2019':"'", '\u2018':"'", '\u201c':'"', '\u201d':'"', '\u2192':' -> ', '\u2260':' != ', '\u2264':' <= ', '\u2265':' >= ', '\u2713':'[checked]', '\u2714':'[checked]', '\u2610':'[ ]', '\u2611':'[x]', '\u25b6':'>', '\u27e8':'<', '\u27e9':'>', '\u2294':'join'}.items():
        value = value.replace(a, b)
    return value

def inline(tokens, file):
    result = []
    for token in tokens or []:
        kind = token['type']
        children = token.get('tokens')
        if kind in ('strong', 'em', 'del'):
            tag = {'strong':'b', 'em':'i', 'del':'strike'}[kind]
            result.append(f'<{tag}>{inline(children, file)}</{tag}>')
        elif kind == 'codespan':
            result.append('<font name="Courier" size="8.4">' + escape(plain(token['text'])) + '</font>')
        elif kind == 'link':
            href = html.unescape(token['href'])
            label = inline(children, file) if children else escape(plain(token['text']))
            target = (ROOT / file).parent / href.split('#')[0]
            try:
                relative = str(target.resolve().relative_to(ROOT))
            except ValueError:
                relative = None
            if relative in CHAPTER_IDS:
                dest = '#' + CHAPTER_IDS[relative]
            elif href.startswith(('https://', 'http://')):
                dest = href
            else:
                dest = target.resolve().as_uri()
            result.append(f'<link href="{escape(dest, {chr(34): "&quot;"})}" color="#175d82">{label}</link>')
        elif kind == 'br':
            result.append('<br/>')
        elif kind == 'image':
            result.append(escape(plain(token.get('text', 'Diagram'))))
        elif kind == 'html':
            continue
        elif children:
            result.append(inline(children, file))
        else:
            result.append(escape(plain(token.get('text', token.get('raw', '')))))
    return ''.join(result)

def paragraph(text, style='GuideBody'):
    return Paragraph(text, styles[style])

def convert(tokens, file, top=False):
    output = []
    for token in tokens:
        kind = token['type']
        if kind == 'html' and 'learning-navigation:start' in token.get('raw', ''):
            break  # PDF contents and bookmarks replace repetitive page footers.
        if kind == 'paragraph' and token.get('raw', '').startswith('**Next:**'):
            continue
        if kind in ('space', 'html', 'def', 'checkbox'):
            continue
        if kind == 'heading':
            level = min(token['depth'], 3)
            p = paragraph(inline(token.get('tokens'), file), 'GuideH' + str(level))
            if token['depth'] == 1 and top:
                p.chapter_id = CHAPTER_IDS[file]
                p.chapter_title = plain(token['text'])
            output.append(p)
        elif kind in ('paragraph', 'text'):
            image_tokens = [t for t in token.get('tokens', []) if t['type'] == 'image']
            if image_tokens:
                for image in image_tokens:
                    source = (ROOT / file).parent / image['href']
                    figure = ROOT / 'output/figures' / (source.stem + '.png')
                    if not figure.is_file():
                        raise ValueError(f'Missing rendered figure: {source}')
                    with PILImage.open(figure) as pil:
                        width, height = pil.size
                    scale = min(WIDTH / width, 460 / height)
                    output += [Spacer(1, 7), Image(str(figure), width=width*scale, height=height*scale), Spacer(1, 5), paragraph(escape(plain(image['text'])), 'GuideCaption')]
            else:
                output.append(paragraph(inline(token.get('tokens'), file) or escape(plain(token.get('text', '')))))
        elif kind == 'table':
            cells = [[paragraph(inline(cell.get('tokens'), file), 'GuideCell') for cell in row] for row in [token['header'], *token['rows']]]
            table = LongTable(cells, colWidths=[WIDTH / len(cells[0])] * len(cells[0]), repeatRows=1, hAlign='LEFT')
            table.setStyle(TableStyle([
                ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#eaf0f4')),
                ('TEXTCOLOR',(0,0),(-1,-1),colors.HexColor('#21313e')),
                ('VALIGN',(0,0),(-1,-1),'TOP'),
                ('LINEBELOW',(0,0),(-1,-1),.35,colors.HexColor('#cdd9e1')),
                ('LEFTPADDING',(0,0),(-1,-1),6),('RIGHTPADDING',(0,0),(-1,-1),6),
                ('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),7),
            ]))
            output += [Spacer(1,5),table,Spacer(1,10)]
        elif kind == 'list':
            for i, item in enumerate(token['items']):
                prefix = str((token.get('start') or 1)+i)+'. ' if token.get('ordered') else '- '
                if item.get('task'):
                    prefix = '[x] ' if item.get('checked') else '[ ] '
                sub = convert(item.get('tokens', []), file)
                if sub and isinstance(sub[0], Paragraph):
                    sub[0] = paragraph(escape(prefix)+sub[0].text)
                output.extend(sub)
        elif kind == 'blockquote':
            output.extend(convert(token['tokens'], file))
        elif kind == 'code':
            if token.get('lang') == 'mermaid':
                output.append(paragraph('Optional editable Mermaid source is retained in the Markdown; the rendered visual and explanation appear in this chapter.', 'GuideCaption'))
            else:
                lines=[]
                for line in plain(token['text']).splitlines():
                    while len(line)>95:
                        cut=line.rfind(' ',0,95)
                        if cut<30: cut=95
                        lines.append(line[:cut]);line='  '+line[cut:].lstrip()
                    lines.append(line)
                output.append(Preformatted('\n'.join(lines),styles['GuideCode']))
        elif kind == 'hr':
            output.append(Spacer(1,10))
        else:
            raise ValueError(f'Unsupported Markdown block: {kind} in {file}')
    return output

def footer(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor('#cdd9e1'))
    canvas.line(LEFT, PAGE_H-13*mm, PAGE_W-RIGHT, PAGE_H-13*mm)
    canvas.setFont('Guide',8)
    canvas.setFillColor(colors.HexColor('#526a7c'))
    canvas.drawString(LEFT,PAGE_H-10*mm,'K-ARGUS | Local learning handbook | Proprietary & confidential')
    canvas.drawString(LEFT,10*mm,'Design and illustrative examples are distinct from executed acceptance evidence.')
    canvas.drawRightString(PAGE_W-RIGHT,10*mm,str(doc.page))
    canvas.restoreState()

class Handbook(BaseDocTemplate):
    def afterFlowable(self, flowable):
        if hasattr(flowable,'chapter_id'):
            self.canv.bookmarkPage(flowable.chapter_id)
            self.canv.addOutlineEntry(flowable.chapter_title,flowable.chapter_id,level=0)
            self.notify('TOCEntry',(0,flowable.chapter_title,self.page,flowable.chapter_id))

doc=Handbook(str(DEST),pagesize=(PAGE_W,PAGE_H),leftMargin=LEFT,rightMargin=RIGHT,topMargin=TOP,bottomMargin=BOTTOM,title='Understand K-ARGUS: a connected learning handbook',author='Local project documentation',pageCompression=1)
doc.addPageTemplates(PageTemplate(id='guide',frames=[Frame(LEFT,BOTTOM,WIDTH,PAGE_H-TOP-BOTTOM,id='main',leftPadding=0,rightPadding=0,topPadding=0,bottomPadding=0)],onPage=footer))
story=[Spacer(1,65),paragraph('Understand K-ARGUS','GuideH1'),paragraph('From first principles to explaining the whole project','GuideH2'),Spacer(1,20),paragraph('Local learning edition - 30 October 2026'),paragraph('Nineteen core chapters plus an optional eight-chapter advanced reference at the end, with worked procedures, comparison tables, diagrams, and explicit evidence limits.'),Spacer(1,15),paragraph('Start with the computer/security basics. Follow one event through evidence, analysis, permission, and target admission. Then explore mesh recovery, the research problems, operations, performance, and how to explain the project to somebody else.'),Spacer(1,15),paragraph('<b>Scope:</b> Intended architecture and explicitly illustrative examples. This handbook does not establish runtime acceptance, formal correctness, or release readiness.'),paragraph('The editable Markdown, local HTML handbook, and canonical source links remain the detailed navigation path. Generated artifacts are snapshots and must be rebuilt after edits.'),PageBreak(),paragraph('Contents','GuideH1')]
toc=TableOfContents()
toc.levelStyles=[ParagraphStyle(name='TOCGuide',fontName='Guide',fontSize=8.8,leading=12,leftIndent=0,firstLineIndent=0,spaceBefore=1.5)]
story += [toc,PageBreak()]
for i,row in enumerate(BOOK):
    if i: story.append(PageBreak())
    story.extend(convert(row['tokens'],row['file'],top=True))
doc.multiBuild(story)
print(f'PASS: printable handbook generated at {DEST}')
