"""Build a Word report from the Markdown sources in this folder.

Usage: python build_docx.py part1_security_design.md [more.md ...] -o Part1_Security_Design.docx

The Markdown file stays the source of truth; the .docx is regenerated from it.
Supported Markdown: # / ## / ### headings, paragraphs, **bold**, *italic*,
`code`, - bullets, 1. numbered items (two indent levels), tables, ``` code blocks
--- rules and ![caption](image.png) pictures (path relative to the .md file). Styling follows assignment/build_print_docx.py.
"""
import argparse
import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

# Settings (change here, not in the code below)
HEADER_TEXT = "CS3002 Information Security  |  ExamVault: Secure Document Management System"
BODY_FONT, CODE_FONT = "Calibri", "Consolas"
BODY_PT, TABLE_PT, CODE_PT = 11, 9, 7.5
MARGIN_IN = 0.7
PAGE_BREAK_BEFORE_H2 = True   # start each numbered section (## N.) on a new page
HEADER_FILL = "E6E6E6"        # table header shading (neutral light gray; black/white only)
TEXT_WIDTH_IN = 8.5 - 2 * MARGIN_IN
IMAGE_MAX_WIDTH_IN = 6.2
CHAR_IN, CELL_PAD_IN = 0.075, 0.18  # approx. width of one 9 pt character; cell padding

INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)")


def add_inline(par, text, size=None, bold=False):
    """Add text with **bold**, *italic* and `code` spans to a paragraph."""
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**"):
            add_inline(par, part[2:-2], size=size, bold=True)
            continue
        if part.startswith("`"):
            run = par.add_run(part[1:-1]); run.font.name = CODE_FONT
            run.font.size = Pt((size or BODY_PT) - 1)
        elif part.startswith("*"):
            run = par.add_run(part[1:-1]); run.italic = True
        else:
            run = par.add_run(part)
        if bold:
            run.bold = True
        if size and not part.startswith("`"):
            run.font.size = Pt(size)


def shade(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def repeat_header(row):
    tr_pr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader"); el.set(qn("w:val"), "true")
    tr_pr.append(el)


def split_row(line):
    cells = re.split(r"(?<!\\)\|", line.strip().strip("|"))
    return [c.strip().replace("\\|", "|") for c in cells]


def add_table(doc, rows):
    header, body = rows[0], rows[2:]          # rows[1] is the |---| separator
    ncols = len(header)
    body = [r + [""] * (ncols - len(r)) for r in body]
    # Column widths proportional to content length, with a floor so short columns stay readable.
    # Each column first gets room for its longest word (so nothing breaks mid-word),
    # then the remaining width is shared in proportion to how much text the column holds.
    rows_all = [header] + body
    def longest_word(i):
        return max(len(w) for r in rows_all for w in (r[i].replace("`", "").replace("*", "") or "x").split())
    floor = [longest_word(i) * CHAR_IN + CELL_PAD_IN for i in range(ncols)]
    weights = [min(60, max(len(r[i]) for r in rows_all)) for i in range(ncols)]
    spare = max(0.0, TEXT_WIDTH_IN - sum(floor))
    inches = [f + spare * w / sum(weights) for f, w in zip(floor, weights)]
    scale = TEXT_WIDTH_IN / sum(inches)
    widths = [Inches(x * scale) for x in inches]
    table = doc.add_table(rows=1 + len(body), cols=ncols)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    for r_idx, row in enumerate([header] + body):
        for c_idx, text in enumerate(row):
            cell = table.cell(r_idx, c_idx)
            cell.width = widths[c_idx]
            par = cell.paragraphs[0]
            par.paragraph_format.space_after = Pt(0)
            if text in (":-:", ""):
                text = ""
            if text in ("✔", "✘"):
                par.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_inline(par, text, size=TABLE_PT, bold=(r_idx == 0))
            if r_idx == 0:
                shade(cell, HEADER_FILL)
                par.paragraph_format.keep_with_next = True
    repeat_header(table.rows[0])
    for row in table.rows:  # keep each row on one page
        el = OxmlElement("w:cantSplit"); el.set(qn("w:val"), "true")
        row._tr.get_or_add_trPr().append(el)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def add_code(doc, lines):
    for i, line in enumerate(lines):
        par = doc.add_paragraph(style="Source Code")
        run = par.add_run(line if line else " ")
        if i < len(lines) - 1:
            par.paragraph_format.keep_with_next = True
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def setup(doc):
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Inches(8.5), Inches(11)
    sec.top_margin = sec.bottom_margin = Inches(MARGIN_IN)
    sec.left_margin = sec.right_margin = Inches(MARGIN_IN)
    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = BODY_FONT, Pt(BODY_PT)
    normal.font.color.rgb = RGBColor(0, 0, 0)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.08
    for name, size in [("Title", 22), ("Heading 1", 18), ("Heading 2", 15), ("Heading 3", 12)]:
        st = doc.styles[name]
        st.font.name, st.font.size, st.font.bold = BODY_FONT, Pt(size), True
        st.font.color.rgb = RGBColor(0, 0, 0)  # headings in black only, no other colors
        st.paragraph_format.space_before = Pt(14 if name != "Title" else 0)
        st.paragraph_format.space_after = Pt(6)
        st.paragraph_format.keep_with_next = True
        if name == "Title":
            # Word's built-in Title style ships with a theme-colored bottom
            # border (usually a blue accent); force it to plain black since
            # only black/white/gray are acceptable in this document.
            p_pr = st.element.get_or_add_pPr()
            p_bdr = OxmlElement("w:pBdr")
            bottom = OxmlElement("w:bottom")
            bottom.set(qn("w:val"), "single")
            bottom.set(qn("w:sz"), "6")
            bottom.set(qn("w:space"), "4")
            bottom.set(qn("w:color"), "000000")
            p_bdr.append(bottom)
            p_pr.append(p_bdr)
    code = doc.styles.add_style("Source Code", 1)
    code.font.name, code.font.size = CODE_FONT, Pt(CODE_PT)
    code.paragraph_format.space_before = code.paragraph_format.space_after = Pt(0)
    code.paragraph_format.line_spacing = 1.0
    hp = sec.header.paragraphs[0]
    hp.text = HEADER_TEXT
    hp.runs[0].font.size = Pt(8)
    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    fp.add_run("Page ").font.size = Pt(8)
    field = OxmlElement("w:fldSimple"); field.set(qn("w:instr"), "PAGE")
    fp._p.append(field)


def add_image(doc, path: Path, caption: str):
    """![caption](path): picture at full text width (or narrower for small images), caption under it."""
    from docx.shared import Emu
    pic_par = doc.add_paragraph()
    pic_par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    pic_par.paragraph_format.keep_with_next = True
    run = pic_par.add_run()
    shape = run.add_picture(str(path))
    max_w = Inches(IMAGE_MAX_WIDTH_IN)
    if shape.width > max_w:
        shape.height = Emu(int(shape.height * max_w / shape.width))
        shape.width = max_w
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_inline(cap, caption, size=9)
    for r in cap.runs:
        r.italic = True


def convert(doc, md_text, base_dir=Path("."), book=False, cover=False):
    """book=True: one level deeper (# Part = Heading 1), so the table of contents shows the parts."""
    lines = md_text.splitlines()
    i, first_h2 = 0, True
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith("```"):
                j += 1
            add_code(doc, lines[i + 1:j])
            i = j + 1
            continue
        if stripped.startswith("|"):
            j = i
            while j < len(lines) and lines[j].strip().startswith("|"):
                j += 1
            add_table(doc, [split_row(l) for l in lines[i:j]])
            i = j
            continue
        if stripped == "[[PAGEBREAK]]":
            doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
            i += 1
            continue
        if stripped == "[[TOC]]":   # Word fills this in when fields are updated (see make_final_report.py)
            run = doc.add_paragraph().add_run()
            for tag, text in (("begin", None), (None, 'TOC \\o "1-2" \\h \\z \\u'), ("separate", None),
                              (None, None), ("end", None)):
                if tag:
                    el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), tag)
                elif text:
                    el = OxmlElement("w:instrText"); el.set(qn("xml:space"), "preserve"); el.text = text
                else:
                    el = OxmlElement("w:t"); el.text = "Right-click and choose Update Field to build the table of contents."
                run._r.append(el)
            i += 1
            continue
        if not stripped or stripped == "---":
            i += 1
            continue
        m = re.fullmatch(r"!\[(.*)\]\((.+)\)", stripped)
        if m:
            add_image(doc, base_dir / m.group(2), m.group(1))
            i += 1
            continue
        m = re.match(r"^(#{1,3}) (.*)", stripped)
        if m:
            level, text = len(m.group(1)), m.group(2)
            if level == 1 and (cover or not book):
                doc.add_paragraph(text, style="Title")
            elif cover:   # headings on the cover page stay out of the table of contents
                add_inline(doc.add_paragraph(), f"**{text}**")
            else:
                if level == 2 and PAGE_BREAK_BEFORE_H2 and not first_h2:
                    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
                if level == 2:
                    first_h2 = False
                add_inline(doc.add_paragraph(style=f"Heading {level if book else level - 1}"), text)
            i += 1
            continue
        m = re.match(r"^(\s*)(- |\d+\. )(.*)", line)
        if m:
            indent = 1 if len(m.group(1)) >= 2 else 0
            if m.group(2) == "- ":
                par = doc.add_paragraph(style="List Bullet 2" if indent else "List Bullet")
                add_inline(par, m.group(3))
            else:
                # Literal numbers: Word's List Number style would continue counting across lists.
                par = doc.add_paragraph()
                par.paragraph_format.left_indent = Inches(0.3 * (indent + 1))
                par.paragraph_format.first_line_indent = Inches(-0.3)
                add_inline(par, m.group(2) + m.group(3))
            par.paragraph_format.space_after = Pt(3)
            i += 1
            continue
        # Paragraph: join following plain lines.
        text = stripped
        while i + 1 < len(lines) and lines[i + 1].strip() and not re.match(
                r"^\s*(#|\||```|- |\d+\. |---)", lines[i + 1]):
            i += 1
            text += " " + lines[i].strip()
        par = doc.add_paragraph()
        add_inline(par, text)
        # Lead-in lines ("...:") and bold-only labels stay on the page of what follows them.
        is_label = re.fullmatch(r"\*\*[^*]+\*\*(\s*\([^)]*\))?", text) is not None
        if text.endswith(":") or text.endswith(":**") or is_label:
            par.paragraph_format.keep_with_next = True
        i += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sources", nargs="+", type=Path)
    ap.add_argument("-o", "--output", type=Path, required=True)
    ap.add_argument("--book", action="store_true", help="combined report: first file is the cover, parts become Heading 1")
    args = ap.parse_args()
    doc = Document()
    setup(doc)
    for n, src in enumerate(args.sources):
        if n:
            doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
        convert(doc, src.read_text(encoding="utf-8"), base_dir=src.resolve().parent,
                book=args.book, cover=args.book and n == 0)
    doc.save(args.output)
    print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
