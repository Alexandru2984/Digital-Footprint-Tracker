#!/usr/bin/env python3
"""
generate_report.py — reads scan JSON from stdin, writes PDF bytes to stdout.
Usage: python3 generate_report.py < scan.json > report.pdf
"""
import os, sys, json
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from datetime import datetime, timezone


def compute_risk(results: list) -> tuple:
    """Returns (score 0-100, level str, colour RGB tuple)."""
    if not results:
        return (0, 'Low', (100, 160, 100))
    total = 0.0
    for r in results:
        t = (r.get('type') or '').lower()
        if any(k in t for k in ('breach', 'credential', 'leak', 'password')):
            w = 3.0
        elif any(k in t for k in ('email', 'phone', 'location')):
            w = 2.0
        else:
            w = 1.0
        total += r.get('confidenceScore', 0) * w
    score = int(min(100, round(total / 20.0 * 100)))
    if score < 25:
        return (score, 'Low',      (100, 160, 100))
    elif score < 50:
        return (score, 'Medium',   (200, 160,  50))
    elif score < 75:
        return (score, 'High',     (210, 100,  30))
    else:
        return (score, 'Critical', (200,  40,  40))


def report_risk(data: dict, results: list) -> tuple:
    """The application's own score, so the PDF agrees with the page and the
    other reports; the local estimate only for a document without one."""
    score, level, colour = compute_risk(results)
    if isinstance(data.get('riskScore'), int) and not isinstance(data.get('riskScore'), bool) and data.get('riskLevel'):
        score, level = data['riskScore'], str(data['riskLevel'])
        colour = {'Low': (100, 160, 100), 'Medium': (200, 160, 50),
                  'High': (210, 100, 30), 'Critical': (200, 40, 40)}.get(level, colour)
    return score, level, colour


# Names, bios and handles are not Latin-1 ("Ștefan", an emoji in a bio): the
# PDF core fonts refused them and the whole export failed. A Unicode TrueType
# font is used when the host has one; otherwise text is reduced to Latin-1.
UNICODE_FONT = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'
UNICODE_FONT_BOLD = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'


class Report(FPDF):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.unicode = os.path.exists(UNICODE_FONT) and os.path.exists(UNICODE_FONT_BOLD)
        if self.unicode:
            self.add_font('Body', '', UNICODE_FONT)
            self.add_font('Body', 'B', UNICODE_FONT_BOLD)
            self.add_font('Body', 'I', UNICODE_FONT)

    def set_font(self, family=None, style='', size=0):
        super().set_font('Body' if self.unicode else 'Helvetica', style, size)

    def normalize_text(self, text):
        if self.unicode:
            # Glyphs DejaVu lacks (emoji) would print as boxes; drop them.
            text = ''.join(ch for ch in text if ord(ch) < 0x1F000)
        else:
            # The core fonts' encoding: what it lacks becomes "?" rather
            # than failing the export.
            encoding = self.core_fonts_encoding or 'latin-1'
            text = text.encode(encoding, 'replace').decode(encoding)
        return super().normalize_text(text)


def make_report(data: dict) -> bytes:
    scan_id = str(data.get('scanID', ''))
    target = data.get('input', 'UNKNOWN')
    status = data.get('status', 'unknown')
    results = data.get('results', [])
    completed_ts = data.get('completedAt')
    unavailable = [str(s) for s in (data.get('unavailableSources') or []) if s]

    completed_str = ''
    if completed_ts:
        completed_str = datetime.fromtimestamp(completed_ts, tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')

    high = [r for r in results if r.get('confidenceScore', 0) >= 0.8]
    med  = [r for r in results if 0.5 <= r.get('confidenceScore', 0) < 0.8]
    low  = [r for r in results if r.get('confidenceScore', 0) < 0.5]

    risk_score, risk_level, risk_colour = report_risk(data, results)
    factors = [f for f in (data.get('riskFactors') or []) if isinstance(f, dict)]
    dossier = data.get('dossier') if isinstance(data.get('dossier'), dict) else {}

    pdf = Report(orientation='L', unit='mm', format='A4')
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Title
    pdf.set_font('Helvetica', 'B', 18)
    pdf.set_text_color(20, 20, 20)
    pdf.cell(0, 10, 'OSINT Report  -  Digital Footprint Tracker', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(80, 120, 200)
    pdf.set_line_width(0.5)
    pdf.line(10, pdf.get_y(), 287, pdf.get_y())
    pdf.ln(4)

    # Risk Score banner (right-aligned block)
    banner_x = 210
    pdf.set_xy(banner_x, 14)
    pdf.set_fill_color(*risk_colour)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font('Helvetica', 'B', 10)
    pdf.cell(70, 7, f'Risk Score: {risk_score}/100  [{risk_level}]', border=0, fill=True, align='C', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(20, 20, 20)
    pdf.set_xy(10, pdf.get_y())

    # Meta
    pdf.set_font('Helvetica', '', 9)
    pdf.set_text_color(60, 60, 60)
    meta_rows = [
        ('Target', target),
        ('Scan ID', scan_id),
        ('Generated', datetime.now(tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')),
        ('Status', status.upper()),
    ]
    if completed_str:
        meta_rows.insert(3, ('Completed', completed_str))
    for label, value in meta_rows:
        pdf.set_font('Helvetica', 'B', 9)
        pdf.cell(35, 5, label + ':')
        pdf.set_font('Helvetica', '', 9)
        pdf.cell(0, 5, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    if factors:
        pdf.set_font('Helvetica', '', 9)
        made_of = ' · '.join(f"{f.get('label', '')} {f.get('points', 0)} ({f.get('findings', 0)})" for f in factors)
        pdf.multi_cell(0, 5, 'Risk made of: ' + made_of, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

    # At a glance: who, which accounts are theirs, what leaked.
    if dossier.get('headline'):
        pdf.set_font('Helvetica', 'B', 12)
        pdf.set_text_color(20, 20, 20)
        pdf.cell(0, 7, 'At a glance', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font('Helvetica', 'B', 10)
        pdf.multi_cell(0, 5, str(dossier['headline']), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_text_color(60, 60, 60)

        def line(label, value):
            if not value:
                return
            pdf.set_font('Helvetica', 'B', 9)
            pdf.cell(55, 5, label + ':')
            pdf.set_font('Helvetica', '', 9)
            pdf.multi_cell(0, 5, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        def entries(items):
            return ', '.join(f"{e.get('label', '')} ({e.get('score', 0)}%)" for e in (items or [])[:25] if isinstance(e, dict))

        line('Confirmed accounts (80%+)', entries(dossier.get('confirmed')))
        line('Probable accounts (50-79%)', entries(dossier.get('probable')))
        if dossier.get('unconfirmedCount'):
            line('Unconfirmed', f"{dossier['unconfirmedCount']} more found by name alone")
        line('Sites and domains', entries(dossier.get('sites')))
        for key, label in (('emails', 'Emails'), ('phones', 'Phones'), ('locations', 'Locations'),
                           ('organizations', 'Organisations')):
            line(label, ', '.join(str(v) for v in (dossier.get(key) or [])[:20]))
        if dossier.get('breachCount'):
            leak = f"{dossier['breachCount']} breach(es)"
            if dossier.get('latestBreach'):
                leak += f", latest {dossier['latestBreach']}"
            if dossier.get('sensitiveData'):
                leak += '; leaked: ' + ', '.join(str(v) for v in dossier['sensitiveData'][:10])
            line('Exposure', leak)
        pdf.ln(4)

    # Summary
    pdf.set_font('Helvetica', 'B', 12)
    pdf.set_text_color(20, 20, 20)
    pdf.cell(0, 7, 'Summary', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font('Helvetica', '', 9)
    pdf.set_text_color(60, 60, 60)
    for label in [
        f'Total findings: {len(results)}',
        f'High confidence (>=80%): {len(high)}',
        f'Medium confidence (50-79%): {len(med)}',
        f'Low confidence (<50%): {len(low)}',
    ]:
        pdf.cell(70, 5, label)
    pdf.ln()
    pdf.ln(4)

    # Sources the scan skipped because they were failing: without this a
    # skipped source reads as "checked, nothing found". Core fonts are
    # Latin-1, so the text is kept to it.
    if unavailable:
        names = ', '.join(unavailable)
        note = (f'Not checked - source temporarily unavailable: {names}. '
                'No result from these sources does not mean there is nothing there.')
        pdf.set_font('Helvetica', 'B', 9)
        pdf.set_text_color(150, 80, 0)
        pdf.multi_cell(0, 5, note, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_text_color(60, 60, 60)
        pdf.ln(3)

    # What to fix, most urgent first, with the record or configuration to
    # copy. Built by the server (Remediation); rendered here as text only.
    fixes = [f for f in (data.get('fixes') or []) if isinstance(f, dict)][:40]
    if fixes:
        pdf.set_font('Helvetica', 'B', 12)
        pdf.set_text_color(20, 20, 20)
        pdf.cell(0, 7, f'What to fix ({len(fixes)})', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)
        colours = {'critical': (170, 20, 20), 'high': (190, 80, 0), 'medium': (140, 110, 0), 'low': (80, 80, 80)}
        for index, fix in enumerate(fixes, 1):
            priority = str(fix.get('priority', '')).lower()
            pdf.set_font('Helvetica', 'B', 9)
            pdf.set_text_color(*colours.get(priority, (60, 60, 60)))
            pdf.multi_cell(0, 5, f"{index}. [{priority.upper()}] {fix.get('title', '')}",
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font('Helvetica', '', 8)
            pdf.set_text_color(60, 60, 60)
            pdf.multi_cell(0, 4.5, str(fix.get('why', '')), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            for step in (fix.get('steps') or [])[:6]:
                pdf.multi_cell(0, 4.5, '- ' + str(step), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            snippet = fix.get('snippet')
            if snippet:
                pdf.set_fill_color(244, 246, 250)
                pdf.set_font('Helvetica', '', 7)
                pdf.multi_cell(0, 4, str(snippet)[:1200], fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2)
        pdf.ln(2)

    if not results:
        pdf.set_font('Helvetica', 'I', 10)
        pdf.cell(0, 8, 'No findings recorded for this scan.', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        # Results table
        pdf.set_font('Helvetica', 'B', 12)
        pdf.set_text_color(20, 20, 20)
        pdf.cell(0, 7, f'Findings ({len(results)} total, sorted by confidence)', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

        # A4 landscape = 297mm, margins 10+10 = 277mm
        col_w = [55, 40, 22, 160]
        hdrs  = ['Source', 'Type', 'Confidence', 'Details']

        pdf.set_fill_color(30, 50, 100)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font('Helvetica', 'B', 8)
        for w, h in zip(col_w, hdrs):
            pdf.cell(w, 7, h, border=1, fill=True, align='C')
        pdf.ln()

        sorted_results = sorted(results, key=lambda x: x.get('confidenceScore', 0), reverse=True)
        pdf.set_font('Helvetica', '', 7)

        for i, r in enumerate(sorted_results):
            if i % 2 == 0:
                pdf.set_fill_color(240, 244, 255)
            else:
                pdf.set_fill_color(255, 255, 255)
            pdf.set_text_color(20, 20, 20)

            conf     = r.get('confidenceScore', 0)
            conf_pct = f'{conf * 100:.0f}%'
            source   = (r.get('source') or '')[:52]
            rtype    = (r.get('type')   or '')[:38]
            raw      = (r.get('rawData') or '').replace('\n', ' ').replace('\r', '')[:155]

            row_h = 6
            pdf.cell(col_w[0], row_h, source, border=1, fill=True)
            pdf.cell(col_w[1], row_h, rtype,  border=1, fill=True)

            if conf >= 0.8:
                pdf.set_text_color(180, 30, 30)
            elif conf >= 0.5:
                pdf.set_text_color(180, 100, 0)
            else:
                pdf.set_text_color(100, 100, 100)
            pdf.cell(col_w[2], row_h, conf_pct, border=1, fill=True, align='C')
            pdf.set_text_color(20, 20, 20)
            pdf.cell(col_w[3], row_h, raw, border=1, fill=True)
            pdf.ln()

    # Footer
    pdf.ln(5)
    pdf.set_font('Helvetica', 'I', 7)
    pdf.set_text_color(150, 150, 150)
    pdf.cell(0, 4, 'Digital Footprint Tracker  -  swift.micutu.com  -  Authorised use only.', align='C', new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    return bytes(pdf.output())


MAX_STDIN_BYTES = 32 * 1024 * 1024


if __name__ == '__main__':
    raw_input = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if len(raw_input) > MAX_STDIN_BYTES:
        raise SystemExit('Report input exceeds 32 MB ceiling.')
    data = json.loads(raw_input)
    sys.stdout.buffer.write(make_report(data))
