"""
pdf_export.py — Portable, dependency-light PDF generation for audit reports.

Primary report rendering uses WeasyPrint (full HTML/CSS fidelity) when its native
libraries are available. This module is the cross-platform fallback: it renders a
clean, structured PDF straight from the report data with fpdf2 (pure Python, no
GTK/Cairo), so professional PDF export works on Windows and on Linux hosts that
lack the WeasyPrint system libraries.
"""

from __future__ import annotations


def _latin1(s) -> str:
    """fpdf2 core fonts are Latin-1; make any text safe for them."""
    return str('' if s is None else s).encode('latin-1', 'replace').decode('latin-1')


_SEV_RGB = {
    'critical': (200, 40, 40), 'high': (210, 110, 20), 'medium': (180, 150, 20),
    'low': (40, 110, 180), 'info': (90, 90, 90),
}


def report_to_pdf(title: str, report: dict, meta: str = '') -> bytes:
    """Render an audit report (findings + summary + score) to PDF bytes."""
    from fpdf import FPDF

    report = report or {}
    findings = report.get('findings', [])
    summary = report.get('summary', {})

    pdf = FPDF(format='A4')
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def mcell(h, txt, size=8, style='', rgb=(40, 40, 40)):
        # multi_cell leaves the cursor at the right edge by default; force the
        # next line back to the left margin so width never collapses to zero.
        pdf.set_font('Helvetica', style, size)
        pdf.set_text_color(*rgb)
        pdf.multi_cell(0, h, text=_latin1(txt), new_x='LMARGIN', new_y='NEXT')

    pdf.set_font('Helvetica', 'B', 18)
    pdf.set_text_color(20, 120, 70)
    pdf.cell(0, 10, text=_latin1(title), new_x='LMARGIN', new_y='NEXT')

    pdf.set_font('Helvetica', '', 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 6, text=_latin1('404x9-evil-kit  ·  ' + meta), new_x='LMARGIN', new_y='NEXT')

    pdf.set_font('Helvetica', 'B', 26)
    pdf.set_text_color(20, 120, 70)
    pdf.cell(0, 14, text=_latin1(str(report.get('score', '?')) + ' / 100'),
             new_x='LMARGIN', new_y='NEXT')

    pdf.set_font('Helvetica', '', 9)
    pdf.set_text_color(40, 40, 40)
    counts = '   '.join(f'{s}: {summary.get(s, 0)}'
                        for s in ('critical', 'high', 'medium', 'low', 'info'))
    pdf.cell(0, 6, text=_latin1(counts), new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    # Coverage: controls that could not be verified.
    not_eval = [c for c in report.get('coverage', []) if c.get('status') != 'evaluated']
    if not_eval:
        mcell(6, 'No verificado (permisos/licencia/datos):', size=10, style='B')
        for c in not_eval:
            mcell(4, '  - %s — %s' % (c.get('area'), c.get('reason')), rgb=(110, 110, 110))
        pdf.ln(2)

    if not findings:
        mcell(8, 'Sin hallazgos.', size=11, rgb=(90, 90, 90))
        return bytes(pdf.output())

    for f in findings:
        rgb = _SEV_RGB.get(f.get('severity', 'info'), (90, 90, 90))
        head = '[%s] %s' % (str(f.get('severity', '')).upper(), f.get('title', ''))
        if f.get('scope'):
            head = '(%s) %s' % (f.get('scope'), head)
        mcell(5, head, size=11, style='B', rgb=rgb)
        who = ', '.join(f.get('affected', f.get('hosts', [])) or []) or '-'
        mcell(4, 'Categoria: %s | Afectados: %s' % (f.get('category', ''), who), rgb=(60, 60, 60))
        if f.get('cis'):
            mcell(4, 'CIS: %s' % f['cis'], rgb=(60, 60, 60))
        if f.get('license'):
            mcell(4, 'Licencia: %s' % f['license'], rgb=(60, 60, 60))
        mcell(4, 'Remediacion: %s' % f.get('remediation', ''), rgb=(30, 30, 30))
        for fw in (f.get('frameworks') or []):
            mcell(4, '  ref: %s' % fw, rgb=(110, 110, 110))
        pdf.ln(2)

    return bytes(pdf.output())
