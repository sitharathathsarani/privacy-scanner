import io, os
from datetime import date
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

BRAND = os.getenv("BRAND", "Ciphraix")
HEX = {"fail": "#c0392b", "warn": "#d68910", "pass": "#1e8449", "info": "#7f8c8d"}
ORDER = {"fail": 0, "warn": 1, "info": 2, "pass": 3}
SEV = {"high": 0, "medium": 1, "low": 2}


def build_pdf(meta, findings):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm,
                            title="Privacy Compliance Scan")
    ss = getSampleStyleSheet()
    body, small = ss["BodyText"], ss["BodyText"].clone("small", fontSize=8, leading=10)
    e = lambda v: escape(str(v))

    s = [Paragraph(f"{e(BRAND)} Privacy Compliance Scan", ss["Title"]),
         Paragraph(f"Target: {e(meta.get('target', ''))} | Date: {date.today()}", body),
         Paragraph(f"Compliance-signal score: {e(meta.get('score', 0))}/100", ss["Heading2"])]
    n = {k: sum(f.get("status") == k for f in findings) for k in HEX}
    s.append(Paragraph(f"Failed: {n['fail']} | Warnings: {n['warn']} | Passed: {n['pass']}", body))
    s.append(Paragraph(f"Trackers detected: {e(', '.join(meta.get('trackers', [])) or 'none')}", body))
    s.append(Paragraph(f"Privacy policy: {e(meta.get('policy_url') or 'not found')}", body))
    s.append(Spacer(1, 6 * mm))

    for cat in sorted({f.get("category", "") for f in findings}):
        s.append(Paragraph(e(cat), ss["Heading3"]))
        rows = sorted((f for f in findings if f.get("category") == cat),
                      key=lambda f: (ORDER.get(f["status"], 9), SEV.get(f["severity"], 9)))
        data = []
        for f in rows:
            st = f["status"]
            text = f"<b>{e(f['title'])}</b><br/>{e(f.get('ref', ''))}"
            if f.get("detail") and st != "pass":
                text += f"<br/>{e(f['detail'])}"
            data.append([Paragraph(f"<font color='{HEX.get(st, '#000')}'><b>{st.upper()}</b></font>", small),
                         Paragraph(e(f["severity"]), small), Paragraph(text, small)])
        t = Table(data, colWidths=[16 * mm, 18 * mm, 146 * mm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.lightgrey)]))
        s += [t, Spacer(1, 4 * mm)]

    s.append(Paragraph("This automated scan uses static keyword heuristics against GDPR and Sri Lanka "
                       "PDPA (Act No. 9 of 2022) disclosure expectations. It is not legal advice and "
                       "does not execute JavaScript; findings should be verified by a qualified reviewer.",
                       small))
    doc.build(s)
    return buf.getvalue()
