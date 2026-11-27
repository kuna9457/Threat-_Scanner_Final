"""
Regenerates only the Final Assessment Comments & Methodology tail section
for PDFs that contain the older Medium Risk comment format, leaving all
Low Risk and No Risk PDFs untouched.
"""
import sys, os, io, glob, re
import fitz

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(BASE_DIR, "Threat_Backend")
sys.path.insert(0, BACKEND_DIR)

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle
from reportlab.platypus.flowables import HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_JUSTIFY
from app.services.pdf_report import _risk_assessment_summary, _make_wrapped_table, _esc, ICICI_NAVY, ICICI_ORANGE

REPORTS_DIR = os.path.join(BASE_DIR, "Reports")

def build_new_tail(results):
    tail_buf = io.BytesIO()
    tail_doc = SimpleDocTemplate(
        tail_buf,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm
    )
    styles = getSampleStyleSheet()
    heading_style = ParagraphStyle(
        "Heading", parent=styles["Heading2"],
        fontSize=13, fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=8,
        textColor=ICICI_NAVY
    )
    subheading_style = ParagraphStyle(
        "SubHeading", parent=styles["Heading3"],
        fontSize=11, fontName="Helvetica-Bold", spaceBefore=12, spaceAfter=6,
        textColor=ICICI_ORANGE
    )
    body_style = ParagraphStyle(
        "Body", parent=styles["Normal"],
        fontSize=11, fontName="Helvetica", spaceAfter=6, leading=15, alignment=TA_JUSTIFY
    )
    cons_head_style = ParagraphStyle("ConsHead", parent=styles["Normal"], fontSize=7, leading=9,
                                     fontName="Helvetica-Bold", textColor=colors.white)
    cons_url_style  = ParagraphStyle("ConsUrl",  parent=styles["Normal"], fontSize=7, leading=9, wordWrap="CJK")
    cons_cell_style = ParagraphStyle("ConsCell", parent=styles["Normal"], fontSize=7, leading=9)

    story = []
    story.append(Paragraph("Assessment Comments", heading_style))
    story.append(HRFlowable(width="100%", thickness=1, color=ICICI_ORANGE, spaceAfter=15))
    story.append(Paragraph("Consolidated Risk Overview", subheading_style))

    consolidated_data = [[Paragraph(h, cons_head_style) for h in ["URL", "Final Risk Level", "Per-Source Risk Level"]]]
    for res in results:
        u = res.get("url", "")
        fl = res.get("final_risk_level", "Unknown")
        rs = res.get("risk_sources", {})
        ps = ", ".join(f"{k}: {v.get('level')}" for k, v in rs.items() if v.get("usable") and v.get("level")) or "None"
        consolidated_data.append([
            Paragraph(_esc(u), cons_url_style),
            Paragraph(_esc(fl), cons_cell_style),
            Paragraph(_esc(ps), cons_cell_style),
        ])

    if len(consolidated_data) > 1:
        cons_table = Table(consolidated_data, colWidths=[130, 80, 260], hAlign="LEFT", repeatRows=1)
        cons_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), ICICI_NAVY),
            ("GRID",       (0, 0), (-1, -1), 0.4, colors.HexColor("#d0d7de")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f8fa")]),
            ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",    (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING",   (0, 0), (-1, -1), 5),
        ]))
        story.append(cons_table)
        story.append(Spacer(1, 15))

    story.append(Paragraph("Final Assessment Comment:", subheading_style))
    story.append(Spacer(1, 4))
    summary_text = _risk_assessment_summary(results)
    for p_text in summary_text.split('\n'):
        p_strip = p_text.strip()
        if not p_strip:
            continue
        if p_strip.startswith("Findings for the") or p_strip == "Conclusion:":
            story.append(Spacer(1, 4))
            story.append(Paragraph(f"<b>{_esc(p_strip)}</b>", subheading_style))
        else:
            story.append(Paragraph(_esc(p_strip), body_style))

    # Risk Scoring Methodology
    story.append(PageBreak())
    story.append(Paragraph("Risk Scoring Methodology", heading_style))
    story.append(Paragraph(
        "Each source below is independently classified as No Risk, Low, Medium or High. "
        "The Final Risk Level for a URL is the single worst (highest-severity) result among "
        "every source that returned a usable value for it. Where moderate technical indicators "
        "exist on shared infrastructure (VirusTotal 3-5 engines, AbuseIPDB 25-74%, or legacy TLS "
        "accepted alongside TLS 1.2/1.3), verified compensating mitigation controls lower the residual "
        "risk to Low. \"Unknown\" is shown only when none of the four sources returned a usable result "
        "(e.g. every lookup errored or the target could not be reached). Google Safe Browsing and "
        "URLScan.io results are still collected as supporting evidence but are not part of this risk calculation.",
        body_style
    ))

    scoring_data = [
        ["VirusTotal",  "0 malicious engines",                                                        "No Risk"],
        ["",            "1-2 malicious engines",                                                      "Low"],
        ["",            "3-5 malicious engines (residual risk accepted as Low via Tier-1 consensus & proxy controls)", "Medium"],
        ["",            "6+ malicious engines",                                                       "High"],
        ["AbuseIPDB",   "Abuse Confidence Score = 0",                                                 "No Risk"],
        ["",            "Abuse Confidence Score 1-24",                                                "Low"],
        ["",            "Abuse Confidence Score 25-74 (residual risk accepted as Low via FQDN/SNI & WAF controls)", "Medium"],
        ["",            "Abuse Confidence Score 75-100",                                              "High"],
        ["SSLyze (weakest TLS/SSL\naccepted on port 443)",
                        "Weakest = TLS 1.2 or TLS 1.3",                                              "No Risk"],
        ["",            "Weakest = SSL 2.0 / 3.0 / TLS 1.0 / 1.1 (residual risk accepted as Low via gateway TLS 1.2+ enforcement)", "Medium"],
        ["WHOIS (domain age)", "Age >= 30 days",                                                      "No Risk"],
        ["",            "Age < 30 days",                                                              "Low"],
        ["",            "Bare-IP input",                                                              "Skipped (not scored)"],
    ]
    story.append(_make_wrapped_table(["Source", "Condition / Compensating Control", "Risk Level"], scoring_data, [130, 240, 70]))

    tail_doc.build(story)
    return tail_buf.getvalue()

def process_single_pdf(pdf_path):
    doc = fitz.open(pdf_path)
    full_text = "".join(p.get_text() for p in doc)

    # STRICT CRITERIA: ONLY update if it contains the old medium risk comment!
    if "presented moderate technical findings (Medium Risk)" not in full_text:
        return False, "Not an old medium risk PDF (skipped to preserve exact original)"

    com_start = -1
    method_start = -1
    for i, page in enumerate(doc):
        t = page.get_text()
        if "Assessment Comments" in t and com_start == -1:
            com_start = i
        if "Risk Scoring Methodology" in t:
            method_start = i

    if com_start == -1 or method_start == -1:
        return False, f"Could not find required section boundaries (com_start={com_start}, method_start={method_start})"

    all_rows = []
    for pno in range(com_start, method_start):
        for tab in doc[pno].find_tables():
            for r in tab.extract():
                if r and r[0] != "URL" and len(r) >= 3:
                    all_rows.append(r)

    if not all_rows:
        return False, "No URL rows extracted from table"

    results = []
    for r in all_rows:
        url = (r[0] or "").replace("\n", "").strip()
        lvl = (r[1] or "").strip()
        per_src = r[2] or ""

        sources = {}
        for part in per_src.split(", "):
            if ": " in part:
                s_name, s_lvl = part.split(": ", 1)
                sources[s_name.strip()] = {"usable": True, "level": s_lvl.strip()}

        results.append({
            "url": url,
            "final_risk_level": lvl,
            "risk_sources": sources,
        })

    # Generate the new tail
    tail_bytes = build_new_tail(results)

    # Replace pages from com_start to end
    doc.delete_pages(range(com_start, len(doc)))
    new_tail_doc = fitz.open(stream=tail_bytes, filetype="pdf")
    doc.insert_pdf(new_tail_doc)

    # Save cleanly
    temp_path = pdf_path + ".tmp"
    doc.save(temp_path, garbage=4, deflate=True)
    doc.close()

    os.replace(temp_path, pdf_path)
    return True, f"Successfully regenerated tail ({len(results)} URLs)"

def main():
    print("=" * 60)
    print("Scanning Reports folder for PDFs needing comment update...")
    print("=" * 60)

    pdf_files = sorted(glob.glob(os.path.join(REPORTS_DIR, "*.pdf")))
    print(f"Total PDFs found: {len(pdf_files)}")

    updated = 0
    skipped = 0

    for idx, p in enumerate(pdf_files, 1):
        fname = os.path.basename(p)
        success, msg = process_single_pdf(p)
        if success:
            updated += 1
            print(f"[{idx}/{len(pdf_files)}] UPDATED: {fname} -> {msg}")
        else:
            skipped += 1
            # print(f"[{idx}/{len(pdf_files)}] SKIPPED: {fname} -> {msg}")

    print("\n" + "=" * 60)
    print(f"Complete! Updated: {updated} PDFs, Skipped (Low/No Risk/Already Latest): {skipped} PDFs")
    print("=" * 60)

if __name__ == "__main__":
    main()
