"""
report.py - PDF Report Generator for AI URL Safety Checker
============================================================
This module generates professional PDF reports containing the
full URL analysis results including features, scores, and
recommendations.

Uses the fpdf2 library for PDF generation.
"""

import os
from datetime import datetime


def generate_pdf_report(results, output_dir=None):
    """
    Generate a PDF report from URL analysis results.

    The report includes:
        - Header with logo/title
        - URL and analysis timestamp
        - Detected features table
        - Risk score and classification
        - Detailed reasons
        - Security recommendation

    Args:
        results (dict): Analysis results from analyzer.analyze_url().
        output_dir (str, optional): Directory to save the report.
                                     Defaults to a 'reports' folder in
                                     the project directory.

    Returns:
        str: The full file path to the generated PDF report.
    """
    from fpdf import FPDF

    # ── Set up output directory ──
    if output_dir is None:
        output_dir = os.path.join(os.path.dirname(__file__), "reports")
    os.makedirs(output_dir, exist_ok=True)

    # ── Generate filename with timestamp ──
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_domain = results["features"]["domain"].replace(".", "_") or "unknown"
    filename = f"url_report_{safe_domain}_{timestamp}.pdf"
    filepath = os.path.join(output_dir, filename)

    # ── Create PDF ──
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    # ── Color helpers ──
    def set_header_color():
        pdf.set_fill_color(15, 23, 42)        # dark navy
        pdf.set_text_color(0, 212, 255)        # cyan

    def set_body_color():
        pdf.set_text_color(30, 41, 59)         # dark slate

    def set_section_color():
        pdf.set_fill_color(30, 58, 95)         # medium blue
        pdf.set_text_color(226, 232, 240)       # light text

    def get_status_rgb(classification):
        """Return (r, g, b) for a classification."""
        colors = {
            "SAFE":       (16, 185, 129),   # green
            "SUSPICIOUS": (245, 158, 11),   # amber
            "MALICIOUS":  (239, 68, 68),    # red
        }
        return colors.get(classification, (148, 163, 184))

    # ══════════════════════════════════════════
    #  HEADER
    # ══════════════════════════════════════════
    set_header_color()
    pdf.rect(0, 0, 210, 40, 'F')
    pdf.set_font("Helvetica", "B", 22)
    pdf.set_xy(10, 8)
    pdf.cell(190, 12, "AI URL Safety Checker", ln=True, align="C")
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(148, 163, 184)
    pdf.cell(190, 8, "Security Analysis Report", ln=True, align="C")

    pdf.ln(15)

    # ══════════════════════════════════════════
    #  ANALYSIS SUMMARY
    # ══════════════════════════════════════════
    set_body_color()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(190, 10, "Analysis Summary", ln=True)
    pdf.set_draw_color(0, 212, 255)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)

    pdf.set_font("Helvetica", "", 10)

    # URL
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(40, 7, "URL:")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(59, 130, 246)
    url_text = results["url"]
    if len(url_text) > 80:
        url_text = url_text[:77] + "..."
    pdf.cell(150, 7, url_text, ln=True)

    set_body_color()

    # Analysis Date
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(40, 7, "Date & Time:")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(150, 7, results["analysis_time"], ln=True)

    # Domain
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(40, 7, "Domain:")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(150, 7, results["features"]["domain"], ln=True)

    pdf.ln(8)

    # ══════════════════════════════════════════
    #  PREDICTION & RISK SCORE
    # ══════════════════════════════════════════
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(190, 10, "Prediction & Risk Score", ln=True)
    pdf.set_draw_color(0, 212, 255)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)

    # Classification badge
    r, g, b = get_status_rgb(results["classification"])
    pdf.set_fill_color(r, g, b)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 16)
    badge_text = f"  {results['classification']}  "
    badge_w = pdf.get_string_width(badge_text) + 10
    pdf.cell(badge_w, 12, badge_text, fill=True, ln=False)
    pdf.ln(15)

    set_body_color()
    pdf.set_font("Helvetica", "", 10)

    # Score details
    info_lines = [
        ("Risk Score:",     f"{results['risk_score']} / 100"),
        ("Confidence:",     f"{results['confidence']}%"),
        ("ML Prediction:",  results["ml_prediction"]),
        ("ML Confidence:",  f"{results['ml_confidence']}%"),
    ]
    for label, value in info_lines:
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(45, 7, label)
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(145, 7, value, ln=True)

    pdf.ln(8)

    # ══════════════════════════════════════════
    #  DETECTED FEATURES
    # ══════════════════════════════════════════
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(190, 10, "Detected Features", ln=True)
    pdf.set_draw_color(0, 212, 255)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)

    features = results["features"]
    feature_rows = [
        ("HTTPS Enabled",       "Yes" if features["is_https"] else "No"),
        ("IP Address as Domain", "Yes" if features["has_ip_address"] else "No"),
        ("URL Length",          str(features["url_length"]) + " characters"),
        ("Number of Dots",     str(features["num_dots"])),
        ("Special Characters", str(features["num_special_chars"])),
        ("Subdomains",         str(features["num_subdomains"])),
        ("'@' Symbol",         "Present" if features["has_at_symbol"] else "Absent"),
        ("Non-standard Port",  "Yes" if features["has_port"] else "No"),
        ("Suspicious Keywords", ", ".join(features["suspicious_words"]) if features["suspicious_words"] else "None"),
    ]

    # Table header
    pdf.set_fill_color(30, 58, 95)
    pdf.set_text_color(226, 232, 240)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(80, 8, "  Feature", fill=True, border=1)
    pdf.cell(110, 8, "  Value", fill=True, border=1, ln=True)

    # Table rows
    set_body_color()
    pdf.set_font("Helvetica", "", 10)
    for i, (feature, value) in enumerate(feature_rows):
        if i % 2 == 0:
            pdf.set_fill_color(241, 245, 249)
        else:
            pdf.set_fill_color(255, 255, 255)
        pdf.cell(80, 7, f"  {feature}", fill=True, border=1)
        pdf.cell(110, 7, f"  {value}", fill=True, border=1, ln=True)

    pdf.ln(8)

    # ══════════════════════════════════════════
    #  RISK ANALYSIS REASONS
    # ══════════════════════════════════════════
    pdf.set_font("Helvetica", "B", 14)
    set_body_color()
    pdf.cell(190, 10, "Risk Analysis Details", ln=True)
    pdf.set_draw_color(0, 212, 255)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)

    pdf.set_font("Helvetica", "", 10)
    for reason in results["reasons"]:
        # Remove emoji characters for PDF compatibility
        clean_reason = reason.encode('ascii', 'ignore').decode('ascii').strip()
        if clean_reason.startswith(('-', '*')):
            clean_reason = clean_reason[1:].strip()
        if not clean_reason:
            clean_reason = reason.replace('⚠', '[!]').replace('🚨', '[!!]').replace('✅', '[OK]')
            clean_reason = clean_reason.encode('ascii', 'ignore').decode('ascii').strip()
        pdf.cell(5, 7, "")
        pdf.cell(185, 7, f"- {clean_reason}", ln=True)

    pdf.ln(8)

    # ══════════════════════════════════════════
    #  SECURITY RECOMMENDATION
    # ══════════════════════════════════════════
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(190, 10, "Security Recommendation", ln=True)
    pdf.set_draw_color(0, 212, 255)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)

    r, g, b = get_status_rgb(results["classification"])
    pdf.set_fill_color(r, g, b)
    pdf.set_draw_color(r, g, b)
    pdf.rect(10, pdf.get_y(), 3, 20, 'F')  # color bar

    pdf.set_font("Helvetica", "", 10)
    set_body_color()
    pdf.set_x(16)
    recommendation = results["recommendation"]
    # Clean non-ASCII from recommendation too
    clean_rec = recommendation.replace('⚠', '[!]').encode('ascii', 'ignore').decode('ascii').strip()
    pdf.multi_cell(180, 6, clean_rec)

    pdf.ln(10)

    # ══════════════════════════════════════════
    #  FOOTER
    # ══════════════════════════════════════════
    pdf.set_y(-30)
    pdf.set_draw_color(0, 212, 255)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(3)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(148, 163, 184)
    pdf.cell(190, 5, "Generated by AI URL Safety Checker | For educational purposes only", align="C", ln=True)
    pdf.cell(190, 5, f"Report generated on {results['analysis_time']}", align="C")

    # ── Save PDF ──
    pdf.output(filepath)
    return filepath
