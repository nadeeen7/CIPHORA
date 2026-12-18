"""
CIPHORA Authorized Medical Forensic Report PDF Generator.
Every Trace Matters.

Generates a read-only official Police copy of a Hospital-forwarded medical examination
report, preserving the immutable doctor findings, Ed25519 signature provenance,
Hospital review acknowledgment, and Police forwarding / receipt history.
"""

import io
import html
import logging
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable

logger = logging.getLogger(__name__)


def _safe(val: Any) -> str:
    if val is None or val == '':
        return '—'
    return html.escape(str(val))


def generate_medical_report_copy_pdf(report_data: Dict[str, Any]) -> bytes:
    """Renders an official authorized PDF copy of a forwarded medical report for Police."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"CIPHORA Authorized Medical Report Copy - {report_data.get('report_ref', 'MEDRPT')}",
        author="CIPHORA Digital Forensic Platform",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'MedTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=15,
        textColor=colors.HexColor('#111827'),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        'MedSub',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        textColor=colors.HexColor('#6B7280'),
        spaceAfter=10,
    )
    section_style = ParagraphStyle(
        'MedSection',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=10.5,
        textColor=colors.HexColor('#92400E'),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        'MedBody',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor('#1F2937'),
    )
    mono_style = ParagraphStyle(
        'MedMono',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8.2,
        leading=11,
        textColor=colors.HexColor('#111827'),
    )

    elems: List[Any] = []
    elems.append(Paragraph("CIPHORA — AUTHORIZED MEDICAL FORENSIC REPORT COPY", title_style))
    elems.append(Paragraph(
        f"OFFICIAL POLICE COPY • ORIGINAL DOCTOR REPORT IS IMMUTABLE • REF: {_safe(report_data.get('report_ref'))} (v{_safe(report_data.get('report_version', 1))})",
        subtitle_style,
    ))
    elems.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#D97706'), spaceAfter=10))

    meta_rows = [
        ['Medical Report ID:', _safe(report_data.get('report_ref')), 'Order / Exam ID:', f"ORD-{int(report_data.get('allocated_report_id') or 0):04d} / {_safe(report_data.get('examination_id'))}"],
        ['Case / FIR Number:', _safe(report_data.get('fir_no')), 'Exhibit ID:', _safe(report_data.get('exhibit_id'))],
        ['Evidence Exhibit:', _safe(report_data.get('evidence_name')), 'SHA-256 Baseline:', Paragraph(_safe(report_data.get('sha256_hash')), mono_style)],
        ['Issuing Hospital:', _safe(report_data.get('hospital_name')), 'Medical Officer:', f"{_safe(report_data.get('doctor_name'))} ({_safe(report_data.get('doctor_department'))})"],
        ['Report Status:', _safe(report_data.get('report_status')), 'Receipt Status:', _safe(report_data.get('receipt_status'))],
        ['Forwarded Date:', _safe(report_data.get('forwarded_date')), 'Recipient Station:', _safe(report_data.get('station_name'))],
    ]
    meta_table = Table(meta_rows, colWidths=[1.35 * inch, 2.0 * inch, 1.35 * inch, 2.5 * inch])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#F9FAFB')),
        ('BACKGROUND', (2, 0), (2, -1), colors.HexColor('#F9FAFB')),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME', (2, 0), (2, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 8.5),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E5E7EB')),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ]))
    elems.append(meta_table)

    elems.append(Paragraph("CLINICAL EXAMINATION FINDINGS (IMMUTABLE RECORD)", section_style))
    fdata = report_data.get('findings_data') or {}
    finding_sections = [
        ('Examination Type', report_data.get('examination_type')),
        ('Primary Findings', fdata.get('examination_findings') or report_data.get('findings_summary')),
        ('Clinical Observations', fdata.get('clinical_observations')),
        ('Injury Observations', fdata.get('injury_observations')),
        ('Test Results', fdata.get('test_results')),
        ('Conclusions', fdata.get('conclusions')),
        ('Limitations / Notes', fdata.get('examination_limitations') or fdata.get('supporting_notes')),
    ]
    for label, val in finding_sections:
        if val:
            elems.append(Paragraph(f"<b>{html.escape(label)}:</b> {_safe(val)}", body_style))
            elems.append(Spacer(1, 5))

    elems.append(Paragraph("CRYPTOGRAPHIC SIGNATURE & HOSPITAL ACKNOWLEDGEMENT", section_style))
    sig_line = (
        f"Ed25519 Signed — Key ID: {_safe(report_data.get('signature_key_id'))} | Fingerprint: {_safe(report_data.get('signature_fingerprint'))}"
        if report_data.get('is_signed')
        else "Digital signature not applied to this version"
    )
    hrev = report_data.get('hospital_review') or {}
    elems.append(Paragraph(f"<b>Signature Provenance:</b> {sig_line}", body_style))
    elems.append(Spacer(1, 3))
    elems.append(Paragraph(
        f"<b>Hospital Review:</b> {_safe(hrev.get('status'))} by {_safe(hrev.get('reviewed_by'))} on {_safe(hrev.get('reviewed_at'))} "
        f"{('— Comments: ' + _safe(hrev.get('comments'))) if hrev.get('comments') else ''}",
        body_style,
    ))

    pf = report_data.get('police_forwarding') or {}
    pr = report_data.get('police_receipt') or {}
    elems.append(Paragraph("HOSPITAL-TO-POLICE FORWARDING & RECEIPT LOG", section_style))
    elems.append(Paragraph(
        f"<b>Forwarded By:</b> {_safe(pf.get('forwarded_by_name'))} at {_safe(pf.get('forwarded_at'))} → {_safe(pf.get('station_name'))}",
        body_style,
    ))
    if pf.get('remarks'):
        elems.append(Paragraph(f"<b>Forwarding Remarks:</b> {_safe(pf.get('remarks'))}", body_style))
    elems.append(Paragraph(
        f"<b>Police Receipt:</b> {_safe(pr.get('status'))} "
        f"{('at ' + _safe(pr.get('received_at')) + ' by ' + _safe(pr.get('received_by_name'))) if pr.get('received_at') else ''}",
        body_style,
    ))
    if pr.get('reviewed_at'):
        elems.append(Paragraph(
            f"<b>Police Review:</b> Reviewed on {_safe(pr.get('reviewed_at'))} by {_safe(pr.get('reviewed_by_name'))} — {_safe(pr.get('review_notes'))}",
            body_style,
        ))

    doc.build(elems)
    return buffer.getvalue()
