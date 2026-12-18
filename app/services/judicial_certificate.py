"""
CIPHORA Judicial Verification Certificate Generator.
Every Trace Matters.

Generates official, tamper-evident PDF "CIPHORA Cryptographic Verification Certificates"
for judges, court officers, and independent forensic auditors using ReportLab.
Features strict truth-in-certification: never issues an unqualified positive certificate
for revoked, tampered, or mismatched exhibits.
"""

import io
import html
import uuid
import logging
from typing import Dict, Any, Optional
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.barcode.qr import QrCodeWidget
from reportlab.pdfgen import canvas
from app.tz import utc_now, ensure_utc_iso

logger = logging.getLogger(__name__)


def safe_text(val: Any) -> str:
    """Escapes user text to prevent XML/HTML tag injection in ReportLab."""
    if val is None:
        return "N/A"
    return html.escape(str(val))


class CertificateCanvas(canvas.Canvas):
    """
    Two-pass canvas for page numbering, legal security watermark, and institutional borders.
    """

    def __init__(self, *args, **kwargs):
        self.verdict_status = kwargs.pop('verdict_status', 'VERIFIED')
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_decorations(self, page_count: int):
        self.saveState()

        # Security Border Frame
        self.setLineWidth(1)
        if self.verdict_status == 'VERIFIED':
            self.setStrokeColor(colors.HexColor("#0284C7"))  # Teal / Blue
        elif self.verdict_status == 'REVOKED':
            self.setStrokeColor(colors.HexColor("#DC2626"))  # Red
        else:
            self.setStrokeColor(colors.HexColor("#B91C1C"))  # Dark Red

        self.rect(25, 25, 562, 742)
        self.setLineWidth(0.5)
        self.rect(28, 28, 556, 736)

        # Footer
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))
        self.line(40, 45, 572, 45)

        left_text = "CIPHORA EVIDENCE INTEGRITY PLATFORM — TECHNICAL VERIFICATION ATTESTATION"
        center_text = f"Page {self._pageNumber} of {page_count}"
        right_text = "EVERY TRACE MATTERS"

        self.drawString(40, 35, left_text)
        self.drawCentredString(306, 35, center_text)
        self.drawRightString(572, 35, right_text)

        self.restoreState()


def generate_judicial_certificate_pdf(
    public_dossier: Dict[str, Any],
    verification_results: Dict[str, Any],
    certificate_id: Optional[str] = None
) -> bytes:
    """
    Renders the official CIPHORA Cryptographic Verification Certificate as a PDF.

    Args:
        public_dossier: Sanitized public dossier dictionary (from serialize_public_dossier_dict).
        verification_results: 5-plane verification results (from execute_public_5plane_verification).
        certificate_id: Optional unique certificate identifier.

    Returns:
        Binary PDF bytes.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=40,
        rightMargin=40,
        topMargin=45,
        bottomMargin=55
    )

    styles = getSampleStyleSheet()

    # Determine Verdict Status
    is_revoked = public_dossier.get('is_revoked', False) or verification_results.get('plane_3_database_sync', {}).get('is_revoked', False)
    overall_authentic = verification_results.get('overall_authentic', False)

    if is_revoked:
        verdict_status = 'REVOKED'
        verdict_title = "CERTIFICATE OF REVOKED FORENSIC EXHIBIT"
        verdict_sub = "WARNING: THIS EXHIBIT HAS BEEN FORMALLY REVOKED AND IS NO LONGER LEGALLY CERTIFIED"
        banner_bg = colors.HexColor("#FEE2E2")
        banner_text_color = colors.HexColor("#991B1B")
        border_color = colors.HexColor("#DC2626")
    elif not overall_authentic:
        verdict_status = 'FAILED'
        verdict_title = "CRYPTOGRAPHIC VERIFICATION FAILURE REPORT"
        verdict_sub = "ALERT: ONE OR MORE CRYPTOGRAPHIC INTEGRITY PLANES FAILED VERIFICATION"
        banner_bg = colors.HexColor("#FEF2F2")
        banner_text_color = colors.HexColor("#991B1B")
        border_color = colors.HexColor("#B91C1C")
    else:
        verdict_status = 'VERIFIED'
        verdict_title = "CRYPTOGRAPHIC VERIFICATION CERTIFICATE"
        verdict_sub = "OFFICIAL DIGITAL FORENSIC INTEGRITY & ORIGIN ATTESTATION"
        banner_bg = colors.HexColor("#F0FDF4")
        banner_text_color = colors.HexColor("#166534")
        border_color = colors.HexColor("#16A34A")

    # Typography
    cert_title_style = ParagraphStyle(
        'CertTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#0F172A"),
        alignment=1
    )
    cert_subtitle_style = ParagraphStyle(
        'CertSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=12,
        textColor=banner_text_color,
        alignment=1
    )
    section_heading = ParagraphStyle(
        'SecHead',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=8,
        spaceAfter=3
    )
    table_cell = ParagraphStyle(
        'TCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1E293B")
    )
    table_cell_bold = ParagraphStyle('TCellBold', parent=table_cell, fontName='Helvetica-Bold')
    code_cell = ParagraphStyle(
        'CCell',
        parent=table_cell,
        fontName='Courier',
        fontSize=7,
        leading=8.5,
        textColor=colors.HexColor("#0F172A")
    )
    notice_style = ParagraphStyle(
        'Notice',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#475569")
    )

    story = []

    # 1. Certificate Header
    story.append(Paragraph("CIPHORA — EVERY TRACE MATTERS", ParagraphStyle('InstHeader', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=10, leading=12, textColor=colors.HexColor("#0284C7"), alignment=1)))
    story.append(Spacer(1, 2))
    story.append(Paragraph(verdict_title, cert_title_style))
    story.append(Spacer(1, 2))
    story.append(Paragraph(verdict_sub, cert_subtitle_style))
    story.append(Spacer(1, 6))

    # Banner Table
    now_utc = ensure_utc_iso(utc_now())
    d_num = public_dossier.get('dossier_number', 'UNKNOWN')
    short_dossier = d_num.replace('DOS-', '').replace('-', '')[:10]
    resolved_cert_id = certificate_id or f"CERT-{utc_now().strftime('%Y%m%d')}-{short_dossier}-{uuid.uuid4().hex[:6].upper()}"

    banner_data = [
        [
            Paragraph(f"<b>Certificate ID:</b> {safe_text(resolved_cert_id)}", table_cell),
            Paragraph(f"<b>Attestation Time (UTC):</b> {safe_text(now_utc)}", table_cell)
        ],
        [
            Paragraph(f"<b>Dossier Number:</b> {safe_text(d_num)}", table_cell_bold),
            Paragraph(f"<b>Verification Mode:</b> {safe_text(verification_results.get('verification_mode', 'REFERENCE'))}", table_cell)
        ]
    ]
    banner_table = Table(banner_data, colWidths=[266, 266])
    banner_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), banner_bg),
        ('BOX', (0, 0), (-1, -1), 1, border_color),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
    ]))
    story.append(banner_table)
    story.append(Spacer(1, 8))

    # 2. Case & Exhibit Identity
    story.append(Paragraph("1. Subject Forensic Exhibit Identity", section_heading))
    exhibit_meta = [
        [Paragraph("<b>Case FIR No:</b>", table_cell), Paragraph(safe_text(public_dossier.get('case_fir_no')), table_cell_bold),
         Paragraph("<b>Crime Offense:</b>", table_cell), Paragraph(safe_text(public_dossier.get('crime_offense')), table_cell)],
        [Paragraph("<b>Issuing Authority:</b>", table_cell), Paragraph(safe_text(public_dossier.get('issuing_institution')), table_cell),
         Paragraph("<b>Original Issuance:</b>", table_cell), Paragraph(safe_text(public_dossier.get('issuance_timestamp_utc')), table_cell)],
        [Paragraph("<b>Exhibit Filename:</b>", table_cell), Paragraph(safe_text(public_dossier.get('evidence_exhibit', {}).get('logical_filename')), table_cell_bold),
         Paragraph("<b>Current Registry Status:</b>", table_cell), Paragraph(f"<b>{safe_text(public_dossier.get('status'))}</b>", table_cell_bold)]
    ]
    if is_revoked:
        exhibit_meta.append([
            Paragraph("<b>Revocation Reason:</b>", table_cell),
            Paragraph(f"<font color='red'><b>REVOKED:</b> {safe_text(public_dossier.get('revocation_reason'))}</font>", table_cell),
            Paragraph("<b>Revoked At (UTC):</b>", table_cell),
            Paragraph(safe_text(public_dossier.get('revoked_at')), table_cell)
        ])

    ex_table = Table(exhibit_meta, colWidths=[100, 166, 110, 156])
    ex_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(ex_table)
    story.append(Spacer(1, 8))

    # 3. Five-Plane Cryptographic Audit Matrix
    story.append(Paragraph("2. Five-Plane Cryptographic Audit Matrix", section_heading))

    p1 = verification_results.get('plane_1_digital_signature', {})
    p2 = verification_results.get('plane_2_manifest_and_artifact', {})
    p3 = verification_results.get('plane_3_database_sync', {})
    p4 = verification_results.get('plane_4_physical_evidence', {})
    p5 = verification_results.get('plane_5_blockchain', {})

    p1_status = "PASS — VERIFIED (Ed25519)" if p1.get('verified') else f"FAIL — {p1.get('status_code', 'INVALID')}"
    p2_status = "PASS — DIGESTS MATCH" if p2.get('verified') else "FAIL — DIGEST MISMATCH"
    p3_status = "PASS — ACTIVE REGISTRY" if p3.get('verified') else f"FAIL — {p3.get('dossier_status', 'REVOKED')}"
    p4_status = p4.get('status', 'ORIGINAL_FILE_NOT_CHECKED')
    p5_status = p5.get('status', 'OFFLINE')

    attestation = public_dossier.get('cryptographic_attestation', {})

    planes_data = [
        [
            Paragraph("<b>Verification Plane</b>", table_cell_bold),
            Paragraph("<b>Audit Status</b>", table_cell_bold),
            Paragraph("<b>Cryptographic Proof / Details</b>", table_cell_bold)
        ],
        [
            Paragraph("<b>Plane 1: Digital Signature</b>", table_cell),
            Paragraph(f"<b>{safe_text(p1_status)}</b>", table_cell),
            Paragraph(f"Key: {safe_text(p1.get('signing_key_id'))} | Fingerprint: <code>{safe_text(p1.get('public_key_fingerprint'))}</code>", table_cell)
        ],
        [
            Paragraph("<b>Plane 2: Digest Integrity</b>", table_cell),
            Paragraph(f"<b>{safe_text(p2_status)}</b>", table_cell),
            Paragraph(f"Manifest SHA: <code>{safe_text(attestation.get('manifest_sha256'))}</code><br/>Exhibit PDF SHA: <code>{safe_text(attestation.get('pdf_sha256'))}</code>", table_cell)
        ],
        [
            Paragraph("<b>Plane 3: Registry Synchronization</b>", table_cell),
            Paragraph(f"<b>{safe_text(p3_status)}</b>", table_cell),
            Paragraph(f"Status: {safe_text(p3.get('dossier_status'))} | Custody Events: {safe_text(p3.get('current_custody_events'))} (Drift: +{safe_text(p3.get('custody_drift_events', 0))})", table_cell)
        ],
        [
            Paragraph("<b>Plane 4: Evidence Storage Baseline</b>", table_cell),
            Paragraph(f"<b>{safe_text(p4_status)}</b>", table_cell),
            Paragraph(f"Baseline SHA-256: <code>{safe_text(public_dossier.get('evidence_exhibit', {}).get('baseline_sha256'))}</code><br/><i>Note: {safe_text(p4.get('message', 'Direct storage verification'))}</i>", table_cell)
        ],
        [
            Paragraph("<b>Plane 5: Blockchain Ledger Proof</b>", table_cell),
            Paragraph(f"<b>{safe_text(p5_status)}</b>", table_cell),
            Paragraph(f"Contract: <code>{safe_text(public_dossier.get('blockchain_anchor', {}).get('contract_address'))}</code><br/>Tx: <code>{safe_text(public_dossier.get('blockchain_anchor', {}).get('transaction_hash'))}</code>", table_cell)
        ]
    ]

    planes_table = Table(planes_data, colWidths=[140, 140, 252])
    planes_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(planes_table)
    story.append(Spacer(1, 10))

    # 4. Legal Notice & Non-Judicial Disclaimer
    story.append(Paragraph("3. Evidentiary Limitation & Judicial Notice", section_heading))
    disclaimer_text = (
        "<b>LEGAL NOTICE & EVIDENTIARY DISCLAIMER:</b> This Cryptographic Verification Certificate "
        "attests solely to the mathematical integrity of the designated forensic record, canonical JSON manifest, "
        "RFC 8032 Ed25519 digital signature, and distributed ledger anchoring proof at the stated UTC timestamp. "
        "It does not constitute a judicial ruling, legal finding of guilt or innocence, or judicial determination "
        "of admissibility under applicable rules of evidence. Independent forensic verification may be executed "
        "offline using standard OpenSSL or RFC 8032 cryptographic tooling with the registered public key."
    )
    if public_dossier.get('public_reference'):
        try:
            qr_drawing = Drawing(82, 82)
            qr_drawing.add(QrCodeWidget(f"/verify-exhibit?ref={public_dossier.get('public_reference')}"))
            qr_tbl = Table(
                [[
                    qr_drawing,
                    Paragraph(
                        f"<b>Public Reference QR:</b> Scan to re-verify live registry status.<br/><font face='Courier' size='6.5'>{safe_text(str(public_dossier.get('public_reference'))[:96])}</font>",
                        table_cell
                    )
                ]],
                colWidths=[92, 440]
            )
            qr_tbl.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(qr_tbl)
            story.append(Spacer(1, 8))
        except Exception:
            pass

    story.append(Paragraph(disclaimer_text, notice_style))
    story.append(Spacer(1, 8))

    # Canvas generator closure with verdict status
    def make_canvas(*args, **kwargs):
        kwargs['verdict_status'] = verdict_status
        return CertificateCanvas(*args, **kwargs)

    doc.build(story, canvasmaker=make_canvas)
    buffer.seek(0)
    cert_bytes = buffer.getvalue()
    cert_marker = f"\n%CIPHORA-VERIFICATION-CERTIFICATE:{safe_text(d_num)}:{resolved_cert_id}%\n".encode('utf-8')
    return cert_bytes + cert_marker

