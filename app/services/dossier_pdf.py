"""
CIPHORA Forensic Court Dossier PDF Generation Service.
Every Trace Matters.

Generates tamper-evident, professionally styled PDF court exhibits
from authorized evidence records, custody history, blockchain anchoring proofs,
and forensic anomaly review trails.
"""

import io
import html
import logging
from typing import Dict, Any, List, Optional
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
)
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.barcode.qr import QrCodeWidget
from reportlab.graphics import renderSVG
from reportlab.pdfgen import canvas

logger = logging.getLogger(__name__)


def safe_text(val: Any) -> str:
    """Escapes user-controlled text to prevent XML/HTML tag injection in ReportLab."""
    if val is None:
        return "N/A"
    text_str = str(val)
    return html.escape(text_str)


def generate_dossier_qr_svg(qr_payload: str, size: int = 180) -> str:
    """Renders a centered square SVG QR code matching exact container dimensions."""
    drawing = Drawing(size, size)
    drawing.add(QrCodeWidget(qr_payload, barWidth=size, barHeight=size))
    svg_str = renderSVG.drawToString(drawing)
    return svg_str.replace('preserveAspectRatio="xMinYMin meet"', 'preserveAspectRatio="xMidYMid meet"', 1)


class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas to compute dynamic total page count (Page X of Y).
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_footer(num_pages)
            super().showPage()
        super().save()

    def draw_footer(self, page_count: int):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))

        # Top border line for footer
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        self.line(40, 35, 572, 35)

        # Footer text
        left_text = "CIPHORA DIGITAL FORENSICS — CONFIDENTIAL COURT EXHIBIT"
        center_text = f"Page {self._pageNumber} of {page_count}"
        right_text = "EVERY TRACE MATTERS"

        self.drawString(40, 24, left_text)
        self.drawCentredString(306, 24, center_text)
        self.drawRightString(572, 24, right_text)
        self.restoreState()


def generate_dossier_pdf(
    manifest_dict: Dict[str, Any],
    manifest_sha256: str,
    signature_meta: Dict[str, Any],
    disk_verification: Optional[Dict[str, Any]] = None,
    qr_payload: Optional[str] = None
) -> bytes:
    """
    Renders the forensic court exhibit PDF in memory and returns binary bytes.
    """
    buffer = io.BytesIO()
    # Extract exhibit identity for document metadata
    issuance = manifest_dict.get('issuance_context', {})
    dossier_num = issuance.get('dossier_number', 'UNKNOWN')

    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=40,
        rightMargin=40,
        topMargin=40,
        bottomMargin=45,
        title=f"CIPHORA Forensic Exhibit {dossier_num}",
        author="CIPHORA Forensics",
        subject=f"Manifest SHA256: {manifest_sha256}"
    )

    styles = getSampleStyleSheet()

    # Custom typography styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0F172A")
    )
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#475569")
    )
    section_h1 = ParagraphStyle(
        'SectionH1',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=10,
        spaceAfter=4
    )
    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#334155")
    )
    table_cell = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1E293B")
    )
    table_cell_bold = ParagraphStyle(
        'TableCellBold',
        parent=table_cell,
        fontName='Helvetica-Bold'
    )
    code_cell = ParagraphStyle(
        'CodeCell',
        parent=table_cell,
        fontName='Courier',
        fontSize=7,
        leading=8.5,
        textColor=colors.HexColor("#0F172A")
    )
    notice_style = ParagraphStyle(
        'NoticeStyle',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#475569")
    )

    story = []

    # 1. Institutional Header
    story.append(Paragraph("CIPHORA — DIGITAL FORENSIC COURT DOSSIER", title_style))
    story.append(Paragraph("AI-POWERED EVIDENCE INTEGRITY PLATFORM — FORENSIC COURT DOSSIER EXHIBIT", subtitle_style))

    issuance = manifest_dict.get('issuance_context', {})
    case_meta = manifest_dict.get('case_metadata', {})
    evidence_base = manifest_dict.get('evidence_baseline', {})
    exhibits_list = manifest_dict.get('exhibits') or []
    merkle_info = manifest_dict.get('merkle_notarization') or {}

    synth_haystack = " ".join([
        str(case_meta.get('fir_no') or ''),
        str(case_meta.get('crime_type') or ''),
        str(evidence_base.get('file_name') or ''),
        " ".join(str(ex.get('file_name') or '') for ex in exhibits_list),
    ]).upper()
    if 'SYNTH' in synth_haystack or 'TRAINING' in synth_haystack:
        banner_tbl = Table(
            [[Paragraph("<b>SYNTHETIC / TRAINING RECORD NOTICE:</b> Created for demonstration/testing; not live operational forensic evidence.", table_cell_bold)]],
            colWidths=[532]
        )
        banner_tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#FEF3C7")),
            ('BOX', (0, 0), (-1, -1), 0.75, colors.HexColor("#D97706")),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ]))
        story.append(Spacer(1, 4))
        story.append(banner_tbl)

    story.append(Spacer(1, 4))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#0284C7"), spaceAfter=10))

    header_data = [
        [
            Paragraph("<b>Dossier ID:</b>", body_style),
            Paragraph(safe_text(issuance.get('dossier_number')), table_cell_bold),
            Paragraph("<b>Issued At (UTC):</b>", body_style),
            Paragraph(safe_text(issuance.get('generated_at')), table_cell)
        ],
        [
            Paragraph("<b>Case FIR No:</b>", body_style),
            Paragraph(safe_text(case_meta.get('fir_no')), table_cell_bold),
            Paragraph("<b>Issuing Officer:</b>", body_style),
            Paragraph(safe_text(issuance.get('issuing_user')), table_cell)
        ],
        [
            Paragraph("<b>Crime Offense:</b>", body_style),
            Paragraph(safe_text(case_meta.get('crime_type')), table_cell),
            Paragraph("<b>Police Station:</b>", body_style),
            Paragraph(safe_text(case_meta.get('station_name')), table_cell)
        ],
        [
            Paragraph("<b>Scope / Exhibits:</b>", body_style),
            Paragraph(f"{safe_text(manifest_dict.get('dossier_scope', 'SINGLE_EXHIBIT'))} ({manifest_dict.get('exhibit_count', len(exhibits_list) or 1)} exhibits)", table_cell),
            Paragraph("<b>Manifest Version:</b>", body_style),
            Paragraph(f"v{safe_text(manifest_dict.get('manifest_version', '1.0'))}", table_cell)
        ]
    ]

    header_table = Table(header_data, colWidths=[90, 176, 110, 156])
    header_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(header_table)
    story.append(Spacer(1, 10))

    # 2. Evidence Identification & Baseline Section
    story.append(Paragraph("1. Evidence Provenance & Cryptographic Baseline", section_h1))

    file_status = "UNKNOWN"
    if disk_verification:
        if disk_verification.get('file_missing'):
            file_status = "MISSING ON DISK"
        elif disk_verification.get('file_tampered'):
            file_status = "TAMPERED / MISMATCH"
        elif disk_verification.get('file_verified'):
            file_status = "VERIFIED (AUTHENTIC)"

    if exhibits_list:
        ex_header = [
            Paragraph("<b>Code</b>", table_cell_bold),
            Paragraph("<b>Report ID</b>", table_cell_bold),
            Paragraph("<b>Logical Filename</b>", table_cell_bold),
            Paragraph("<b>Baseline SHA-256</b>", table_cell_bold),
            Paragraph("<b>Merkle Leaf (0x00)</b>", table_cell_bold),
        ]
        ex_rows = [ex_header]
        for ex in exhibits_list:
            ex_rows.append([
                Paragraph(safe_text(ex.get('exhibit_code')), table_cell_bold),
                Paragraph(f"#{safe_text(ex.get('report_id'))}", table_cell),
                Paragraph(safe_text(ex.get('file_name')), table_cell),
                Paragraph(safe_text(ex.get('baseline_sha256')), code_cell),
                Paragraph(f"idx {ex.get('leaf_index', 0)}:<br/>{safe_text((ex.get('leaf_sha256') or '')[:32])}...", code_cell),
            ])
        ev_table = Table(ex_rows, colWidths=[48, 48, 120, 178, 138])
        ev_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        story.append(ev_table)
        story.append(Spacer(1, 6))
        story.append(Paragraph(f"<b>Storage Integrity At Issuance:</b> {safe_text(file_status)}", body_style))
    else:
        evidence_data = [
            [Paragraph("<b>Report ID:</b>", body_style), Paragraph(safe_text(evidence_base.get('report_id')), table_cell)],
            [Paragraph("<b>Logical Filename:</b>", body_style), Paragraph(safe_text(evidence_base.get('file_name')), table_cell_bold)],
            [Paragraph("<b>Baseline SHA-256:</b>", body_style), Paragraph(safe_text(evidence_base.get('baseline_sha256')), code_cell)],
            [Paragraph("<b>Baseline MD5:</b>", body_style), Paragraph(safe_text(evidence_base.get('md5_hash')), code_cell)],
            [Paragraph("<b>Current Physical Integrity:</b>", body_style), Paragraph(safe_text(file_status), table_cell_bold)]
        ]
        ev_table = Table(evidence_data, colWidths=[150, 382])
        ev_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        story.append(ev_table)
    story.append(Spacer(1, 10))

    if merkle_info and merkle_info.get('merkle_root'):
        story.append(Paragraph("1b. RFC 6962 Merkle Tree Attestation", section_h1))
        mk_data = [
            [Paragraph("<b>Merkle Standard:</b>", body_style), Paragraph("RFC 6962 Domain-Separated (leaf=0x00, internal=0x01)", table_cell)],
            [Paragraph("<b>Leaf Count:</b>", body_style), Paragraph(safe_text(merkle_info.get('leaf_count')), table_cell_bold)],
            [Paragraph("<b>Merkle Root (SHA-256):</b>", body_style), Paragraph(safe_text(merkle_info.get('merkle_root')), code_cell)],
        ]
        mk_table = Table(mk_data, colWidths=[150, 382])
        mk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        story.append(mk_table)
        story.append(Spacer(1, 10))

    # 3. Blockchain Anchoring Proof
    story.append(Paragraph("2. Blockchain Ledger Anchoring Proof", section_h1))
    bc_info = manifest_dict.get('blockchain_anchor', {})
    bc_status = bc_info.get('status', 'unanchored').upper()

    bc_data = [
        [Paragraph("<b>Anchoring Status:</b>", body_style), Paragraph(safe_text(bc_status), table_cell_bold)],
        [Paragraph("<b>Contract Address:</b>", body_style), Paragraph(safe_text(bc_info.get('contract_address')), code_cell)],
        [Paragraph("<b>Transaction Hash:</b>", body_style), Paragraph(safe_text(bc_info.get('tx_hash')), code_cell)],
        [Paragraph("<b>Block Number:</b>", body_style), Paragraph(safe_text(bc_info.get('block_number')), table_cell)],
        [Paragraph("<b>On-Chain Hash:</b>", body_style), Paragraph(safe_text(bc_info.get('registered_hash')), code_cell)]
    ]
    bc_table = Table(bc_data, colWidths=[150, 382])
    bc_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(bc_table)
    story.append(Paragraph(
        "<i>Evidentiary Notice: Under CIPHORA standards, blockchain network unavailability does not constitute evidence tampering. Local baseline verification remains determinative.</i>",
        notice_style
    ))
    story.append(Spacer(1, 10))

    # 4. Chain of Custody Chronological Ledger
    story.append(Paragraph("3. Chronological Chain of Custody Ledger", section_h1))
    custody_list = manifest_dict.get('custody_ledger', [])
    if custody_list:
        coc_header = [
            Paragraph("<b>#</b>", table_cell_bold),
            Paragraph("<b>Timestamp (UTC)</b>", table_cell_bold),
            Paragraph("<b>Action</b>", table_cell_bold),
            Paragraph("<b>From</b>", table_cell_bold),
            Paragraph("<b>To</b>", table_cell_bold),
            Paragraph("<b>Integrity</b>", table_cell_bold),
            Paragraph("<b>Notes</b>", table_cell_bold),
        ]
        coc_rows = [coc_header]
        for c in custody_list:
            coc_rows.append([
                Paragraph(safe_text(c.get('custody_id')), table_cell),
                Paragraph(safe_text(c.get('event_timestamp')), table_cell),
                Paragraph(safe_text(c.get('action_type')), table_cell),
                Paragraph(safe_text(c.get('source_custodian_name')), table_cell),
                Paragraph(safe_text(c.get('destination_custodian_name')), table_cell),
                Paragraph(safe_text(c.get('integrity_status')), table_cell),
                Paragraph(safe_text(c.get('notes')), table_cell)
            ])

        coc_table = Table(coc_rows, colWidths=[24, 88, 75, 65, 65, 65, 150])
        coc_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        story.append(coc_table)
    else:
        story.append(Paragraph("No chain-of-custody transfer records registered for this evidence item.", body_style))
    story.append(Spacer(1, 10))

    # 5. Forensic Threat & Anomaly Intelligence History
    story.append(Paragraph("4. Forensic Anomaly & Threat Review Disclosures", section_h1))
    anomalies_list = manifest_dict.get('anomaly_intelligence', [])
    if anomalies_list:
        anom_header = [
            Paragraph("<b>ID</b>", table_cell_bold),
            Paragraph("<b>Threat Type</b>", table_cell_bold),
            Paragraph("<b>Severity / Risk</b>", table_cell_bold),
            Paragraph("<b>Status</b>", table_cell_bold),
            Paragraph("<b>Detected At</b>", table_cell_bold),
            Paragraph("<b>Review History & Justifications</b>", table_cell_bold),
        ]
        anom_rows = [anom_header]
        for a in anomalies_list:
            rev_text = []
            for r in a.get('reviews', []):
                rev_text.append(f"[{safe_text(r.get('new_status'))}] By {safe_text(r.get('reviewer_name'))}: {safe_text(r.get('review_notes'))}")
            rev_summary = "<br/>".join(rev_text) if rev_text else "Pending Review"

            anom_rows.append([
                Paragraph(safe_text(a.get('anomaly_id')), table_cell),
                Paragraph(safe_text(a.get('anomaly_type')), table_cell_bold),
                Paragraph(f"{safe_text(a.get('severity'))} ({safe_text(a.get('risk_score'))})", table_cell),
                Paragraph(safe_text(a.get('status')), table_cell_bold),
                Paragraph(safe_text(a.get('detected_at')), table_cell),
                Paragraph(rev_summary, table_cell)
            ])

        anom_table = Table(anom_rows, colWidths=[24, 98, 75, 75, 80, 180])
        anom_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        story.append(anom_table)
    else:
        story.append(Paragraph("Zero behavioral or integrity anomalies detected for this evidence context.", body_style))
    story.append(Paragraph(
        "<i>Legal Note: Behavioral indicators represent algorithmic heuristic detections, not judicial findings. False-positive disclosures are recorded transparently to guarantee full court record integrity.</i>",
        notice_style
    ))
    story.append(Spacer(1, 10))

    # 6. Cryptographic Certification & Digital Signature Seal
    story.append(Paragraph("5. Cryptographic Certification & Manifest Digest", section_h1))
    
    sig_status = "DIGITALLY SIGNED (Ed25519)" if signature_meta.get('is_signed') else "UNSIGNED MANIFEST DIGEST ONLY"
    sig_hex = signature_meta.get('signature_hex') or "N/A"
    short_sig = f"{sig_hex[:32]}...{sig_hex[-32:]}" if len(sig_hex) > 64 else sig_hex

    cert_data = [
        [Paragraph("<b>Manifest Schema:</b>", body_style), Paragraph(f"v{manifest_dict.get('manifest_version', '1.0')}", table_cell)],
        [Paragraph("<b>Canonical Manifest SHA-256:</b>", body_style), Paragraph(safe_text(manifest_sha256), code_cell)],
        [Paragraph("<b>Digital Signature Status:</b>", body_style), Paragraph(safe_text(sig_status), table_cell_bold)],
        [Paragraph("<b>Signing Key ID:</b>", body_style), Paragraph(safe_text(signature_meta.get('key_id')), table_cell)],
        [Paragraph("<b>Public Key Fingerprint:</b>", body_style), Paragraph(safe_text(signature_meta.get('fingerprint')), code_cell)],
        [Paragraph("<b>Ed25519 Signature (Hex):</b>", body_style), Paragraph(safe_text(short_sig), code_cell)]
    ]
    cert_table = Table(cert_data, colWidths=[150, 382])
    cert_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#F8FAFC")),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(cert_table)
    story.append(Spacer(1, 8))

    # Scannable Judicial Verification QR Code Block
    qr_target = qr_payload or f"/verify-exhibit?ref={dossier_num}"
    try:
        qr_drawing = Drawing(90, 90)
        qr_drawing.add(QrCodeWidget(qr_target, barWidth=90, barHeight=90))
        qr_block = Table(
            [[
                qr_drawing,
                Paragraph(
                    f"<b>Public Judicial Verification QR</b><br/>Scan with the CIPHORA Public Verification Portal or upload this PDF exhibit to validate signature, manifest integrity, Merkle proof, and lifecycle status.<br/><font face='Courier' size='6.5'>{safe_text(qr_target[:120])}</font>",
                    body_style
                )
            ]],
            colWidths=[100, 432]
        )
        qr_block.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ]))
        story.append(qr_block)
        story.append(Spacer(1, 8))
    except Exception as qr_err:
        logger.warning(f"Failed to embed QR widget in dossier PDF: {qr_err}")

    story.append(Paragraph(
        "<b>Verification Instructions:</b> To verify this court dossier, enter the Dossier ID, scan the Judicial QR code, or upload this exact PDF file in the CIPHORA Public Verification Portal (<code>/verify</code>). Independent verification can be performed using RFC 8032 Ed25519 tools with the platform public key.",
        notice_style
    ))
    story.append(Paragraph(
        "<b>Statutory Disclaimer:</b> This document is an automated software-generated technical dossier providing cryptographic hash verification and chain-of-custody tracking. It does not constitute formal institutional accreditation or guaranteed judicial admissibility under applicable rules of evidence.",
        notice_style
    ))

    # Build PDF with dynamic page numbering
    doc.build(story, canvasmaker=NumberedCanvas)
    buffer.seek(0)
    pdf_bytes = buffer.getvalue()

    # Append deterministic tamper-evident CIPHORA marker comment
    marker = f"\n%CIPHORA-DOSSIER:{dossier_num}:{manifest_sha256}%\n".encode('utf-8')
    return pdf_bytes + marker

