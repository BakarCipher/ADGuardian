import csv
from collections import Counter
from datetime import datetime, timezone
from io import BytesIO, StringIO
from typing import Literal
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer
from sqlalchemy import select

from .assessments import compare_runs, get_assessment
from .auth import db_session, signed_in
from .db import Finding, ReportExport, record

router = APIRouter(prefix="/api/assessments")
Report = Literal[
    "executive", "assessment", "privilege", "policy", "controller", "remediation", "comparison"
]
TITLES = {
    "executive": "Executive Security Summary",
    "assessment": "Active Directory Security Assessment",
    "privilege": "Privileged Account Audit",
    "policy": "Password Policy Review",
    "controller": "Domain Controller Security Review",
    "remediation": "Remediation Progress Report",
    "comparison": "Assessment Comparison Report",
}


def redacted_evidence(evidence):
    safe = {}
    for key, value in evidence.items():
        if value is None or isinstance(value, (int, float, bool)):
            safe[key] = value
        elif key in {"membership_path", "privilege_path"} and isinstance(value, list):
            safe[key] = f"{len(value)} objects"
    return safe


def pdf_report(row, findings, report, comparison):
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        title=TITLES[report],
        author="BakarCipher ADGuardian",
        rightMargin=53,
        leftMargin=53,
        topMargin=64,
        bottomMargin=58,
    )
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            "Cover",
            fontName="Helvetica-Bold",
            fontSize=34,
            leading=39,
            textColor=colors.HexColor("#10203c"),
            spaceAfter=18,
        )
    )
    styles.add(
        ParagraphStyle(
            "Label",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#1565c0"),
            spaceAfter=18,
        )
    )
    styles["BodyText"].alignment = TA_LEFT
    styles["BodyText"].leading = 15
    styles["BodyText"].spaceAfter = 8
    parts = []

    def p(text, style="BodyText"):
        parts.append(Paragraph(escape(str(text)), styles[style]))

    parts.append(Spacer(1, 100))
    p("BAKARCIPHER / ADGUARDIAN", "Label")
    p(TITLES[report], "Cover")
    p("Audit. Analyze. Harden. Protect.")
    p(
        f"Assessment #{row.id} · {datetime.fromtimestamp(row.created_at, timezone.utc):%Y-%m-%d %H:%M UTC}"
    )
    p("SYNTHETIC DEMONSTRATION" if row.snapshot["synthetic"] else "AUTHORIZED ASSESSMENT")
    p("REDACTED EXPORT · Identity and scope identifiers omitted")
    parts.append(PageBreak())
    p("Executive summary", "Heading1")
    p(f"Source {row.source.upper()} · Profile {row.profile} · {len(row.scope)} selected OU(s)")
    p(
        f"Posture score {row.risk['score'] if row.risk['score'] is not None else 'Unavailable'} / 100"
        f" · Observed coverage {row.risk['coverage']}%"
    )
    p("Methodology", "Heading2")
    p(row.risk["methodology"])
    p("Directory inventory", "Heading2")
    counts = Counter(n["kind"] for n in row.snapshot["nodes"])
    p(
        ", ".join(f"{name.title()} {count}" for name, count in sorted(counts.items()))
        or "No inventory"
    )
    p("Risk distribution", "Heading2")
    risk = Counter(f.severity for f in findings)
    p(
        ", ".join(f"{name} {count}" for name, count in sorted(risk.items()))
        or "No findings for this report"
    )
    if report == "policy":
        p("Observed password settings", "Heading2")
        for index, policy in enumerate(row.snapshot["policies"], 1):
            p(
                f"Policy {index} · "
                + ", ".join(
                    f"{key.replace('_', ' ')} {value}"
                    for key, value in policy.items()
                    if key not in {"name", "applies_to"} and value is not None
                )
            )
    if report == "controller":
        p("Controller observations", "Heading2")
        for index, node in enumerate(
            (n for n in row.snapshot["nodes"] if n["kind"] == "controller"), 1
        ):
            p(
                f"Controller {index} · "
                + ", ".join(
                    f"{key.replace('_', ' ')} {'Unobserved' if node.get(key) is None else node[key]}"
                    for key in (
                        "ldap_signing",
                        "smb_signing",
                        "audit",
                        "event_collection",
                        "time_sync",
                    )
                )
            )
    if comparison:
        p("Observed changes", "Heading2")
        for key, value in comparison.items():
            p(
                f"{key.replace('_', ' ').title()} · {len(value) if isinstance(value, list) else value}"
            )
    p("Security findings", "Heading2")
    for finding in findings[:10] if report == "executive" else findings:
        p(f"F-{finding.id} · {finding.severity} · {finding.title}", "Heading3")
        p(f"{finding.status} · Confidence {finding.confidence}")
        p(finding.explanation)
        evidence = redacted_evidence(finding.evidence)
        if evidence:
            p("Evidence · " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in evidence.items()))
        p("Recommended action · " + finding.remediation)
    p("Limitations and conclusion", "Heading2")
    p(
        "The assessment reflects a point-in-time observation. Verify findings with system owners "
        "and prioritize higher-severity observations alongside the observed coverage."
    )
    if row.snapshot["limitations"]:
        p(
            f"The source lists {len(row.snapshot['limitations'])} collection limitations. "
            "Review their full text within the workspace."
        )

    def footer(canvas, _document):
        canvas.setFillColor(colors.HexColor("#10203c"))
        canvas.rect(0, document.pagesize[1] - 11, document.pagesize[0], 11, fill=1, stroke=0)
        canvas.setFont("Helvetica", 9)
        canvas.drawString(53, 30, "BAKARCIPHER / ADGUARDIAN · CONFIDENTIAL")
        canvas.drawRightString(document.pagesize[0] - 53, 30, str(canvas.getPageNumber()))

    document.build(parts, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


@router.get("/{ident}/reports/{report}.{format}")
def export(
    ident: int,
    report: Report,
    format: Literal["pdf", "csv"],
    previous: int | None = None,
    user=Depends(signed_in),
    db=Depends(db_session),
):
    row = get_assessment(db, user, ident)
    if row.status != "completed":
        raise HTTPException(409, "Reports require a completed assessment")
    comparison = None
    if report == "comparison":
        if previous is None:
            raise HTTPException(422, "Select a previous assessment")
        comparison = compare_runs(db, get_assessment(db, user, previous), row)
    query = select(Finding).where(Finding.assessment_id == ident).order_by(Finding.id)
    if report in {"privilege", "policy", "controller"}:
        query = query.where(Finding.category == report)
    findings = list(db.scalars(query))
    if format == "pdf":
        data = pdf_report(row, findings, report, comparison)
        media = "application/pdf"
    else:
        output = StringIO()
        writer = csv.writer(output)
        classification = (
            "SYNTHETIC DEMONSTRATION" if row.snapshot["synthetic"] else "REDACTED ASSESSMENT"
        )
        writer.writerow(["classification", "assessment", "report", "profile"])
        writer.writerow([classification, ident, report, row.profile])
        if comparison:
            writer.writerow(["comparison", "result"])
            writer.writerows(
                (key, len(value) if isinstance(value, list) else value)
                for key, value in comparison.items()
            )
        else:
            writer.writerow(["finding", "severity", "confidence", "status", "title"])
            writer.writerows((f.id, f.severity, f.confidence, f.status, f.title) for f in findings)
        data, media = output.getvalue().encode("utf-8-sig"), "text/csv"
    db.add(
        ReportExport(
            assessment_id=ident,
            actor_id=user.id,
            report=report,
            format=format,
            previous_id=previous if comparison else None,
        )
    )
    record(db, user.id, "report.exported", ident, report=report, format=format)
    db.commit()
    return Response(
        data,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="adguardian-{ident}-{report}.{format}"',
        },
    )
