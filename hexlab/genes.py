"""Attack Gene skeleton extraction from the fork's data.csv.

Every gene carries its source. Genes built from data.csv alone are
skeletons: they know program, title, link, upvotes, bounty and weakness,
but mechanism, payload shape and protection beaten stay empty until a
write-up is extracted. Empty fields are honest, never guessed, except
vuln_type itself: when the CSV leaves it blank, class_guess holds a
title-based guess and vuln_type stays empty, mirroring HexBrain's own
practice of marking title guesses as guesses.
"""
from __future__ import annotations

import csv
import hashlib
import re
from dataclasses import dataclass, asdict
from pathlib import Path

REPORT_ID_RE = re.compile(r"reports/(\d+)")

# Title keyword hints, used ONLY for class_guess when vuln_type is blank.
TITLE_HINTS = [
    ("ssrf", "Server-Side Request Forgery (SSRF)"),
    ("server-side request forgery", "Server-Side Request Forgery (SSRF)"),
    ("xss", "Cross-site Scripting (XSS) - Generic"),
    ("cross-site scripting", "Cross-site Scripting (XSS) - Generic"),
    ("sql injection", "SQL Injection"),
    ("sqli", "SQL Injection"),
    ("idor", "Insecure Direct Object Reference (IDOR)"),
    ("open redirect", "Open Redirect"),
    ("csrf", "Cross-Site Request Forgery (CSRF)"),
    ("race condition", "Race Condition"),
    ("subdomain takeover", "Subdomain Takeover"),
    ("account takeover", "Account Takeover"),
    ("rce", "Code Injection"),
    ("remote code execution", "Code Injection"),
]


@dataclass
class Gene:
    gene_id: str
    report_id: int | None
    program: str
    title: str
    link: str
    upvotes: int
    bounty: float
    vuln_type: str
    class_guess: str
    generation: int = 0
    mechanism: str = ""
    payload_shape: str = ""
    protection_beaten: str = ""
    feature_shape: str = ""
    outcome: str = "valid"
    sources: tuple = ("data.csv",)

    def to_dict(self):
        d = asdict(self)
        d["sources"] = list(self.sources)
        return d


def _gene_id(report_id: int | None, title: str) -> str:
    if report_id is not None:
        return f"gene-h1-{report_id}"
    digest = hashlib.sha1(title.encode("utf-8")).hexdigest()[:12]
    return f"gene-title-{digest}"


def guess_class(title: str) -> str:
    low = title.lower()
    for needle, label in TITLE_HINTS:
        if needle in low:
            return label
    return ""


def gene_from_row(row: dict) -> Gene:
    link = (row.get("link") or "").strip()
    m = REPORT_ID_RE.search(link)
    report_id = int(m.group(1)) if m else None
    title = (row.get("title") or "").strip()
    vuln = (row.get("vuln_type") or "").strip()
    return Gene(
        gene_id=_gene_id(report_id, title),
        report_id=report_id,
        program=(row.get("program") or "").strip(),
        title=title,
        link=link,
        upvotes=int(row.get("upvotes") or 0),
        bounty=float(row.get("bounty") or 0),
        vuln_type=vuln,
        class_guess="" if vuln else guess_class(title),
    )


def extract_genes(csv_path: Path) -> list[Gene]:
    with open(csv_path, newline="", encoding="utf-8") as f:
        return [gene_from_row(r) for r in csv.DictReader(f)]
