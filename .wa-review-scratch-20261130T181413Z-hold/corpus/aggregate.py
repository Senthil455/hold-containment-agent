"""Read the Security shard files and emit aggregate tables for the report."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
LEDGER = REPO / "aws-well-architected-review-ledger"
INVENTORY = ROOT / "inventory" / "security.md"

CAPS: list[tuple[str, str, list[str]]] = []
current: tuple[str, str, list[str]] | None = None
for line in INVENTORY.read_text(encoding="utf-8").splitlines():
    m = re.match(r"## (SEC\d+) \| (.*?) \|", line)
    if m:
        current = (m.group(1), m.group(2), [])
        CAPS.append(current)
        continue
    m = re.match(r"- (SEC\d+-BP\d+) \| (.*?) \|", line)
    if m and current:
        current[2].append(m.group(1))

rows: dict[str, dict] = {}
for path in sorted(LEDGER.glob("S*.md")):
    text = path.read_text(encoding="utf-8")
    for block in re.split(r"(?=^## SEC\d+-BP\d+)", text, flags=re.M):
        m = re.match(r"## (SEC\d+-BP\d+) (.*)", block, flags=re.M)
        if not m:
            continue
        fields: dict[str, str] = {}
        for key in (
            "url",
            "retrieval_method",
            "outcome_quote",
            "tail_quote",
            "antipattern_hit",
            "status",
            "risk_level",
            "evidence",
            "reason",
            "recommendation",
        ):
            fm = re.search(rf"^- {key}: (.*)$", block, flags=re.M)
            if fm:
                fields[key] = fm.group(1).strip()
        fields["bp"] = m.group(1)
        fields["title"] = m.group(2).strip()
        fields["shard"] = path.stem
        rows[m.group(1)] = fields

order = [bp for _, _, bps in CAPS for bp in bps]
missing = [bp for bp in order if bp not in rows]
extra = [bp for bp in rows if bp not in order]
assert not missing and not extra, (missing, extra)
assert len(order) == 52

status_counts = defaultdict(int)
risk_counts = defaultdict(int)
for row in rows.values():
    status_counts[row["status"]] += 1
    if row.get("risk_level"):
        risk_counts[row["risk_level"]] += 1

print("statuses", dict(status_counts))
print("risks", dict(risk_counts))

# Per-question roll-up.
per_q = []
for cid, title, bps in CAPS:
    assessed = [bp for bp in bps if rows[bp]["status"] not in {"Not Applicable", "Cannot Determine"}]
    not_impl = [bp for bp in assessed if rows[bp]["status"] == "Not Implemented"]
    gap = [bp for bp in assessed if rows[bp]["status"] != "Implemented"]
    imp = [bp for bp in assessed if rows[bp]["status"] == "Implemented"]
    if not_impl and len(not_impl) == len(assessed):
        status = "Not Implemented"
    elif gap:
        status = "Partially Implemented"
    elif imp:
        status = "Implemented"
    elif assessed:
        status = "Cannot Determine"
    else:
        status = "Not Applicable"
    risks = [rows[bp].get("risk_level") for bp in bps]
    risk = next((r for r in ("High", "Medium", "Low") if r in risks), "-")
    counts = defaultdict(int)
    for bp in bps:
        counts[rows[bp]["status"]] += 1
    worst = next((bp for bp in bps if rows[bp].get("risk_level") == "High"), None)
    worst = worst or next((bp for bp in bps if rows[bp].get("risk_level") == "Medium"), None)
    worst = worst or bps[0]
    per_q.append(
        {
            "id": cid,
            "title": title,
            "status": status,
            "risk": risk,
            "counts": dict(counts),
            "worst": worst,
            "bps": bps,
        }
    )

# Compact BP ledger.
ledger_lines = []
for cid, title, bps in CAPS:
    ledger_lines.append(f"\n**{cid} — {title}**\n")
    ledger_lines.append("| BP ID | Status | Risk |")
    ledger_lines.append("|---|---|---|")
    for bp in bps:
        row = rows[bp]
        ledger_lines.append(f"| {bp} | {row['status']} | {row.get('risk_level', '—')} |")

# Gap appendix.
def esc(v: str) -> str:
    return v.replace("|", "\\|")

gap_lines = [
    "| BP ID | Capability | Status | Risk | Outcome quote | Evidence | Recommendation |",
    "|---|---|---|---|---|---|---|",
]
for cid, title, bps in CAPS:
    for bp in bps:
        row = rows[bp]
        if row["status"] == "Implemented":
            continue
        gap_lines.append(
            "| {bp} | {cap} | {status} | {risk} | {quote} | `{evidence}` | {rec} |".format(
                bp=bp,
                cap=cid,
                status=row["status"],
                risk=row.get("risk_level", "—"),
                quote=esc(row.get("outcome_quote", "")),
                evidence=esc(row.get("evidence", "")),
                rec=esc(row.get("recommendation", "")),
            )
        )

(ROOT / "rows.json").write_text(
    json.dumps({"caps": CAPS, "rows": rows, "order": order}, indent=2), encoding="utf-8"
)
(ROOT / "per-question.md").write_text(
    "\n".join(
        f"| {q['id']} | {q['title']} | {q['status']} | {q['risk']} | "
        f"{q['counts']} · worst {q['worst']} |"
        for q in per_q
    )
    + "\n",
    encoding="utf-8",
)
(ROOT / "compact-ledger.md").write_text("\n".join(ledger_lines) + "\n", encoding="utf-8")
(ROOT / "gap-appendix.md").write_text("\n".join(gap_lines) + "\n", encoding="utf-8")

print("per-question")
for q in per_q:
    print(q["id"], q["status"], q["risk"], q["counts"], q["worst"])
print("gap rows", len(gap_lines) - 2)
