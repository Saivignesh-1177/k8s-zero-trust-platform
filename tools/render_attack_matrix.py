#!/usr/bin/env python3
"""Render results/attack-results.md as an SVG matrix: attack x control layer.

Every cell comes from the "Control that acted" column of the committed
results file (zt-app table and the zt-sandbox table). Nothing is typed in by
hand, so if a lab run changes the results, rerunning this changes the picture.

    python tools/render_attack_matrix.py            # writes docs/img/attack-matrix.svg
Standard library only.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "results" / "attack-results.md"
OUT = ROOT / "docs" / "img" / "attack-matrix.svg"
OUT_NARROW = ROOT / "docs" / "img" / "attack-matrix-narrow.svg"

# (column label, sub label, test on the "Control that acted" text)
LAYERS = [
    ("Pod Security", "PSA restricted", lambda c: c.startswith("PSA")),
    ("Admission", "Kyverno (CEL)", lambda c: c.startswith("Kyverno")),
    ("Network", "NetworkPolicy", lambda c: c.startswith("NetworkPolicy")),
    ("Identity", "no token mounted", lambda c: c.startswith("automountServiceAccountToken")),
    ("Authorization", "RBAC", lambda c: c.startswith("RBAC")),
    ("Detection", "audit log + detector", lambda c: c.startswith("Audit log")),
]
SHORT = ["PSA", "Kyverno", "NetworkPolicy", "No SA token", "RBAC", "Detector"]


def table_rows(section: str) -> list[list[str]]:
    rows = []
    for line in section.splitlines():
        if line.startswith("| ") and not line.startswith("| #") and not line.startswith("|---"):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows


def narrow(attacks: list[list[str]], blocked: int, allowed: int) -> str:
    """Single-column version for phone-width screens: attack name, then the layer that acted."""
    A, MUTED = "#1098ad", "#555555"
    width, row_h, top = 400, 34, 70
    height = top + row_h * len(attacks) + 46
    o = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="Attack matrix: {blocked} blocked, {allowed} detected">',
        "<title>Which control stopped each attack</title>",
        '<style>text{font-family:"Arial Narrow","Roboto Condensed",Arial,sans-serif;font-stretch:condensed;fill:#111111}'
        '.m{font-family:Consolas,"Liberation Mono",monospace;font-stretch:normal}</style>',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="12" y="28" style="font-size:19px;font-weight:700">{len(attacks)} attacks: {blocked} blocked, {allowed} detected</text>',
        f'<text x="12" y="48" style="font-size:12px;fill:{MUTED}">Layer that acted, from results/attack-results.md</text>',
        f'<line x1="12" y1="{top - 8}" x2="{width - 12}" y2="{top - 8}" stroke="#111111" stroke-width="1.5"/>',
    ]
    y = top - 8
    for num, name, _mitre, result, control, *_ in attacks:
        layer = next((SHORT[i] for i, l in enumerate(LAYERS) if l[2](control)), "?")
        label = name if len(name) <= 38 else name[:37] + "..."
        o.append(f'<text x="12" y="{y + 22}" class="m" style="font-size:11px;fill:{MUTED}">{num}</text>')
        o.append(f'<text x="34" y="{y + 22}" style="font-size:13px">{escape(label)}</text>')
        bx, bw = width - 12 - 92, 92
        if result == "BLOCKED":
            o.append(f'<rect x="{bx}" y="{y + 7}" width="{bw}" height="20" fill="{A}"/>')
            o.append(f'<text x="{bx + bw / 2}" y="{y + 21}" text-anchor="middle" style="font-size:12px;font-weight:700;fill:#ffffff">{escape(layer)}</text>')
        else:
            o.append(f'<rect x="{bx + 0.75}" y="{y + 7.75}" width="{bw - 1.5}" height="18.5" fill="#ffffff" stroke="{A}" stroke-width="1.5"/>')
            o.append(f'<text x="{bx + bw / 2}" y="{y + 21}" text-anchor="middle" style="font-size:12px;font-weight:700;fill:{A}">{escape(layer)}</text>')
        y += row_h
        o.append(f'<line x1="12" y1="{y}" x2="{width - 12}" y2="{y}" stroke="#d0d0d0" stroke-width="1"/>')
    o.append(f'<rect x="12" y="{y + 16}" width="16" height="11" fill="{A}"/><text x="34" y="{y + 26}" style="font-size:12px">blocked</text>')
    o.append(f'<rect x="96.75" y="{y + 16.75}" width="14.5" height="9.5" fill="#ffffff" stroke="{A}" stroke-width="1.5"/><text x="118" y="{y + 26}" style="font-size:12px">allowed on purpose, detected</text>')
    o.append("</svg>")
    return "\n".join(o) + "\n"


def main() -> int:
    text = SRC.read_text(encoding="utf-8")
    window = re.search(r"Window: (\S+) to (\S+)", text)
    main_part, _, rest = text.partition("## Same pod attacks in zt-sandbox")
    sandbox_part = rest.partition("## Positive controls")[0]
    attacks = [r for r in table_rows(main_part) if re.fullmatch(r"\d\d", r[0])]
    sandbox = {r[0]: r[3] for r in table_rows(sandbox_part) if re.fullmatch(r"\d\d", r[0])}
    if len(attacks) == 0:
        print("no attack rows found", file=sys.stderr)
        return 1

    blocked = sum(1 for a in attacks if a[3] == "BLOCKED")
    allowed = len(attacks) - blocked

    A = "#1098ad"  # the one accent colour
    INK, MUTED, RULE = "#111111", "#555555", "#111111"
    name_w, col_w, row_h, head_h, top = 450, 104, 26, 56, 84
    width = 24 + name_w + col_w * len(LAYERS) + 24
    height = top + head_h + row_h * len(attacks) + 78
    o = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="Attack matrix: {blocked} blocked, {allowed} detected">',
        "<title>Which control stopped each attack</title>",
        '<style>text{font-family:"Arial Narrow","Roboto Condensed",Arial,sans-serif;font-stretch:condensed;fill:#111111}'
        ".m{font-family:Consolas,\"Liberation Mono\",monospace;font-stretch:normal}</style>",
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="24" y="36" style="font-size:22px;font-weight:700">{len(attacks)} attacks against the kind lab: {blocked} blocked, {allowed} allowed and detected</text>',
        f'<text x="24" y="58" style="font-size:13px;fill:{MUTED}">Control layer that acted on each attack. Generated from results/attack-results.md'
        + (f", run {escape(window.group(1))} to {escape(window.group(2))}" if window else "")
        + "</text>",
        f'<line x1="24" y1="{top}" x2="{width - 24}" y2="{top}" stroke="{RULE}" stroke-width="1.5"/>',
    ]
    x0 = 24 + name_w
    for i, (label, sub, _) in enumerate(LAYERS):
        cx = x0 + col_w * i + col_w / 2
        o.append(f'<text x="{cx}" y="{top + 22}" text-anchor="middle" style="font-size:14px;font-weight:700">{escape(label)}</text>')
        o.append(f'<text x="{cx}" y="{top + 40}" text-anchor="middle" style="font-size:12px;fill:{MUTED}">{escape(sub)}</text>')
        o.append(f'<line x1="{x0 + col_w * i}" y1="{top}" x2="{x0 + col_w * i}" y2="{top + head_h + row_h * len(attacks)}" stroke="#d0d0d0" stroke-width="1"/>')
    o.append(f'<text x="24" y="{top + 40}" style="font-size:12px;fill:{MUTED}">#   attack</text>')
    o.append(f'<text x="{x0 - 10}" y="{top + 40}" text-anchor="end" style="font-size:12px;fill:{MUTED}">ATT&amp;CK</text>')
    y = top + head_h
    o.append(f'<line x1="24" y1="{y}" x2="{width - 24}" y2="{y}" stroke="{RULE}" stroke-width="1"/>')
    for n, (num, name, mitre, result, control, *_rest) in enumerate(attacks):
        tech = mitre.split(" ")[0]
        label = name if len(name) <= 50 else name[:49] + "..."
        o.append(f'<text x="24" y="{y + 18}" class="m" style="font-size:12px;fill:{MUTED}">{num}</text>')
        o.append(f'<text x="50" y="{y + 18}" style="font-size:14px">{escape(label)}</text>')
        o.append(f'<text x="{x0 - 10}" y="{y + 18}" text-anchor="end" class="m" style="font-size:11px;fill:{MUTED}">{escape(tech)}</text>')
        for i, (_, _, test) in enumerate(LAYERS):
            cx = x0 + col_w * i + 10
            w = col_w - 20
            if test(control):
                if result == "BLOCKED":
                    o.append(f'<rect x="{cx}" y="{y + 5}" width="{w}" height="{row_h - 10}" fill="{A}"/>')
                    o.append(f'<text x="{cx + w / 2}" y="{y + 17}" text-anchor="middle" style="font-size:11px;font-weight:700;fill:#ffffff;letter-spacing:0.5px">BLOCKED</text>')
                else:
                    o.append(f'<rect x="{cx + 0.5}" y="{y + 5.5}" width="{w - 1}" height="{row_h - 11}" fill="#ffffff" stroke="{A}" stroke-width="1.5"/>')
                    o.append(f'<text x="{cx + w / 2}" y="{y + 17}" text-anchor="middle" style="font-size:11px;font-weight:700;fill:{A};letter-spacing:0.5px">DETECTED</text>')
            elif i == 1 and num in sandbox and sandbox[num].startswith("Kyverno"):
                o.append(f'<rect x="{cx + 0.5}" y="{y + 5.5}" width="{w - 1}" height="{row_h - 11}" fill="none" stroke="{INK}" stroke-width="1" stroke-dasharray="3 2"/>')
                o.append(f'<text x="{cx + w / 2}" y="{y + 17}" text-anchor="middle" style="font-size:11px">also blocks *</text>')
        y += row_h
        o.append(f'<line x1="24" y1="{y}" x2="{width - 24}" y2="{y}" stroke="#d0d0d0" stroke-width="1"/>')
    o.append(f'<line x1="24" y1="{y}" x2="{width - 24}" y2="{y}" stroke="{RULE}" stroke-width="1.5"/>')
    ly = y + 28
    o.append(f'<rect x="24" y="{ly - 11}" width="22" height="13" fill="{A}"/><text x="54" y="{ly}" style="font-size:13px">first control that refused the request</text>')
    o.append(f'<rect x="290.5" y="{ly - 10.5}" width="21" height="12" fill="#ffffff" stroke="{A}" stroke-width="1.5"/><text x="320" y="{ly}" style="font-size:13px">allowed on purpose (exec), caught by the audit-log detector</text>')
    o.append(
        f'<text x="24" y="{ly + 24}" style="font-size:13px;fill:{MUTED}">* same pod spec in namespace zt-sandbox, where Pod Security is set to privileged: Kyverno refused it on its own.</text>'
    )
    o.append("</svg>")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(o) + "\n", encoding="utf-8", newline="\n")
    OUT_NARROW.write_text(narrow(attacks, blocked, allowed), encoding="utf-8", newline="\n")
    print(f"{OUT.relative_to(ROOT).as_posix()}: {len(attacks)} attacks, {blocked} blocked, {allowed} allowed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
