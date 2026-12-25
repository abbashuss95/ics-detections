"""Print the HTML reports to PDF and check that no text touches or crosses a page edge.

    python3 scripts/check_print.py

Needs Docker (headless Chrome prints the page) and pdftotext from poppler-utils. Every word on every
printed page must stay at least MARGIN_MM from each edge, on A4 and on US Letter. This catches the
classic print bug where a page's margins are removed and right-to-left (Arabic) or long lines get cut.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHROME = "zenika/alpine-chrome:latest"
MARGIN_MM = 8
PT_PER_MM = 72 / 25.4
PAGES = [ROOT / "docs" / "report.html", ROOT / "docs" / "examples" / "your-capture" / "report.html"]


def print_pdf(work: Path, name: str, paper: str) -> Path:
    html = (work / name).read_text(encoding="utf-8")
    if paper == "letter":  # override the page size the report asks for
        html = html.replace("@page{size:A4;", "@page{size:letter;")
    page = work / f"{paper}-{name}"
    page.write_text(html, encoding="utf-8")
    page.chmod(0o666)
    pdf = work / f"{paper}-{name}.pdf"
    subprocess.run(["docker", "run", "--rm", "-v", f"{work}:/s", CHROME, "--no-sandbox", "--no-pdf-header-footer",
                    f"--print-to-pdf=/s/{pdf.name}", f"file:///s/{page.name}"], check=True, capture_output=True)
    return pdf


def check(pdf: Path) -> list[str]:
    out = subprocess.run(["pdftotext", "-bbox", str(pdf), "-"], check=True, capture_output=True, text=True).stdout
    problems = []
    limit = MARGIN_MM * PT_PER_MM
    pages = re.findall(r'<page width="([\d.]+)" height="([\d.]+)">(.*?)</page>', out, re.S)
    if not pages:
        return [f"{pdf.name}: no pages"]
    for n, (w, h, body) in enumerate(pages, 1):
        w, h = float(w), float(h)
        for x0, y0, x1, y1, word in re.findall(
                r'xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">([^<]*)<', body):
            x0, y0, x1, y1 = map(float, (x0, y0, x1, y1))
            if x0 < limit or y0 < limit or w - x1 < limit or h - y1 < limit:
                problems.append(f"{pdf.name} page {n}: '{word}' is closer than {MARGIN_MM} mm to the edge")
    return problems


def main() -> int:
    if not shutil.which("pdftotext"):
        print("pdftotext not found (install poppler-utils)", file=sys.stderr)
        return 2
    problems, count = [], 0
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        work.chmod(0o777)
        for src in PAGES:
            name = f"{src.parent.name}-{src.name}"
            shutil.copy(src, work / name)
            for paper in ("a4", "letter"):
                pdf = print_pdf(work, name, paper)
                count += 1
                problems += check(pdf)
    for p in problems[:30]:
        print("FAIL", p)
    print(f"{count} printouts checked, {len(problems)} words too close to an edge.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
