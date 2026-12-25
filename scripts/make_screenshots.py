"""Refresh the pictures in docs/images/ and the reports in docs/.

    python3 scripts/make_screenshots.py

Needs Docker (for headless Chrome, and for the engines if they are not installed). Steps:
  1. run.py --docs           -> docs/results.md, docs/report.html, docs/example-alerts.md
  2. run.py --pcap demo      -> docs/examples/your-capture/ (the "check your own capture" example)
  3. headless Chrome         -> PNG screenshots of those pages, the terminal output and a packet decode
"""

from __future__ import annotations

import html
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGES = ROOT / "docs" / "images"
CHROME = "zenika/alpine-chrome:latest"


def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, check=True, text=True, **kw)


def merge_pcaps(out: Path, inputs: list[Path]):
    """Concatenate classic pcap files that share the same header (ours do), keeping time order."""
    records = []
    header = None
    for p in inputs:
        data = p.read_bytes()
        header = header or data[:24]
        pos = 24
        while pos < len(data):
            sec, usec, incl, _orig = struct.unpack("<IIII", data[pos:pos + 16])
            records.append((sec, usec, data[pos:pos + 16 + incl]))
            pos += 16 + incl
    records.sort(key=lambda r: (r[0], r[1]))
    out.write_bytes(header + b"".join(r[2] for r in records))


def terminal_page(title: str, text: str) -> str:
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>
body{{margin:0;background:#0d1117;font-family:ui-monospace,Menlo,Consolas,"DejaVu Sans Mono",monospace}}
.win{{margin:18px;border-radius:10px;overflow:hidden;box-shadow:0 6px 24px rgba(0,0,0,.5);background:#161b22}}
.bar{{background:#21262d;padding:9px 12px;color:#8b949e;font-size:13px}}
.dot{{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:6px}}
pre{{margin:0;padding:16px 18px;color:#e6edf3;font-size:13.5px;line-height:1.45;white-space:pre}}
.ok{{color:#3fb950}}.hi{{color:#ff7b72}}.dim{{color:#8b949e}}.cmd{{color:#79c0ff}}
</style></head><body><div class="win"><div class="bar"><span class="dot" style="background:#ff5f56"></span>
<span class="dot" style="background:#ffbd2e"></span><span class="dot" style="background:#27c93f"></span>
&nbsp;{html.escape(title)}</div><pre>{text}</pre></div></body></html>"""


def colour_run_output(raw: str) -> str:
    out = []
    for line in html.escape(raw).splitlines():
        if line.endswith("PASS"):
            line = line[:-4] + '<span class="ok">PASS</span>'
        elif line.endswith("FAIL"):
            line = line[:-4] + '<span class="hi">FAIL</span>'
        elif "samples passed" in line:
            line = f'<span class="ok">{line}</span>'
        elif line.startswith("Engines") or line.startswith("Report") or line.startswith("---"):
            line = f'<span class="dim">{line}</span>'
        out.append(line)
    return "\n".join(out)


def s7_stop_payload() -> bytes:
    """TCP payload of the PLC STOP request in samples/07-s7-plc-stop.pcap."""
    data = (ROOT / "samples" / "07-s7-plc-stop.pcap").read_bytes()
    pos = 24
    while pos < len(data):
        incl = struct.unpack("<I", data[pos + 8:pos + 12])[0]
        frame = data[pos + 16:pos + 16 + incl]
        payload = frame[14 + 20 + 20:]
        if len(payload) > 17 and payload[7:9] == b"\x32\x01" and payload[17] == 0x29:
            return payload
        pos += 16 + incl
    raise SystemExit("PLC STOP request not found")


def decode_page() -> str:
    """The bytes of an S7 PLC STOP request, with the bytes ICSD-007 checks highlighted."""
    p = s7_stop_payload()
    marks = {0: "a", 1: "a", 4: "b", 5: "b", 6: "b", 7: "c", 8: "c", 17: "d"}
    cells = []
    for i, b in enumerate(p):
        cls = marks.get(i, "")
        cells.append(f'<span class="{cls}" title="byte {i}">{b:02x}</span>')
    rows = []
    for start in range(0, len(cells), 16):
        rows.append(f'<span class="dim">{start:02d} </span> ' + " ".join(cells[start:start + 16]))
    legend = [
        ("a", "bytes 0-1", "03 00", "TPKT header: this is ISO-on-TCP (port 102)"),
        ("b", "bytes 4-6", "02 f0 80", "COTP data packet"),
        ("c", "bytes 7-8", "32 01", "S7comm, ROSCTR 01 = job (a request)"),
        ("d", "byte 17", "29", "function 0x29 = PLC STOP"),
    ]
    leg = "\n".join(f'<span class="{c}">{h}</span>  {html.escape(r)}: {html.escape(t)}' for c, r, h, t in legend)
    rule = ('content:"|03 00|"; depth:2; content:"|02 f0 80 32 01|"; offset:4; depth:5; '
            'content:"|29|"; offset:17; depth:1;')
    body = ('<span class="dim">TCP payload of the PLC STOP request (samples/07-s7-plc-stop.pcap, '
            '192.168.20.99 -> 192.168.10.10:102)</span>\n\n' + "\n".join(rows) + "\n\n" + leg +
            f'\n\n<span class="dim">The ICSD-007 Suricata rule checks exactly these bytes:</span>\n'
            f'<span class="cmd">{html.escape(rule)}</span>')
    page = terminal_page("What ICSD-007 looks for: an S7 PLC STOP request, byte by byte", body)
    extra = ("<style>.a{background:#1f6feb;color:#fff}.b{background:#8957e5;color:#fff}"
             ".c{background:#bf8700;color:#fff}.d{background:#da3633;color:#fff}"
             "pre span[class]{padding:1px 2px;border-radius:3px}pre .dim,pre .cmd{padding:0}</style></head>")
    return page.replace("</head>", extra, 1)


def shoot(workdir: Path, page: str, png: str, width: int, height: int, fragment: str = ""):
    run(["docker", "run", "--rm", "-v", f"{workdir}:/s", CHROME, "--no-sandbox", "--hide-scrollbars",
         f"--window-size={width},{height}", f"--screenshot=/s/{png}", f"file:///s/{page}{fragment}"],
        capture_output=True)
    shutil.copy(workdir / png, IMAGES / png)


def main():
    IMAGES.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    test = run([py, str(ROOT / "run.py"), "--docker", "--docs"], capture_output=True)
    print(test.stdout)

    examples = ROOT / "docs" / "examples" / "your-capture"
    examples.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        demo = Path(t) / "my-plant.pcap"
        merge_pcaps(demo, [ROOT / "samples" / n for n in
                           ("00-normal-operations.pcap", "07-s7-plc-stop.pcap",
                            "10-modbus-read-from-office-network.pcap")])
        own = run([py, str(ROOT / "run.py"), "--docker", "--pcap", str(demo), "--out", str(examples)],
                  capture_output=True)
    print(own.stdout)

    with tempfile.TemporaryDirectory() as t:
        w = Path(t)
        w.chmod(0o777)
        shutil.copy(ROOT / "docs" / "report.html", w / "report.html")
        shutil.copy(examples / "report.html", w / "own.html")
        shown = "\n".join(ln for ln in test.stdout.splitlines() if not ln.startswith("Report:"))
        (w / "term.html").write_text(terminal_page(
            "python3 run.py", '<span class="cmd">$ python3 run.py</span>\n' + colour_run_output(shown)))
        own_text = "\n".join(ln for ln in own.stdout.splitlines() if not ln.startswith("Report:"))
        (w / "own-term.html").write_text(terminal_page(
            "python3 run.py --pcap my-plant.pcap",
            '<span class="cmd">$ python3 run.py --pcap my-plant.pcap</span>\n' + colour_run_output(own_text)))
        (w / "decode.html").write_text(decode_page())
        for f in w.iterdir():
            f.chmod(0o666)

        shoot(w, "report.html", "report-overview.png", 1200, 820)
        only = '<style>.summary,.section,.card:not([id="07-s7-plc-stop"]){display:none}</style></head>'
        (w / "detail.html").write_text((w / "report.html").read_text().replace("</head>", only, 1))
        (w / "detail.html").chmod(0o666)
        shoot(w, "detail.html", "report-detail.png", 1200, 525)
        shoot(w, "own.html", "report-your-capture.png", 1200, 900)
        shoot(w, "term.html", "terminal.png", 1100, 470)
        shoot(w, "own-term.html", "terminal-your-capture.png", 1100, 250)
        shoot(w, "decode.html", "s7-plc-stop-bytes.png", 1100, 365)
    print("pictures in docs/images/")


if __name__ == "__main__":
    main()
