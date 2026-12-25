#!/usr/bin/env python3
"""Run the detections on the sample captures (or on your own) and show what fired.

    python3 run.py                       # test every detection on every sample capture
    python3 run.py --open                # same, then open the HTML report in your browser
    python3 run.py --pcap my.pcap        # look for alerts in your own capture
    python3 run.py --docker              # always use the official Docker images
    python3 run.py --engine zeek         # only one engine

Test mode prints a pass/fail table. A sample passes when the detections that fired are exactly the
ones listed for it in detections.json: each attack sample must trigger its detection, and the
normal-operations sample must trigger nothing.

Both modes write output/report.html (open it in a browser) and output/results.md.

Needs only Python 3.9+ (no packages) plus Suricata 7 and/or Zeek 7, or Docker.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "samples"
RULES = ROOT / "rules" / "suricata" / "ics-detections.rules"
ZEEK_PKG = ROOT / "zeek" / "ics-detections"
SURICATA_IMAGE = "jasonish/suricata:7.0"
ZEEK_IMAGE = "zeek/zeek:7.0"

SITE_VARS = {
    # site.json name: (Zeek variable, kind)
    "OT_DEVICES": ("ot_devices", "subnet"),
    "ICS_CLIENTS": ("ics_clients", "subnet"),
    "MODBUS_WRITERS": ("modbus_writers", "addr"),
    "DNP3_MASTERS": ("dnp3_masters", "addr"),
    "ENG_STATIONS": ("eng_stations", "addr"),
}

# Fields kept from each engine's alert when the alert is shown in docs/example-alerts.md.
SURICATA_KEEP = ["timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto", "alert",
                 "modbus", "dnp3"]
ZEEK_KEEP = ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "note", "msg", "sub",
             "actions", "suppress_for"]


# ------------------------------------------------------------------------------------- helpers

def load_catalog():
    cat = json.loads((ROOT / "detections.json").read_text(encoding="utf-8"))
    site = json.loads((ROOT / "config" / "site.json").read_text(encoding="utf-8"))
    return cat, site


def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def user_flag() -> list[str]:
    if hasattr(os, "getuid"):
        return ["--user", f"{os.getuid()}:{os.getgid()}"]
    return []


def trim(ev: dict, keep: list[str]) -> dict:
    out = {k: ev[k] for k in keep if k in ev}
    if "alert" in out:
        out["alert"] = {k: v for k, v in out["alert"].items() if k in
                        ("action", "signature_id", "rev", "signature", "category", "severity", "metadata")}
    return out


class Engine:
    name = ""
    image = ""
    # The Suricata image keeps its config readable only by root, so it runs as root inside the
    # container; the output folder is made world-writable for that. Zeek runs as the current user.
    run_as_user = True

    def __init__(self, use_docker: bool):
        self.docker = use_docker

    def cmd(self, args: list[str], mounts: dict[Path, str], workdir: str | None = None):
        if not self.docker:
            return args
        out = ["docker", "run", "--rm", *(user_flag() if self.run_as_user else [])]
        for host, inside in mounts.items():
            out += ["-v", f"{host}:{inside}"]
        if workdir:
            out += ["-w", workdir]
        return out + ["--entrypoint", args[0], self.image] + args[1:]

    def version(self) -> str:
        raise NotImplementedError

    def run(self, pcap: Path, site: dict, mapping: dict, out: Path) -> tuple[list[str], list[dict]]:
        raise NotImplementedError


class Suricata(Engine):
    name = "Suricata"
    image = SURICATA_IMAGE
    run_as_user = False

    @staticmethod
    def available_locally() -> bool:
        return shutil.which("suricata") is not None

    def version(self) -> str:
        r = subprocess.run(self.cmd(["suricata", "-V"], {}), capture_output=True, text=True)
        return (r.stdout.strip() or r.stderr.strip()).replace("This is Suricata version ", "Suricata ")

    def run(self, pcap, site, sid_to_id, out):
        sets = ["--set", "app-layer.protocols.modbus.enabled=yes",
                "--set", "app-layer.protocols.dnp3.enabled=yes"]
        for var in SITE_VARS:
            sets += ["--set", f"vars.address-groups.{var}=[{','.join(site[var])}]"]
        if self.docker:
            rules, capture, logdir = "/rules/ics-detections.rules", f"/pcaps/{pcap.name}", "/out"
            mounts = {RULES.parent: "/rules", pcap.parent: "/pcaps", out: "/out"}
        else:
            rules, capture, logdir, mounts = str(RULES), str(pcap), str(out), {}
        args = ["suricata", "-r", capture, "-S", rules, "-l", logdir, "-k", "none", *sets]
        r = subprocess.run(self.cmd(args, mounts), capture_output=True, text=True)
        eve = out / "eve.json"
        if r.returncode != 0 or not eve.exists():
            raise RuntimeError(f"Suricata failed on {pcap.name}:\n{r.stdout}\n{r.stderr}")
        fired, alerts = [], []
        for line in eve.read_text().splitlines():
            ev = json.loads(line)
            if ev.get("event_type") != "alert":
                continue
            a = ev["alert"]
            did = sid_to_id.get(a["signature_id"], f"unknown sid {a['signature_id']}")
            fired.append(did)
            alerts.append({"id": did, "src": ev.get("src_ip"), "dst": ev.get("dest_ip"),
                           "dport": ev.get("dest_port"), "msg": a["signature"], "raw": trim(ev, SURICATA_KEEP)})
        return sorted(set(fired)), alerts


class Zeek(Engine):
    name = "Zeek"
    image = ZEEK_IMAGE

    @staticmethod
    def available_locally() -> bool:
        return shutil.which("zeek") is not None

    def version(self) -> str:
        r = subprocess.run(self.cmd(["zeek", "--version"], {}), capture_output=True, text=True)
        return r.stdout.strip().replace("zeek version ", "Zeek ")

    @staticmethod
    def site_file(site: dict) -> str:
        lines = ["# Generated by run.py from config/site.json"]
        for var, (name, _kind) in SITE_VARS.items():
            if site[var]:
                lines.append(f"redef ICSDetections::{name} += {{ {', '.join(site[var])} }};")
        return "\n".join(lines) + "\n"

    def run(self, pcap, site, note_to_id, out):
        (out / "site.zeek").write_text(self.site_file(site))
        if self.docker:
            mounts = {ZEEK_PKG: "/pkg", pcap.parent: "/pcaps", out: "/out"}
            args = ["zeek", "-C", "-r", f"/pcaps/{pcap.name}", "/pkg", "/out/site.zeek", "LogAscii::use_json=T"]
            cmd, cwd = self.cmd(args, mounts, workdir="/out"), None
        else:
            cmd = ["zeek", "-C", "-r", str(pcap), str(ZEEK_PKG), str(out / "site.zeek"), "LogAscii::use_json=T"]
            cwd = out
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
        if r.returncode != 0:
            raise RuntimeError(f"Zeek failed on {pcap.name}:\n{r.stdout}\n{r.stderr}")
        fired, alerts = [], []
        notice = out / "notice.log"
        if notice.exists():
            for line in notice.read_text().splitlines():
                ev = json.loads(line)
                did = note_to_id.get(ev.get("note"), f"unknown notice {ev.get('note')}")
                fired.append(did)
                alerts.append({"id": did, "src": ev.get("id.orig_h") or ev.get("src"),
                               "dst": ev.get("id.resp_h") or ev.get("dst"), "dport": ev.get("id.resp_p"),
                               "msg": ev.get("msg"), "raw": trim(ev, ZEEK_KEEP)})
        return sorted(set(fired)), alerts


def unique_alerts(alerts: list[dict]) -> list[dict]:
    """One line per detection, source and destination."""
    seen, out = set(), []
    for a in alerts:
        key = (a["id"], a["src"], a["dst"])
        if key not in seen:
            seen.add(key)
            out.append(a)
    return out


# ------------------------------------------------------------------------------------- text reports

SAMPLE_TEXT = {
    "00-normal-operations.pcap": "A normal day: HMIs poll a Modbus PLC and change one setpoint, the SCADA master reads the DNP3 RTU, and an HMI and the engineering workstation read S7 data. Nothing here should raise an alert.",
    "01-modbus-write-from-unknown-host.pcap": "An unregistered laptop on the supervisory network reads a setpoint, then writes two registers on the Modbus PLC.",
    "02-modbus-force-listen-only.pcap": "An unregistered laptop sends Modbus Diagnostics sub-function 4. The PLC goes silent and does not reply.",
    "03-modbus-device-id-scan.pcap": "An unregistered laptop asks the Modbus PLC for its vendor, model and firmware version.",
    "04-dnp3-cold-restart.pcap": "The real SCADA master reads the RTU, then sends a cold restart.",
    "05-dnp3-operate-from-unknown-host.pcap": "An unregistered laptop sends a DNP3 Direct Operate (close a breaker) to the RTU.",
    "06-dnp3-disable-unsolicited.pcap": "An unregistered laptop tells the RTU to stop reporting events on its own.",
    "07-s7-plc-stop.pcap": "An unregistered laptop connects to the Siemens PLC and sends PLC STOP.",
    "08-s7-program-download.pcap": "The engineering workstation downloads a program block (OB1) to the Siemens PLC. Legitimate, but OTCC asks you to detect it.",
    "09-s7-program-upload.pcap": "An unregistered laptop copies a program block (OB1) out of the Siemens PLC.",
    "10-modbus-read-from-office-network.pcap": "A laptop on the office network reads registers from the Modbus PLC. It only reads, but it should not be able to reach the PLC at all.",
}


def write_markdown(path: Path, cat: dict, results: list[dict], engines: list[str], versions: dict, test_mode: bool):
    by_id = {d["id"]: d for d in cat["detections"]}
    out = ["# Test results" if test_mode else "# Alerts in your captures", ""]
    if test_mode:
        out += ["Generated by `python3 run.py`. Each sample capture is run through each engine. A sample passes when",
                "exactly the expected detections fire: attack samples trigger their detection, and the normal sample",
                "triggers nothing. The same results as a page: [report.html](report.html) (download and open it).", ""]
    else:
        out += ["Generated by `python3 run.py --pcap ...`.", ""]
    out += ["Engines: " + ", ".join(versions[e] for e in engines), ""]
    if test_mode:
        head = "| Sample | Expected | " + " | ".join(engines) + " | Result |"
        out += [head, "|" + "---|" * (3 + len(engines))]
        for r in results:
            exp = ", ".join(r["expected"]) or "nothing"
            cells = [", ".join(r[e]["fired"]) or "nothing" for e in engines]
            out.append(f"| `{r['sample']}` | {exp} | " + " | ".join(cells) + f" | {'PASS' if r['ok'] else 'FAIL'} |")
    else:
        head = "| Capture | " + " | ".join(engines) + " |"
        out += [head, "|" + "---|" * (1 + len(engines))]
        for r in results:
            out.append(f"| `{r['sample']}` | " + " | ".join(", ".join(r[e]["fired"]) or "nothing" for e in engines) + " |")
    out += ["", "## Alerts", ""]
    for r in results:
        lines = []
        for e in engines:
            for a in unique_alerts(r[e]["alerts"]):
                lines.append(f"- {e}: **{a['id']}** {a['src']} → {a['dst']} ({a['msg']})")
        if lines:
            out += [f"**`{r['sample']}`**", ""] + lines + [""]
    out += ["## What each detection means", ""]
    for d in cat["detections"]:
        out.append(f"- **{d['id']} {d['title']}:** {d['why']}")
    unknown = sorted({x for r in results for e in engines for x in r[e]["fired"] if x not in by_id})
    if unknown:
        out += ["", "Alerts from outside the catalog: " + ", ".join(unknown)]
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def write_example_alerts(path: Path, cat: dict, results: list[dict], engines: list[str], versions: dict):
    """One real alert per detection and engine, as the engines wrote them (a few fields trimmed)."""
    out = ["# Example alerts", "",
           "This is what each detection looks like in the engines' own logs: Suricata writes alerts to `eve.json`,",
           "Zeek writes notices to `notice.log`. These came from running the sample captures with",
           f"{' and '.join(versions[e] for e in engines)}. Random fields (flow and connection IDs) are left out.",
           "", "Generated by `python3 run.py --docs`.", ""]
    for d in cat["detections"]:
        out += [f"## {d['id']} {d['title']}", "", d["why"], ""]
        for e in engines:
            first = next((a for r in results for a in r[e]["alerts"] if a["id"] == d["id"]), None)
            if first is None:
                continue
            log = "eve.json" if e == "Suricata" else "notice.log"
            out += [f"**{e}** (`{log}`)", "", "```json", json.dumps(first["raw"], indent=2), "```", ""]
    path.write_text("\n".join(out), encoding="utf-8")


# ------------------------------------------------------------------------------------- HTML report

CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}
header{background:#14304f;color:#fff;padding:24px 32px}header h1{margin:0 0 6px;font-size:24px}
header p{margin:0;opacity:.85}main{max-width:1100px;margin:0 auto;padding:24px 20px}
h2.section{font-size:18px;margin:26px 0 12px}
.summary{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}.box{background:#fff;border-radius:10px;
padding:14px 18px;box-shadow:0 1px 3px rgba(0,0,0,.08);min-width:150px}.box b{font-size:26px;display:block}
.card{background:#fff;border-radius:10px;padding:16px 20px;margin-bottom:14px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.card h2{font-size:17px;margin:0 0 4px}.desc{color:#4a5568;margin:0 0 10px;font-size:14px}
.pass{color:#137333;font-weight:700}.fail{color:#b3261e;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-top:1px solid #e3e6ea;padding:7px 8px;
text-align:left;vertical-align:top}th{color:#4a5568;font-weight:600}.card th{width:130px}
.overview th{background:#eef2f7;border-top:0}.overview td code{font-size:13px;white-space:nowrap}
.tag{display:inline-block;background:#eef2f7;border-radius:6px;padding:1px 7px;margin:1px 3px 1px 0;font-size:12px;
white-space:nowrap}.tag.long{white-space:normal}.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
.tag.hit{background:#fde7e4;color:#8c1d18;font-weight:600}
.ar{direction:rtl;text-align:right;color:#4a5568;font-size:15px;margin-top:4px;
font-family:"Noto Naskh Arabic","Noto Sans Arabic","Segoe UI",Tahoma,sans-serif}
.none{color:#6b7280}code{background:#eef2f7;border-radius:4px;padding:1px 5px}
.alert{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;color:#1d2330;overflow-wrap:anywhere}
.card h2 code{overflow-wrap:anywhere}
@media (max-width:700px){header{padding:18px 16px}header h1{font-size:20px}main{padding:16px 10px}
.box{min-width:0;flex:1;padding:10px 12px}.box b{font-size:22px}.card{padding:12px}
.card th{width:auto;min-width:70px}.overview td code{white-space:normal;overflow-wrap:anywhere;font-size:12px}
td,th{padding:6px 5px}table{font-size:13px}.ar{font-size:14px}
.overview td,.overview th{padding:5px 3px}.overview .tag{padding:1px 4px;font-size:11px}.overview td{font-size:12px}}
footer{color:#6b7280;font-size:13px;padding:10px 20px 30px;max-width:1100px;margin:0 auto}
@page{size:A4;margin:16mm 14mm}
@media print{body{background:#fff}header,.tag,.overview th{-webkit-print-color-adjust:exact;print-color-adjust:exact}
header{padding:14px 18px;border-radius:8px}main{max-width:none;padding:12px 0}footer{padding:8px 0}
.card{box-shadow:none;border:1px solid #d5dae1;break-inside:avoid;page-break-inside:avoid}
.scroll{overflow:visible}tr{break-inside:avoid;page-break-inside:avoid}h2.section{break-after:avoid}}
"""


def write_html(path: Path, cat: dict, results: list[dict], engines: list[str], versions: dict, test_mode: bool):
    by_id = {d["id"]: d for d in cat["detections"]}
    e = html.escape

    def tags(ids, hit=False):
        if not ids:
            return '<span class="none">nothing</span>'
        return "".join(f'<span class="tag{" hit" if hit else ""}">{e(i)}</span>' for i in ids)

    def explain(did):
        d = by_id.get(did)
        if d is None:
            return f"<tr><th>{e(did)}</th><td>Not in detections.json.</td></tr>"
        attack = ", ".join(f'{a["id"]} {a["name"]}' for a in d["attack"])
        return (f'<tr><th>{e(did)}</th><td><b>{e(d["title"])}</b><br>{e(d["why"])}'
                f'<div class="ar">{e(d["why_ar"])}</div>'
                f'<div style="margin-top:6px"><span class="tag long">ATT&amp;CK for ICS: {e(attack)}</span>'
                f'<span class="tag long">OTCC: {e(", ".join(d["otcc"]))}</span></div>'
                f'<div class="desc" style="margin:6px 0 0">False positives: '
                f'{e(d["false_positives"])}</div></td></tr>')

    title = "which rule fired on which sample" if test_mode else "alerts in your captures"
    parts = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ics-detections: {title}</title>
<style>{CSS}</style></head><body><header><h1>ics-detections: {title}</h1>
<p>Every capture was run through {e(' and '.join(versions[x] for x in engines))}.</p></header><main>"""]

    if test_mode:
        passed = sum(r["ok"] for r in results)
        parts.append(f"""<div class="summary"><div class="box"><b class="{'pass' if passed == len(results) else 'fail'}">
{passed} / {len(results)}</b>samples passed</div><div class="box"><b>{len(cat['detections'])}</b>detections</div>
<div class="box"><b>{len(engines)}</b>engine{'s' if len(engines) > 1 else ''}</div></div>""")
    else:
        total = sum(len(unique_alerts(r[x]["alerts"])) for r in results for x in engines)
        parts.append(f"""<div class="summary"><div class="box"><b>{len(results)}</b>capture{'s' if len(results) > 1 else ''}</div>
<div class="box"><b class="{'fail' if total else 'pass'}">{total}</b>distinct alerts</div></div>""")

    # Overview table
    cols = "".join(f"<th>{e(x)}</th>" for x in engines)
    parts.append(f'<div class="card scroll"><table class="overview"><tr><th>{"Sample" if test_mode else "Capture"}</th>'
                 + ("<th>Expected</th>" if test_mode else "") + cols + ("<th>Result</th>" if test_mode else "") + "</tr>")
    for r in results:
        row = f'<tr><td><code>{e(r["sample"])}</code></td>'
        if test_mode:
            row += f"<td>{tags(r['expected'])}</td>"
        row += "".join(f"<td>{tags(r[x]['fired'], hit=True)}</td>" for x in engines)
        if test_mode:
            row += f'<td>{"<span class=pass>PASS</span>" if r["ok"] else "<span class=fail>FAIL</span>"}</td>'
        parts.append(row + "</tr>")
    parts.append("</table></div><h2 class=section>Details</h2>")

    for r in results:
        if test_mode:
            status = '<span class="pass">PASS</span>' if r["ok"] else '<span class="fail">FAIL</span>'
            parts.append(f'<div class="card" id="{e(Path(r["sample"]).stem)}"><h2>{status} &nbsp;<code>{e(r["sample"])}</code></h2>'
                         f'<p class="desc">{e(SAMPLE_TEXT.get(r["sample"], ""))}</p><table>'
                         f'<tr><th>Expected</th><td>{tags(r["expected"])}</td></tr>')
        else:
            parts.append(f'<div class="card"><h2><code>{e(r["sample"])}</code></h2><table>')
        for en in engines:
            parts.append(f'<tr><th>{e(en)} fired</th><td>{tags(r[en]["fired"], hit=True)}</td></tr>')
        lines = [(en, a) for en in engines for a in unique_alerts(r[en]["alerts"])]
        if lines:
            rows = "<br>".join(f'{e(en)}: {e(str(a["src"]))} &rarr; {e(str(a["dst"]))}:{e(str(a["dport"]))} '
                               f'&nbsp;{e(a["msg"] or "")}' for en, a in lines)
            parts.append(f'<tr><th>Alerts</th><td class="alert">{rows}</td></tr>')
        shown = r["expected"] if test_mode else sorted({x for en in engines for x in r[en]["fired"]})
        for did in shown:
            parts.append(explain(did))
        parts.append("</table></div>")
    parts.append(f"""</main><footer>Generated by <code>python3 run.py</code>. The sample captures are synthetic
recordings of a fictional plant, made by <code>scripts/make_samples.py</code>. {e(cat['attack_version'])}. OTCC
references are this project's own suggestions, not an official NCA mapping.</footer></body></html>""")
    path.write_text("".join(parts), encoding="utf-8")


# ------------------------------------------------------------------------------------- main

def ensure_image(image: str):
    """Download a Docker image on first use, showing Docker's progress."""
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0:
        return
    print(f"Downloading {image} (first run only, this can take a few minutes)...")
    subprocess.run(["docker", "pull", image], check=True)


def pick_engines(wanted: list[str], force_docker: bool, strict: bool, sid_to_id: dict, note_to_id: dict):
    have_docker = None
    engines: list[tuple[Engine, dict]] = []
    for name in wanted:
        cls, mapping = (Suricata, sid_to_id) if name == "suricata" else (Zeek, note_to_id)
        if not force_docker and cls.available_locally():
            engines.append((cls(False), mapping))
            continue
        if have_docker is None:
            have_docker = docker_ok()
        if have_docker:
            ensure_image(cls.image)
            engines.append((cls(True), mapping))
        else:
            msg = f"{cls.name} is not installed and Docker is not running, so {cls.name} was skipped."
            if strict:
                raise SystemExit("ERROR: " + msg)
            print("NOTE: " + msg)
    return engines


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", type=Path, action="append", metavar="FILE",
                    help="look for alerts in your own capture instead of testing the samples (repeatable)")
    ap.add_argument("--engine", choices=["both", "suricata", "zeek"], default="both")
    ap.add_argument("--docker", action="store_true", help="always run the engines from their Docker images")
    ap.add_argument("--out", type=Path, default=ROOT / "output", help="where to write the report (default: output/)")
    ap.add_argument("--docs", action="store_true", help="write the report into docs/ (used to refresh the repository)")
    ap.add_argument("--strict", action="store_true", help="fail if an engine is not available (used by CI)")
    ap.add_argument("--open", action="store_true", help="open the HTML report when done")
    args = ap.parse_args(argv)

    cat, site = load_catalog()
    sid_to_id = {sid: d["id"] for d in cat["detections"] for sid in d["suricata_sids"]}
    note_to_id = {d["zeek_notice"]: d["id"] for d in cat["detections"]}
    expected = {}
    for d in cat["detections"]:
        for s in d["samples"]:
            expected.setdefault(s, []).append(d["id"])

    test_mode = not args.pcap
    if test_mode:
        pcaps = sorted(SAMPLES.glob("*.pcap"))
    else:
        pcaps = [p.resolve() for p in args.pcap]
        missing = [str(p) for p in pcaps if not p.is_file()]
        if missing:
            print("File not found: " + ", ".join(missing), file=sys.stderr)
            return 2

    wanted = ["suricata", "zeek"] if args.engine == "both" else [args.engine]
    engines = pick_engines(wanted, args.docker, args.strict, sid_to_id, note_to_id)
    if not engines:
        print("Nothing to run. Install Suricata or Zeek, or start Docker. See docs/getting-started.md.",
              file=sys.stderr)
        return 2

    versions = {en.name: en.version() + (" (Docker)" if en.docker else "") for en, _ in engines}
    names = [en.name for en, _ in engines]
    print("Engines: " + ", ".join(versions[n] for n in names) + "\n")

    results = []
    with tempfile.TemporaryDirectory(prefix="ics-detections-") as tmp:
        for i, pcap in enumerate(pcaps):
            row = {"sample": pcap.name, "expected": sorted(expected.get(pcap.name, [])) if test_mode else None}
            ok = True
            for en, mapping in engines:
                out = Path(tmp) / f"{i:03d}-{en.name}"
                out.mkdir()
                os.chmod(out, 0o777)
                fired, alerts = en.run(pcap, site, mapping, out)
                row[en.name] = {"fired": fired, "alerts": alerts}
                ok &= fired == row["expected"]
            row["ok"] = ok if test_mode else None
            results.append(row)

    w = max(len(r["sample"]) for r in results)
    if test_mode:
        header = f"{'Sample':<{w}}  {'Expected':<10}" + "".join(f"  {n:<20}" for n in names) + "  Result"
        print(header)
        print("-" * len(header))
        for r in results:
            line = f"{r['sample']:<{w}}  {(', '.join(r['expected']) or '-'):<10}"
            line += "".join(f"  {(', '.join(r[n]['fired']) or '-'):<20}" for n in names)
            print(line + ("  PASS" if r["ok"] else "  FAIL"))
        passed = sum(r["ok"] for r in results)
        print(f"\n{passed} of {len(results)} samples passed.")
        code = 0 if passed == len(results) else 1
    else:
        by_id = {d["id"]: d for d in cat["detections"]}
        for r in results:
            print(r["sample"])
            lines = [(n, a) for n in names for a in unique_alerts(r[n]["alerts"])]
            if not lines:
                print("  no alerts")
            for n, a in lines:
                title = by_id[a["id"]]["title"] if a["id"] in by_id else ""
                print(f"  {n:<8} {a['id']}  {a['src']} -> {a['dst']}:{a['dport']}  {title}")
            print()
        code = 0

    out_dir = ROOT / "docs" if args.docs else args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    write_markdown(out_dir / "results.md", cat, results, names, versions, test_mode)
    report = out_dir / "report.html"
    write_html(report, cat, results, names, versions, test_mode)
    if args.docs and test_mode:
        write_example_alerts(out_dir / "example-alerts.md", cat, results, names, versions)
    print(f"Report: {report}")
    if args.open:
        import webbrowser
        webbrowser.open(report.resolve().as_uri())
    return code


if __name__ == "__main__":
    sys.exit(main())
