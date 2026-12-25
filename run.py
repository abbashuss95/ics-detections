#!/usr/bin/env python3
"""Run every detection against every sample capture and show what fired.

    python3 run.py                 # uses Suricata and Zeek if installed, otherwise Docker
    python3 run.py --docker        # always use the official Docker images
    python3 run.py --engine zeek   # only one engine

It prints a pass/fail table and writes output/report.html (open it in a browser) and
output/results.md. A sample passes when the detections that fired are exactly the ones listed for
it in detections.json: the attack samples must trigger their detection, and the normal-operations
sample must trigger nothing.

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

ZEEK_REDEFS = {
    "OT_DEVICES": ("ot_devices", "subnet"),
    "ICS_CLIENTS": ("ics_clients", "subnet"),
    "MODBUS_WRITERS": ("modbus_writers", "addr"),
    "DNP3_MASTERS": ("dnp3_masters", "addr"),
    "ENG_STATIONS": ("eng_stations", "addr"),
}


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


class Engine:
    name = ""

    def __init__(self, use_docker: bool):
        self.docker = use_docker

    # The Suricata image keeps its config readable only by root, so it runs as root inside the
    # container; the output folder is made world-writable for that. Zeek runs as the current user.
    run_as_user = True

    def cmd(self, args: list[str], mounts: dict[Path, str], image: str, workdir: str | None = None):
        if not self.docker:
            return args
        out = ["docker", "run", "--rm", *(user_flag() if self.run_as_user else [])]
        for host, inside in mounts.items():
            out += ["-v", f"{host}:{inside}"]
        if workdir:
            out += ["-w", workdir]
        return out + ["--entrypoint", args[0], image] + args[1:]


class Suricata(Engine):
    name = "Suricata"
    run_as_user = False

    @staticmethod
    def available_locally() -> bool:
        return shutil.which("suricata") is not None

    def version(self) -> str:
        r = subprocess.run(self.cmd(["suricata", "-V"], {}, SURICATA_IMAGE), capture_output=True, text=True)
        return (r.stdout.strip() or r.stderr.strip()).replace("This is Suricata version ", "Suricata ")

    def run(self, pcap: Path, site: dict, sid_to_id: dict, out: Path) -> tuple[list[str], list[dict]]:
        sets = ["--set", "app-layer.protocols.modbus.enabled=yes",
                "--set", "app-layer.protocols.dnp3.enabled=yes"]
        for var in ZEEK_REDEFS:
            sets += ["--set", f"vars.address-groups.{var}=[{','.join(site[var])}]"]
        if self.docker:
            rules, sample, logdir = "/rules/ics-detections.rules", f"/samples/{pcap.name}", "/out"
            mounts = {RULES.parent: "/rules", SAMPLES: "/samples", out: "/out"}
        else:
            rules, sample, logdir, mounts = str(RULES), str(pcap), str(out), {}
        args = ["suricata", "-r", sample, "-S", rules, "-l", logdir, "-k", "none", *sets]
        r = subprocess.run(self.cmd(args, mounts, SURICATA_IMAGE), capture_output=True, text=True)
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
            alerts.append({"id": did, "src": ev.get("src_ip"), "dst": ev.get("dest_ip"), "msg": a["signature"]})
        return sorted(set(fired)), alerts


class Zeek(Engine):
    name = "Zeek"

    @staticmethod
    def available_locally() -> bool:
        return shutil.which("zeek") is not None

    def version(self) -> str:
        r = subprocess.run(self.cmd(["zeek", "--version"], {}, ZEEK_IMAGE), capture_output=True, text=True)
        return r.stdout.strip().replace("zeek version ", "Zeek ")

    @staticmethod
    def site_file(site: dict) -> str:
        lines = ["# Generated by run.py from config/site.json"]
        for var, (name, _kind) in ZEEK_REDEFS.items():
            if site[var]:
                lines.append(f"redef ICSDetections::{name} += {{ {', '.join(site[var])} }};")
        return "\n".join(lines) + "\n"

    def run(self, pcap: Path, site: dict, note_to_id: dict, out: Path) -> tuple[list[str], list[dict]]:
        (out / "site.zeek").write_text(self.site_file(site))
        if self.docker:
            mounts = {ZEEK_PKG: "/pkg", SAMPLES: "/samples", out: "/out"}
            args = ["zeek", "-C", "-r", f"/samples/{pcap.name}", "/pkg", "/out/site.zeek", "LogAscii::use_json=T"]
            cmd = self.cmd(args, mounts, ZEEK_IMAGE, workdir="/out")
            cwd = None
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
                               "dst": ev.get("id.resp_h") or ev.get("dst"), "msg": ev.get("msg")})
        return sorted(set(fired)), alerts


# ------------------------------------------------------------------------------------- reports

def write_markdown(path: Path, cat: dict, results: list[dict], engines: list[str], versions: dict):
    by_id = {d["id"]: d for d in cat["detections"]}
    out = ["# Test results", "",
           "Generated by `python3 run.py`. Each sample capture is run through each engine. A sample passes when",
           "exactly the expected detections fire: attack samples trigger their detection, and the normal sample",
           "triggers nothing.", "",
           "Engines: " + ", ".join(versions[e] for e in engines), ""]
    head = "| Sample | Expected | " + " | ".join(engines) + " | Result |"
    out += [head, "|" + "---|" * (3 + len(engines))]
    for r in results:
        exp = ", ".join(r["expected"]) or "nothing"
        cells = [", ".join(r[e]["fired"]) or "nothing" for e in engines]
        out.append(f"| `{r['sample']}` | {exp} | " + " | ".join(cells) + f" | {'PASS' if r['ok'] else 'FAIL'} |")
    out += ["", "## What each detection means", ""]
    for d in cat["detections"]:
        out.append(f"- **{d['id']} {d['title']}:** {d['why']}")
    unknown = sorted({x for r in results for e in engines for x in r[e]["fired"] if x not in by_id})
    if unknown:
        out += ["", "Unexpected alerts from outside the catalog: " + ", ".join(unknown)]
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}
header{background:#14304f;color:#fff;padding:24px 32px}header h1{margin:0 0 6px;font-size:24px}
header p{margin:0;opacity:.85}main{max-width:1100px;margin:0 auto;padding:24px 20px}
.summary{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}.box{background:#fff;border-radius:10px;
padding:14px 18px;box-shadow:0 1px 3px rgba(0,0,0,.08);min-width:150px}.box b{font-size:26px;display:block}
.card{background:#fff;border-radius:10px;padding:16px 20px;margin-bottom:14px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.card h2{font-size:17px;margin:0 0 4px}.desc{color:#4a5568;margin:0 0 10px;font-size:14px}
.pass{color:#137333;font-weight:700}.fail{color:#b3261e;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-top:1px solid #e3e6ea;padding:7px 8px;
text-align:left;vertical-align:top}th{color:#4a5568;font-weight:600}.tag{display:inline-block;background:#eef2f7;
border-radius:6px;padding:1px 7px;margin:1px 3px 1px 0;font-size:12px}.ar{direction:rtl;text-align:right;color:#4a5568;
font-size:14px;margin-top:4px}.none{color:#6b7280}code{background:#eef2f7;border-radius:4px;padding:1px 5px}
footer{color:#6b7280;font-size:13px;padding:10px 20px 30px;max-width:1100px;margin:0 auto}
"""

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


def write_html(path: Path, cat: dict, results: list[dict], engines: list[str], versions: dict):
    by_id = {d["id"]: d for d in cat["detections"]}
    e = html.escape
    passed = sum(r["ok"] for r in results)

    def tags(ids):
        if not ids:
            return '<span class="none">nothing</span>'
        return "".join(f'<span class="tag">{e(i)}</span>' for i in ids)

    parts = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ics-detections test report</title>
<style>{CSS}</style></head><body><header><h1>ics-detections: which rule fired on which sample</h1>
<p>Every sample capture was run through {e(' and '.join(versions[x] for x in engines))}.</p></header><main>
<div class="summary"><div class="box"><b class="{'pass' if passed == len(results) else 'fail'}">{passed} / {len(results)}</b>samples passed</div>
<div class="box"><b>{len(cat['detections'])}</b>detections</div><div class="box"><b>{len(engines)}</b>engine{'s' if len(engines) > 1 else ''}</div></div>"""]
    for r in results:
        status = '<span class="pass">PASS</span>' if r["ok"] else '<span class="fail">FAIL</span>'
        parts.append(f'<div class="card"><h2>{status} &nbsp;<code>{e(r["sample"])}</code></h2>'
                     f'<p class="desc">{e(SAMPLE_TEXT.get(r["sample"], ""))}</p><table>'
                     f'<tr><th>Expected</th><td>{tags(r["expected"])}</td></tr>')
        for en in engines:
            parts.append(f'<tr><th>{e(en)} fired</th><td>{tags(r[en]["fired"])}</td></tr>')
        for did in r["expected"]:
            d = by_id[did]
            attack = ", ".join(f'{a["id"]} {a["name"]}' for a in d["attack"])
            parts.append(f'<tr><th>{e(did)}</th><td><b>{e(d["title"])}</b><br>{e(d["why"])}'
                         f'<div class="ar">{e(d["why_ar"])}</div>'
                         f'<div style="margin-top:6px"><span class="tag">ATT&amp;CK for ICS: {e(attack)}</span>'
                         f'<span class="tag">OTCC: {e(", ".join(d["otcc"]))}</span></div>'
                         f'<div class="desc" style="margin:6px 0 0">False positives: {e(d["false_positives"])}</div></td></tr>')
        parts.append("</table></div>")
    parts.append(f"""</main><footer>Generated by <code>python3 run.py</code>. Samples are synthetic captures of a
fictional plant, made by <code>scripts/make_samples.py</code>. {e(cat['attack_version'])}. OTCC references are this
project's own suggestions, not an official NCA mapping.</footer></body></html>""")
    path.write_text("".join(parts), encoding="utf-8")


# ------------------------------------------------------------------------------------- main

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engine", choices=["both", "suricata", "zeek"], default="both")
    ap.add_argument("--docker", action="store_true", help="always run the engines from their Docker images")
    ap.add_argument("--out", type=Path, default=ROOT / "output", help="where to write the report (default: output/)")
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

    wanted = ["suricata", "zeek"] if args.engine == "both" else [args.engine]
    have_docker = None
    engines: list[tuple[Engine, dict]] = []
    for name in wanted:
        cls, mapping = (Suricata, sid_to_id) if name == "suricata" else (Zeek, note_to_id)
        if not args.docker and cls.available_locally():
            engines.append((cls(False), mapping))
            continue
        if have_docker is None:
            have_docker = docker_ok()
        if have_docker:
            engines.append((cls(True), mapping))
        else:
            msg = f"{cls.name} is not installed and Docker is not running, so {cls.name} was skipped."
            if args.strict:
                print("ERROR: " + msg, file=sys.stderr)
                return 2
            print("NOTE: " + msg)
    if not engines:
        print("Nothing to run. Install Suricata or Zeek, or start Docker. See README.md.", file=sys.stderr)
        return 2

    versions = {en.name: en.version() + (" (Docker)" if en.docker else "") for en, _ in engines}
    names = [en.name for en, _ in engines]
    print("Engines: " + ", ".join(versions[n] for n in names) + "\n")

    results = []
    with tempfile.TemporaryDirectory(prefix="ics-detections-") as tmp:
        for pcap in sorted(SAMPLES.glob("*.pcap")):
            row = {"sample": pcap.name, "expected": sorted(expected.get(pcap.name, []))}
            ok = True
            for en, mapping in engines:
                out = Path(tmp) / f"{pcap.stem}-{en.name}"
                out.mkdir()
                os.chmod(out, 0o777)
                fired, alerts = en.run(pcap, site, mapping, out)
                row[en.name] = {"fired": fired, "alerts": alerts}
                ok &= fired == row["expected"]
            row["ok"] = ok
            results.append(row)

    w = max(len(r["sample"]) for r in results)
    header = f"{'Sample':<{w}}  {'Expected':<10}" + "".join(f"  {n:<20}" for n in names) + "  Result"
    print(header)
    print("-" * len(header))
    for r in results:
        line = f"{r['sample']:<{w}}  {(', '.join(r['expected']) or '-'):<10}"
        line += "".join(f"  {(', '.join(r[n]['fired']) or '-'):<20}" for n in names)
        print(line + ("  PASS" if r["ok"] else "  FAIL"))
    passed = sum(r["ok"] for r in results)
    print(f"\n{passed} of {len(results)} samples passed.")

    args.out.mkdir(parents=True, exist_ok=True)
    write_markdown(args.out / "results.md", cat, results, names, versions)
    report = args.out / "report.html"
    write_html(report, cat, results, names, versions)
    print(f"Report: {report}")
    if args.open:
        import webbrowser
        webbrowser.open(report.resolve().as_uri())
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
