"""Write docs/coverage.md (ATT&CK for ICS and OTCC coverage) from detections.json.

    python3 scripts/build_coverage.py
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Short, unofficial paraphrases of the OTCC-1:2022 subcontrols referenced in detections.json, taken
# from the otcc-mapping project. Read the official NCA text before relying on them.
OTCC = {
    "2-3-1-12": "Detect and analyze new sessions and command execution",
    "2-11-1-5": "Detect program uploads and downloads on OT assets, including SIS",
    "2-11-1-7": "Detect and analyze malicious events",
    "2-11-1-8": "Alert when new or unauthorized devices connect",
    "2-11-1-10": "Monitor boundary access points and external connections",
}


def main():
    cat = json.loads((ROOT / "detections.json").read_text(encoding="utf-8"))
    dets = cat["detections"]
    out = [
        "# Coverage",
        "",
        "Generated from `detections.json` by `scripts/build_coverage.py`. Do not edit by hand.",
        "",
        f"Technique IDs follow {cat['attack_version']}.",
        "",
        "## Detections",
        "",
        "| ID | Detection | Protocol | ATT&CK for ICS | OTCC | Sample |",
        "|---|---|---|---|---|---|",
    ]
    for d in dets:
        attack = "<br>".join(f"{a['id']} {a['name']}" for a in d["attack"])
        sample = "<br>".join(f"[`{s}`](../samples/{s})" for s in d["samples"])
        out.append(f"| {d['id']} | {d['title']} | {d['protocol']} | {attack} | {', '.join(d['otcc'])} | {sample} |")

    out += ["", "## By ATT&CK for ICS technique", "", "| Technique | Detections |", "|---|---|"]
    techs: dict[tuple[str, str], list[str]] = {}
    for d in dets:
        for a in d["attack"]:
            techs.setdefault((a["id"], a["name"]), []).append(d["id"])
    for (tid, name), ids in sorted(techs.items()):
        out.append(f"| {tid} {name} | {', '.join(ids)} |")

    out += ["", "## By OTCC subcontrol", "",
            "These links are this project's own suggestion of which OTCC-1:2022 monitoring requirements each "
            "detection helps with. They are not an official NCA mapping, and the titles are short paraphrases, "
            "not the control text. One detection does not make a site compliant: OTCC also expects the process, "
            "the people and the evidence around it.", "",
            "| OTCC | What it asks (paraphrased) | Detections |", "|---|---|---|"]
    ctrls: dict[str, list[str]] = {}
    for d in dets:
        for c in d["otcc"]:
            ctrls.setdefault(c, []).append(d["id"])
    for c in sorted(ctrls, key=lambda x: [int(p) for p in x.split("-")]):
        out.append(f"| {c} | {OTCC[c]} | {', '.join(ctrls[c])} |")

    out += ["", "## Not covered yet", "",
            "- S7comm-plus (S7-1200 and S7-1500 with current firmware) and other Siemens protocols.",
            "- EtherNet/IP and CIP, IEC 60870-5-104, IEC 61850, OPC UA, BACnet and PROFINET.",
            "- Serial protocols (Modbus RTU, DNP3 serial), which a network sensor cannot see.",
            "- Encrypted traffic (Modbus/TCP Security, DNP3 over TLS): only the connection itself is visible.",
            ""]
    (ROOT / "docs" / "coverage.md").write_text("\n".join(out), encoding="utf-8")
    print("wrote docs/coverage.md")


if __name__ == "__main__":
    main()
