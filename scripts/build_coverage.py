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
        "| ID | Detection | ATT&CK for ICS | OTCC |",
        "|---|---|---|---|",
    ]
    for d in dets:
        attack = "<br>".join(f"{a['id']} {a['name']}" for a in d["attack"])
        out.append(f"| {d['id']} | {d['title']} | {attack} | {', '.join(d['otcc'])} |")

    out += ["", "## Evidence", "",
            "Each detection is proven by a sample capture: running `python3 run.py` shows it fires there and stays "
            "quiet on the normal-day capture. Latest run: [results.md](results.md).", "",
            "| ID | Protocol | Sample capture |", "|---|---|---|"]
    for d in dets:
        sample = "<br>".join(f"[`{s}`](../samples/{s})" for s in d["samples"])
        out.append(f"| {d['id']} | {d['protocol']} | {sample} |")

    out += ["", "## By ATT&CK for ICS technique", "", "| Technique | Detections |", "|---|---|"]
    techs: dict[tuple[str, str], list[str]] = {}
    for d in dets:
        for a in d["attack"]:
            techs.setdefault((a["id"], a["name"]), []).append(d["id"])
    for (tid, name), ids in sorted(techs.items()):
        out.append(f"| {tid} {name} | {', '.join(ids)} |")
    out += ["", "To see these on the ATT&CK for ICS matrix, open the [MITRE ATT&CK Navigator]"
            "(https://mitre-attack.github.io/attack-navigator/), choose **Open Existing Layer**, then "
            "**Upload from local** and pick [`attack-navigator-layer.json`](attack-navigator-layer.json).",
            "", "![The coverage layer in the ATT&CK Navigator](images/attack-navigator.png)"]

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
            "", "MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Technique IDs and names: "
            "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE "
            "Corporation. License: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/", ""]
    (ROOT / "docs" / "coverage.md").write_text("\n".join(out), encoding="utf-8")
    print("wrote docs/coverage.md")
    write_navigator_layer(cat, techs)


def write_navigator_layer(cat: dict, techs: dict):
    """A layer file for the MITRE ATT&CK Navigator that colours the techniques these detections cover."""
    titles = {d["id"]: d["title"] for d in cat["detections"]}
    layer = {
        "name": "ics-detections coverage",
        "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": "20"},
        "domain": "ics-attack",
        "description": "Techniques covered by the ics-detections Suricata rules and Zeek scripts. "
                       "Generated from detections.json by scripts/build_coverage.py.",
        "techniques": [
            {"techniqueID": tid, "score": len(ids), "color": "#d94f3d", "enabled": True,
             "comment": "; ".join(f"{i} {titles[i]}" for i in ids)}
            for (tid, _name), ids in sorted(techs.items())
        ],
        "gradient": {"colors": ["#f4b6ad", "#d94f3d"], "minValue": 0, "maxValue": 2},
        "legendItems": [{"label": "Covered by at least one detection", "color": "#d94f3d"}],
        "showTacticRowBackground": True,
        "selectSubtechniquesWithParent": False,
    }
    (ROOT / "docs" / "attack-navigator-layer.json").write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
    print("wrote docs/attack-navigator-layer.json")


if __name__ == "__main__":
    main()
