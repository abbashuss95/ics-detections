# Coverage

Generated from `detections.json` by `scripts/build_coverage.py`. Do not edit by hand.

Technique IDs follow ATT&CK for ICS v20 (checked December 2026).

## Detections

| ID | Detection | ATT&CK for ICS | OTCC |
|---|---|---|---|
| ICSD-001 | Modbus write from a host that is not allowed to write | T0836 Modify Parameter<br>T1692.001 Unauthorized Message: Command Message | 2-11-1-7, 2-3-1-12 |
| ICSD-002 | Modbus 'force listen only mode' (device stops answering) | T0814 Denial of Service | 2-11-1-7 |
| ICSD-003 | Modbus device identification read from a non-engineering host | T0888 Remote System Information Discovery | 2-11-1-7 |
| ICSD-004 | DNP3 restart command (cold or warm restart) | T0816 Device Restart/Shutdown | 2-11-1-7 |
| ICSD-005 | DNP3 control command from a host that is not a DNP3 master | T1692.001 Unauthorized Message: Command Message | 2-11-1-7, 2-3-1-12 |
| ICSD-006 | DNP3 'disable unsolicited responses' | T1691.002 Block Operational Technology Message: Reporting Message | 2-11-1-7 |
| ICSD-007 | Siemens S7 PLC STOP command | T0858 Change Operating Mode | 2-11-1-7, 2-3-1-12 |
| ICSD-008 | Siemens S7 program download to a PLC | T0843 Program Download | 2-11-1-5 |
| ICSD-009 | Siemens S7 program upload from a PLC | T0845 Program Upload | 2-11-1-5 |
| ICSD-010 | Industrial protocol traffic from outside the control network | T0846 Remote System Discovery | 2-11-1-8, 2-11-1-10 |

## Evidence

Each detection is proven by a sample capture: running `python3 run.py` shows it fires there and stays quiet on the normal-day capture. Latest run: [results.md](results.md).

| ID | Protocol | Sample capture |
|---|---|---|
| ICSD-001 | Modbus/TCP | [`01-modbus-write-from-unknown-host.pcap`](../samples/01-modbus-write-from-unknown-host.pcap) |
| ICSD-002 | Modbus/TCP | [`02-modbus-force-listen-only.pcap`](../samples/02-modbus-force-listen-only.pcap) |
| ICSD-003 | Modbus/TCP | [`03-modbus-device-id-scan.pcap`](../samples/03-modbus-device-id-scan.pcap) |
| ICSD-004 | DNP3 | [`04-dnp3-cold-restart.pcap`](../samples/04-dnp3-cold-restart.pcap) |
| ICSD-005 | DNP3 | [`05-dnp3-operate-from-unknown-host.pcap`](../samples/05-dnp3-operate-from-unknown-host.pcap) |
| ICSD-006 | DNP3 | [`06-dnp3-disable-unsolicited.pcap`](../samples/06-dnp3-disable-unsolicited.pcap) |
| ICSD-007 | S7comm | [`07-s7-plc-stop.pcap`](../samples/07-s7-plc-stop.pcap) |
| ICSD-008 | S7comm | [`08-s7-program-download.pcap`](../samples/08-s7-program-download.pcap) |
| ICSD-009 | S7comm | [`09-s7-program-upload.pcap`](../samples/09-s7-program-upload.pcap) |
| ICSD-010 | Modbus/TCP, DNP3, S7comm | [`10-modbus-read-from-office-network.pcap`](../samples/10-modbus-read-from-office-network.pcap) |

## By ATT&CK for ICS technique

| Technique | Detections |
|---|---|
| T0814 Denial of Service | ICSD-002 |
| T0816 Device Restart/Shutdown | ICSD-004 |
| T0836 Modify Parameter | ICSD-001 |
| T0843 Program Download | ICSD-008 |
| T0845 Program Upload | ICSD-009 |
| T0846 Remote System Discovery | ICSD-010 |
| T0858 Change Operating Mode | ICSD-007 |
| T0888 Remote System Information Discovery | ICSD-003 |
| T1691.002 Block Operational Technology Message: Reporting Message | ICSD-006 |
| T1692.001 Unauthorized Message: Command Message | ICSD-001, ICSD-005 |

To see these on the ATT&CK for ICS matrix, open the [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose **Open Existing Layer**, then **Upload from local** and pick [`attack-navigator-layer.json`](attack-navigator-layer.json).

![The coverage layer in the ATT&CK Navigator](images/attack-navigator.png)

## By OTCC subcontrol

These links are this project's own suggestion of which OTCC-1:2022 monitoring requirements each detection helps with. They are not an official NCA mapping, and the titles are short paraphrases, not the control text. One detection does not make a site compliant: OTCC also expects the process, the people and the evidence around it.

| OTCC | What it asks (paraphrased) | Detections |
|---|---|---|
| 2-3-1-12 | Detect and analyze new sessions and command execution | ICSD-001, ICSD-005, ICSD-007 |
| 2-11-1-5 | Detect program uploads and downloads on OT assets, including SIS | ICSD-008, ICSD-009 |
| 2-11-1-7 | Detect and analyze malicious events | ICSD-001, ICSD-002, ICSD-003, ICSD-004, ICSD-005, ICSD-006, ICSD-007 |
| 2-11-1-8 | Alert when new or unauthorized devices connect | ICSD-010 |
| 2-11-1-10 | Monitor boundary access points and external connections | ICSD-010 |

## Not covered yet

- S7comm-plus (S7-1200 and S7-1500 with current firmware) and other Siemens protocols.
- EtherNet/IP and CIP, IEC 60870-5-104, IEC 61850, OPC UA, BACnet and PROFINET.
- Serial protocols (Modbus RTU, DNP3 serial), which a network sensor cannot see.
- Encrypted traffic (Modbus/TCP Security, DNP3 over TLS): only the connection itself is visible.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Technique IDs and names: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. License: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
