# Changelog

## 0.2.0 (2026-12-25)

- `run.py --pcap your.pcap`: look for alerts in your own capture, with the same explanations in the report.
- The report now opens with an overview table and shows each alert (who talked to whom).
- `run.py` downloads the Docker images with visible progress on first use.
- Step-by-step guides in English and Arabic, with small experiments to learn how the rules think.
- README: Mermaid diagrams of how it works and of the demo plant, screenshots of the report and terminal, and a
  byte-by-byte picture of an S7 PLC STOP request.
- `docs/example-alerts.md`: one real Suricata and Zeek alert per detection.
- ATT&CK Navigator layer for the coverage, CONTRIBUTING guide, issue templates, GitHub Codespaces setup.
- The report fits phone screens and prints cleanly on A4 and Letter (margins kept, cards not split across pages);
  `scripts/check_print.py` checks the printouts in CI.

## 0.1.0 (2026-12-25)

- First release: 10 detections for Modbus/TCP, DNP3 and Siemens S7comm, as Suricata 7 rules and a Zeek 7 package.
- Eleven synthetic sample captures (one per detection plus a normal day) and `run.py`, which checks that each
  sample triggers exactly what it should and writes an HTML report.
- Coverage tables for MITRE ATT&CK for ICS v20 and NCA OTCC-1:2022.
