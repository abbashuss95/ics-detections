# Adding or changing a detection

Every detection in this project has the same six parts. A new one is only finished when all six exist and
`python3 run.py` passes.

1. **A catalog entry** in [`detections.json`](detections.json): the next free `ICSD-0xx` id, a title, `why` in plain
   English and `why_ar` in Arabic (one or two sentences a non-specialist understands), `how`, `false_positives`,
   the MITRE ATT&CK for ICS technique(s), the OTCC subcontrol(s), the Suricata sid(s), the Zeek notice name and
   the sample file that proves it.
2. **A Suricata rule** in [`rules/suricata/ics-detections.rules`](rules/suricata/ics-detections.rules), with a one-line
   comment above it. The message starts with the id (`msg:"ICSD-011 ..."`), the sid is `91000`, then the two-digit
   id number, then one more digit (9100111 for ICSD-011), and `metadata` lists the same ATT&CK and OTCC ids as the catalog.
3. **A Zeek check** in [`zeek/ics-detections/main.zeek`](zeek/ics-detections/main.zeek): a new `Notice::Type` and a
   `NOTICE` whose message starts with the id.
4. **A sample capture** made by [`scripts/make_samples.py`](scripts/make_samples.py): add a builder function and a line
   in `SAMPLES`, then run `python3 scripts/make_samples.py`. Synthetic only: never commit captures from a real site.
5. **A line for the report** in `SAMPLE_TEXT` in [`run.py`](run.py) describing what happens in the sample.
6. **Refreshed docs:** `python3 scripts/build_coverage.py`, and if you have Docker, `python3 scripts/make_screenshots.py`
   (it also refreshes `docs/results.md`, `docs/report.html` and `docs/example-alerts.md`).

Then check:

```bash
python3 -m unittest discover -s tests   # the catalog, rules, Zeek script and samples agree
python3 run.py                          # every sample triggers exactly what it should
```

The normal-operations sample must still raise nothing. If your new rule fires on it, the rule is too broad.

## Rules of the road

- **Detections only.** No tools that send traffic to devices, no exploit code.
- **Keep it explainable.** If the plain-language `why` needs more than two sentences, the detection is probably
  doing too much.
- **Check ATT&CK IDs** on [attack.mitre.org](https://attack.mitre.org/techniques/ics/): IDs change between versions.
- **OTCC links are suggestions.** Use the subcontrol ids from the NCA OTCC-1:2022 document and keep the wording
  modest: a detection helps with a requirement, it does not satisfy it.
