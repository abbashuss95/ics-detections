<h1 align="center">ics-detections</h1>

<p align="center">
  <b>Suricata rules and Zeek scripts that catch dangerous commands on Modbus, DNP3 and Siemens S7, each one proven on a sample capture.</b><br>
  10 detections · MITRE ATT&amp;CK for ICS · NCA OTCC · one command to test them all
</p>

<p align="center">
  <a href="https://github.com/abbashuss95/ics-detections/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/abbashuss95/ics-detections/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Suricata 7" src="https://img.shields.io/badge/Suricata-7.0-ef6c00">
  <img alt="Zeek 7" src="https://img.shields.io/badge/Zeek-7.0-1f5fa8">
  <img alt="ATT&CK for ICS" src="https://img.shields.io/badge/ATT%26CK%20for%20ICS-v20-8e1b1b">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

---

## Try it in 2 minutes

**1. Just look (nothing to install).** Open [`docs/results.md`](docs/results.md) here on GitHub. It shows every sample
capture, which detection it should trigger, and what Suricata and Zeek actually fired. For the same thing as a page
with a plain explanation of each detection, download [`docs/report.html`](docs/report.html) and open it in a browser.

**2. Run the tests yourself (one command).** You need Python 3.9 or newer and either
[Docker](https://docs.docker.com/get-docker/) or Suricata and Zeek installed:

```bash
git clone https://github.com/abbashuss95/ics-detections.git
cd ics-detections
python3 run.py --open
```

If Suricata or Zeek is not installed, `run.py` uses their official Docker images. You get a table like this, and
`output/report.html` opens in your browser:

```text
Sample                                   Expected    Suricata              Zeek                  Result
-------------------------------------------------------------------------------------------------------
00-normal-operations.pcap                -           -                     -                     PASS
01-modbus-write-from-unknown-host.pcap   ICSD-001    ICSD-001              ICSD-001              PASS
02-modbus-force-listen-only.pcap         ICSD-002    ICSD-002              ICSD-002              PASS
...
10-modbus-read-from-office-network.pcap  ICSD-010    ICSD-010              ICSD-010              PASS

11 of 11 samples passed.
```

**3. Try your own capture.** See [Use it on your own traffic](#use-it-on-your-own-traffic).

## What is this, in plain words?

Industrial protocols like Modbus, DNP3 and S7 were designed without passwords. Anyone who can reach a PLC on the
network can tell it to write a value, restart or stop. You cannot always fix that in the device, but you can
**watch the network** and raise an alarm when a command like that appears.

[Suricata](https://suricata.io) and [Zeek](https://zeek.org) are the two free tools most OT monitoring is built on,
and many commercial OT sensors accept Suricata-style rules too. This project gives you a small, focused set of
detections for both, and for each one:

- **what it catches and why it matters**, in plain English and Arabic,
- **the MITRE ATT&CK for ICS technique** and **the NCA OTCC requirement** it helps with,
- **its usual false positives**, so you know what to tune,
- **a sample capture** that proves it fires, plus a capture of a normal day that proves it stays quiet.

## The detections

| ID | It alerts when... | ATT&CK for ICS |
|---|---|---|
| ICSD-001 | A host that is not an HMI or engineering station **writes** to a Modbus device | T0836, T1692.001 |
| ICSD-002 | Someone tells a Modbus device to **stop answering** (force listen only mode) | T0814 |
| ICSD-003 | A non-engineering host asks a Modbus device for its **vendor, model and firmware** | T0888 |
| ICSD-004 | A DNP3 RTU is told to **restart** (cold or warm) | T0816 |
| ICSD-005 | A host that is not the SCADA master sends a DNP3 **operate** command | T1692.001 |
| ICSD-006 | A host that is not the master tells an RTU to **stop reporting alarms** | T1691.002 |
| ICSD-007 | A Siemens S7 PLC receives a **STOP** command | T0858 |
| ICSD-008 | A **program is downloaded** to a Siemens S7 PLC | T0843 |
| ICSD-009 | A **program is uploaded** (copied out) from a Siemens S7 PLC | T0845 |
| ICSD-010 | A host **outside the control network** talks Modbus, DNP3 or S7 to a PLC | T0846 |

Every detection exists in both engines and they give the same results on the samples. The full explanations live
in [`detections.json`](detections.json). The coverage tables for ATT&CK for ICS and OTCC are in
[`docs/coverage.md`](docs/coverage.md), which is the page to hand to a GRC or audit team.

## How to read a rule

Here is ICSD-001 from [`rules/suricata/ics-detections.rules`](rules/suricata/ics-detections.rules), split up:

```text
alert modbus !$MODBUS_WRITERS any -> $OT_DEVICES any
  (msg:"ICSD-001 Modbus write from a host not in MODBUS_WRITERS";
   flow:established,to_server;
   modbus: access write;
   metadata:mitre_technique_id T0836, mitre_technique_id T1692.001, otcc 2-11-1-7;
   sid:9100011; rev:1;)
```

- `alert modbus`: raise an alert, looking at traffic that Suricata has understood as Modbus.
- `!$MODBUS_WRITERS any -> $OT_DEVICES any`: from any host **except** the allowed writers, to any PLC.
- `modbus: access write`: only requests that write (function codes 5, 6, 15, 16, 22, 23).
- `metadata`: the ATT&CK and OTCC references, so your SIEM can group alerts by technique.
- `sid`: the rule's unique number.

The Zeek version of the same idea is a few lines in [`zeek/ics-detections/main.zeek`](zeek/ics-detections/main.zeek):
when Zeek sees a Modbus request, it checks the function code and the sender and raises a notice.

Most of the detections are **allow lists**: they know who is supposed to send a command and alert on anyone else.
That is why they are quiet on a normal day, and why you need to tell them about your site.

## Tell it about your site

All addresses are in one file, [`config/site.json`](config/site.json):

| Name | Meaning | Demo value |
|---|---|---|
| `OT_DEVICES` | PLCs, RTUs and remote I/O | 192.168.10.0/24 |
| `ICS_CLIENTS` | networks allowed to talk industrial protocols to them | 192.168.20.0/24 |
| `MODBUS_WRITERS` | hosts allowed to write over Modbus | the two HMIs and the engineering workstation |
| `DNP3_MASTERS` | hosts allowed to send DNP3 control commands | the SCADA master |
| `ENG_STATIONS` | engineering workstations | 192.168.20.50 |

`run.py` passes these to both engines. Change them, run `python3 run.py` again, and watch which samples start to
fail: that is a quick way to see how each rule depends on them.

## Use it on your own traffic

**Suricata 7.** Turn on the Modbus and DNP3 parsers and define the five address groups in `suricata.yaml`:

```yaml
vars:
  address-groups:
    OT_DEVICES: "[192.168.10.0/24]"
    ICS_CLIENTS: "[192.168.20.0/24]"
    MODBUS_WRITERS: "[192.168.20.11,192.168.20.12,192.168.20.50]"
    DNP3_MASTERS: "[192.168.20.11]"
    ENG_STATIONS: "[192.168.20.50]"
app-layer:
  protocols:
    modbus:
      enabled: yes
    dnp3:
      enabled: yes
```

Then add `ics-detections.rules` to your rule files, or test it on a capture:

```bash
suricata -r my-capture.pcap -S rules/suricata/ics-detections.rules -l out/
grep '"event_type":"alert"' out/eve.json
```

**Zeek 7.** Load the folder and describe your site in `local.zeek`:

```zeek
@load /path/to/ics-detections/zeek/ics-detections
redef ICSDetections::ot_devices += { 192.168.10.0/24 };
redef ICSDetections::ics_clients += { 192.168.20.0/24 };
redef ICSDetections::modbus_writers += { 192.168.20.11, 192.168.20.12, 192.168.20.50 };
redef ICSDetections::dnp3_masters += { 192.168.20.11 };
redef ICSDetections::eng_stations += { 192.168.20.50 };
```

Alerts go to `notice.log`. To try it on a capture: `zeek -C -r my-capture.pcap zeek/ics-detections my-site.zeek`.

**On a real plant, start in alert mode and watch for a week** before you rely on the alerts. Expect some alerts
from planned work (program downloads, restarts during maintenance). That is the point of ICSD-007 and ICSD-008:
every one of them should match a change ticket.

## What is in the repository

| Path | What it is |
|---|---|
| [`rules/suricata/`](rules/suricata) | the Suricata rules, with a comment above each one |
| [`zeek/ics-detections/`](zeek/ics-detections) | the Zeek package |
| [`detections.json`](detections.json) | one entry per detection: explanation, ATT&CK, OTCC, false positives, sample |
| [`samples/`](samples) | eleven synthetic captures of a fictional plant, and what is in each |
| [`config/site.json`](config/site.json) | the addresses the rules use |
| [`run.py`](run.py) | runs everything and writes the report |
| [`docs/`](docs) | the latest results, the HTML report and the coverage tables |
| [`scripts/`](scripts) | how the samples and the coverage page are made |

Every push runs the same tests on GitHub Actions with Suricata and Zeek, so a rule that stops working fails the
build.

## Limits

- The S7 checks read bytes at fixed positions, because neither engine parses S7comm out of the box. They assume
  one S7 request per TCP segment and do not cover S7comm-plus (S7-1200 and S7-1500 with current firmware). For
  full S7 parsing in Zeek, look at CISA's ICSNPP plugins.
- The samples are synthetic. They are built carefully from the protocol specifications and Wireshark decodes them
  cleanly, but real devices add variations. Test on captures from your own site before you trust a rule.
- The OTCC references are this project's suggestion, not an official NCA mapping. A rule helps you meet a
  monitoring requirement; it does not make a site compliant on its own.

## Safety

This project only **watches** traffic. It contains no tool that sends packets to a device, and the sample
captures describe a plant that does not exist. Everything in it is safe to run on a laptop.

## Related work

- [NSA ELITEWOLF](https://github.com/nsacyber/ELITEWOLF): signatures for OT protocols.
- Digital Bond's Quickdraw: early Snort rules for ICS protocols.
- [CISA ICSNPP](https://github.com/cisagov/ICSNPP): Zeek parsers for many industrial protocols.

## بالعربي

**ics-detections** مجموعة صغيرة من قواعد Suricata وسكربتات Zeek تكشف أخطر الأوامر في بروتوكولات Modbus وDNP3
وSiemens S7، مثل الكتابة من جهاز غير مصرّح له، وإيقاف الـ PLC، وتحميل برنامج جديد عليه.

- **لكل قاعدة:** شرح بسيط بالعربي والإنجليزي، ورقم تقنية MITRE ATT&CK for ICS، وضابط OTCC اللي تساعد فيه،
  والإنذارات الكاذبة المتوقعة، وملف pcap يثبت إنها تشتغل.
- **تجربها بأمر واحد:** `python3 run.py --open` يشغّل كل القواعد على كل الملفات ويطلع لك جدول نجح أو فشل وتقرير
  تفتحه في المتصفح. ولو ما عندك شي منصّب، افتح [`docs/results.md`](docs/results.md) هنا في GitHub.
- **لفريق GRC:** جدول التغطية في [`docs/coverage.md`](docs/coverage.md) يوضح وش تغطي القواعد من ATT&CK for ICS
  وضوابط OTCC. الربط بـ OTCC اقتراح من المشروع، مو ربط رسمي من الهيئة.

المشروع للمراقبة بس، وما فيه أي أداة ترسل أوامر لأجهزة. والملفات كلها لمصنع وهمي.

## License

Code and rules: [MIT](LICENSE). Sample captures: CC0 1.0 (see [`samples/README.md`](samples/README.md)).
