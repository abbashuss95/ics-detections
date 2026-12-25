# Getting started, step by step

This guide assumes you have never used Suricata or Zeek. It takes about 15 minutes, most of it waiting for
downloads. [النسخة العربية](getting-started-ar.md)

- [Step 0: look at the results without installing anything](#step-0-look-at-the-results-without-installing-anything)
- [Step 1: install three tools](#step-1-install-three-tools)
- [Step 2: get the project](#step-2-get-the-project)
- [Step 3: run the tests](#step-3-run-the-tests)
- [Step 4: read the results](#step-4-read-the-results)
- [Step 5: check your own capture](#step-5-check-your-own-capture)
- [Step 6: describe your own plant](#step-6-describe-your-own-plant)
- [Learn by changing things](#learn-by-changing-things)
- [If something goes wrong](#if-something-goes-wrong)

## Step 0: look at the results without installing anything

- [`results.md`](results.md): the pass/fail table and every alert, readable here on GitHub.
- [`example-alerts.md`](example-alerts.md): what each alert looks like in Suricata's `eve.json` and Zeek's
  `notice.log`.
- [`report.html`](report.html): the same results as a page. Click it, then **Download raw file**, and open the
  file in your browser.
- [`../samples/README.md`](../samples/README.md): what happens in each sample capture.

## Step 1: install three tools

You need **Git** (to download the project), **Python 3.9 or newer** (to run the test script) and **Docker** (which
runs Suricata and Zeek for you, so you do not have to install them).

| | Windows | macOS | Linux (Ubuntu) |
|---|---|---|---|
| Git | [git-scm.com](https://git-scm.com/download/win) | `xcode-select --install` | `sudo apt install git` |
| Python | [python.org](https://www.python.org/downloads/) (tick **Add python.exe to PATH**) | already installed, or [python.org](https://www.python.org/downloads/) | already installed |
| Docker | [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) | [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/) | [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) |

Start Docker Desktop once after installing it and wait until it says it is running.

> Already have Suricata 7 or Zeek 7 installed? Then you can skip Docker for that engine: `run.py` uses an installed
> engine first.

## Step 2: get the project

Open a terminal (on Windows: **PowerShell**) and run:

```bash
git clone https://github.com/abbashuss95/ics-detections.git
cd ics-detections
```

No Git? Click the green **Code** button on the repository page, choose **Download ZIP**, unzip it and open a
terminal in that folder.

## Step 3: run the tests

```bash
python3 run.py --open
```

On Windows, type `py` instead of `python3`: `py run.py --open`.

The first run downloads the Suricata and Zeek Docker images (about 300 MB together), so it can take a few minutes.
Later runs take well under a minute. You should see:

![The terminal after python3 run.py](images/terminal.png)

## Step 4: read the results

Each line is one sample capture:

- **Expected** is the detection that sample should trigger (from [`detections.json`](../detections.json)).
- **Suricata** and **Zeek** are what each engine actually fired.
- **PASS** means they match. The first sample is a normal day, so the right answer there is *nothing*.

The report that opens in your browser has the same table, then one card per sample with the alerts (who talked to
whom) and a plain explanation of each detection, its ATT&CK technique, its OTCC requirement and its false
positives:

![One card of the report](images/report-detail.png)

You can also open `output/results.md` in any text editor. To share the report, use **Print** → **Save as PDF** in your browser: it is laid out for A4 and Letter paper.

## Step 5: check your own capture

Have a `.pcap` or `.pcapng` file from a plant, a lab or a public dataset? Run:

```bash
python3 run.py --pcap path/to/your-capture.pcap --open
```

You get a list of alerts in the terminal and a report in the browser. This example used a capture that mixes a
normal day with two attacks:

![Alerts in your own capture](images/terminal-your-capture.png)

And the report in the browser:

![The report for your own capture](images/report-your-capture.png)

The full example report is in [`examples/your-capture/`](examples/your-capture). Alerts depend on
`config/site.json`, so the next step matters.

## Step 6: describe your own plant

The rules only know who is allowed to do what if you tell them. Open [`config/site.json`](../config/site.json) in a
text editor and change the addresses:

```json
{
  "OT_DEVICES": ["192.168.10.0/24"],
  "ICS_CLIENTS": ["192.168.20.0/24"],
  "MODBUS_WRITERS": ["192.168.20.11", "192.168.20.12", "192.168.20.50"],
  "DNP3_MASTERS": ["192.168.20.11", "192.168.20.12"],
  "ENG_STATIONS": ["192.168.20.50"]
}
```

| Name | Put here |
|---|---|
| `OT_DEVICES` | the networks or addresses of your PLCs, RTUs and remote I/O |
| `ICS_CLIENTS` | the networks allowed to talk to them (usually the supervisory network) |
| `MODBUS_WRITERS` | each HMI and engineering workstation that writes over Modbus |
| `DNP3_MASTERS` | your SCADA master(s) |
| `ENG_STATIONS` | your engineering workstations |

Run your capture again and see which alerts are left. Those are the ones worth a look.

> The sample tests use the demo plant's addresses. If you change `site.json`, some samples will start to fail.
> That is expected; put the demo values back when you want to run the tests again.

## Learn by changing things

Small experiments that show how the rules think. Run `python3 run.py` after each one, then undo it
(`git checkout config rules`).

1. **Allow the unknown laptop.** Add `"192.168.20.99"` to `MODBUS_WRITERS`. Sample 01 now fails: the write is no
   longer "unauthorized". This is why the allow list must be accurate.
2. **Move the office laptop.** Add `"10.0.50.0/24"` to `ICS_CLIENTS`. Sample 10 fails: you just told the rules that
   the office network may talk to PLCs.
3. **Break a byte.** In [`rules/suricata/ics-detections.rules`](../rules/suricata/ics-detections.rules), change
   `offset:17` to `offset:16` in the ICSD-007 rule. Suricata stops seeing the PLC STOP, but Zeek still does. This
   picture shows the bytes that rule checks:

   ![The bytes of a PLC STOP request](images/s7-plc-stop-bytes.png)

4. **Look at a sample in Wireshark.** Open `samples/02-modbus-force-listen-only.pcap` and find the request with
   function code 8 and diagnostic code 4. Notice that the PLC never answers.

## If something goes wrong

| What you see | What to do |
|---|---|
| `Suricata is not installed and Docker is not running` | Start Docker Desktop and wait until it is running, then try again. |
| `permission denied ... docker.sock` (Linux) | Run `sudo usermod -aG docker $USER`, log out and back in. |
| `python3: command not found` (Windows) | Use `py run.py`, or reinstall Python with **Add python.exe to PATH** ticked. |
| `Downloading jasonish/suricata...` then a long wait | Normal on the first run: Docker is downloading Suricata and Zeek. |
| A sample says FAIL | Did you change `config/site.json` or a rule? Undo with `git checkout config rules`. Otherwise, please open an issue. |
| Your capture shows no alerts at all | Check that `OT_DEVICES` contains your PLCs' addresses, and that the capture has Modbus (502), S7 (102) or DNP3 (20000) traffic. |
