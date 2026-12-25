<div dir="rtl">

# دليل البداية خطوة بخطوة

هذا الدليل لك حتى لو عمرك ما استخدمت Suricata ولا Zeek. ياخذ تقريباً ربع ساعة، وأغلبها انتظار التحميل.
[English version](getting-started.md)

## الخطوة 0: شوف النتائج بدون ما تنصّب شي

- **جدول النتائج** في [`results.md`](results.md): نجح أو فشل لكل ملف وكل الإنذارات، تقراه هنا في GitHub.
- **شكل الإنذارات** في [`example-alerts.md`](example-alerts.md): كل إنذار في سجل Suricata (`eve.json`) وسجل Zeek (`notice.log`).
- **التقرير كصفحة** في [`report.html`](report.html): نفس النتائج. افتحه واضغط **Download raw file**، وبعدين افتح الملف في المتصفح.
- **شرح ملفات pcap** في [`../samples/README.md`](../samples/README.md): وش يصير في كل ملف.

## الخطوة 1: نصّب ثلاث أدوات

تحتاج **Git** عشان تنزّل المشروع، و**Python 3.9 أو أحدث** عشان تشغّل سكربت الاختبار، و**Docker** اللي يشغّل
Suricata وZeek بدالك فما تحتاج تنصّبهم.

| | Windows | macOS | Linux (Ubuntu) |
|---|---|---|---|
| Git | [git-scm.com](https://git-scm.com/download/win) | `xcode-select --install` | `sudo apt install git` |
| Python | [python.org](https://www.python.org/downloads/) (فعّل **Add python.exe to PATH**) | موجود، أو من [python.org](https://www.python.org/downloads/) | موجود |
| Docker | [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) | [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/) | [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) |

بعد ما تنصّب Docker Desktop شغّله مرة وانتظر لين يقول إنه شغّال.

> لو عندك Suricata 7 أو Zeek 7 منصّب، `run.py` يستخدمه أول، وما تحتاج Docker له.

## الخطوة 2: نزّل المشروع

افتح الطرفية (في Windows افتح **PowerShell**) واكتب:

<div dir="ltr">

```bash
git clone https://github.com/abbashuss95/ics-detections.git
cd ics-detections
```

</div>

ما عندك Git؟ اضغط الزر الأخضر **Code** في صفحة المشروع، واختر **Download ZIP**، وفك الضغط وافتح الطرفية في المجلد.

## الخطوة 3: شغّل الاختبارات

<div dir="ltr">

```bash
python3 run.py --open
```

</div>

في Windows اكتب `py` بدل `python3`، يعني `py run.py --open`.

أول مرة ينزّل Docker صور Suricata وZeek (تقريباً 300 ميقا)، فممكن تاخذ كم دقيقة. المرات الجاية أقل من دقيقة.
بيطلع لك كذا:

![الطرفية بعد تشغيل run.py](images/terminal.png)

## الخطوة 4: اقرأ النتيجة

كل سطر يمثل ملف pcap واحد:

- عمود **Expected**: الكشف اللي المفروض يطلع لهالملف (من [`detections.json`](../detections.json)).
- عمودين **Suricata** و**Zeek**: اللي طلع فعلاً من كل أداة.
- كلمة **PASS** يعني متطابقين. أول ملف يوم عادي، فالجواب الصح فيه إنه ما يطلع شي.

التقرير اللي يفتح في المتصفح فيه نفس الجدول، وبعده بطاقة لكل ملف فيها الإنذارات (مين كلّم مين)، وشرح بسيط لكل
كشف بالعربي والإنجليزي، ورقم ATT&CK، وضابط OTCC، والإنذارات الكاذبة المتوقعة:

![بطاقة من التقرير](images/report-detail.png)

ولو تبي ترسل التقرير لأحد، اختر **Print** ثم **Save as PDF** من المتصفح، وهو مجهّز لورق A4 وLetter.

## الخطوة 5: افحص ملف pcap حقك

عندك ملف `.pcap` أو `.pcapng` من مصنع أو مختبر أو من بيانات عامة؟ شغّل:

<div dir="ltr">

```bash
python3 run.py --pcap path/to/your-capture.pcap --open
```

</div>

بيطلع لك قائمة الإنذارات في الطرفية وتقرير في المتصفح. هذا مثال على ملف فيه يوم عادي وهجومين:

![إنذارات في ملف خاص](images/terminal-your-capture.png)

وهذا التقرير في المتصفح:

![تقرير ملفك](images/report-your-capture.png)

التقرير الكامل للمثال في [`examples/your-capture/`](examples/your-capture). الإنذارات تعتمد على `config/site.json`،
عشان كذا الخطوة الجاية مهمة.

## الخطوة 6: عرّف مصنعك

القواعد ما تعرف مين مسموح له يسوي وش إلا إذا قلت لها. افتح [`config/site.json`](../config/site.json) وغيّر العناوين:

| الاسم | وش تحط فيه |
|---|---|
| `OT_DEVICES` | شبكات أو عناوين الـ PLC والـ RTU والـ remote I/O |
| `ICS_CLIENTS` | الشبكات المسموح لها تكلمهم (عادة الشبكة الإشرافية) |
| `MODBUS_WRITERS` | كل HMI ومحطة هندسة تكتب على Modbus |
| `DNP3_MASTERS` | الـ SCADA master |
| `ENG_STATIONS` | محطات الهندسة |

شغّل ملفك مرة ثانية وشوف وش بقى من الإنذارات، هذي اللي تستاهل تنتبه لها.

> اختبارات الأمثلة تستخدم عناوين المصنع الوهمي. لو غيّرت `site.json` بعض الأمثلة بتفشل، وهذا طبيعي. رجّع القيم
> الأصلية لما تبي تشغّل الاختبارات.

## تعلّم بالتجربة

تجارب صغيرة توريك كيف تفكر القواعد. شغّل `python3 run.py` بعد كل وحدة، وبعدين رجّع التغيير بـ
`git checkout config rules`.

1. **اسمح للابتوب المجهول.** أضف `"192.168.20.99"` إلى `MODBUS_WRITERS`. بيفشل المثال 01 لأن الكتابة صارت
   "مسموحة". عشان كذا لازم القائمة تكون دقيقة.
2. **انقل لابتوب المكتب.** أضف `"10.0.50.0/24"` إلى `ICS_CLIENTS`. بيفشل المثال 10، لأنك قلت للقواعد إن شبكة المكاتب
   مسموح لها تكلم الـ PLC.
3. **غيّر بايت.** في [`rules/suricata/ics-detections.rules`](../rules/suricata/ics-detections.rules) غيّر `offset:17` إلى
   `offset:16` في قاعدة ICSD-007. Suricata بيوقف يشوف أمر STOP، بس Zeek للحين يشوفه. هذي البايتات اللي تفحصها القاعدة:

   ![بايتات أمر PLC STOP](images/s7-plc-stop-bytes.png)

4. **افتح مثال في Wireshark.** افتح `samples/02-modbus-force-listen-only.pcap` ودوّر على الطلب اللي رقم وظيفته 8 وكود
   التشخيص 4. لاحظ إن الـ PLC ما يرد أبداً.

## لو صارت مشكلة

| وش يطلع لك | وش تسوي |
|---|---|
| `Suricata is not installed and Docker is not running` | شغّل Docker Desktop وانتظر لين يشتغل، وجرب مرة ثانية. |
| `permission denied ... docker.sock` في Linux | شغّل `sudo usermod -aG docker $USER` وسجّل خروج ودخول. |
| `python3: command not found` في Windows | استخدم `py run.py`، أو نصّب Python من جديد مع **Add python.exe to PATH**. |
| `Downloading jasonish/suricata...` وانتظار طويل | طبيعي أول مرة، Docker ينزّل Suricata وZeek. |
| مثال طلع FAIL | غيّرت `config/site.json` أو قاعدة؟ رجّعها بـ `git checkout config rules`. وإذا لا، افتح issue. |
| ملفك ما طلع فيه ولا إنذار | تأكد إن `OT_DEVICES` فيه عناوين الـ PLC عندك، وإن الملف فيه ترافيك Modbus (502) أو S7 (102) أو DNP3 (20000). |

</div>
