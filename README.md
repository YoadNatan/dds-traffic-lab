# ddslab: מעבדת תעבורה ו-Discovery ל-RTI Connext DDS

הכלי עונה על שתי שאלות לגבי מערכת DDS, לפני שהיא עולה על הרשת האמיתית:

1. **קיבולת רשת:** כמה Mbps ו-PPS (חבילות בשנייה) המערכת צורכת, לפי סוג תעבורה, Topic וצומת. השאלות כאן הן כמה זה גדל עם מספר הצמתים, ובאיזה שלב זה עובר את תקציב הקו.
2. **עלייה ו-Discovery:** כמה זמן עובר עד שכל נקודות הקצה מוצמדות ועד הדגימה הראשונה. גם כמה תעבורת Discovery נוצרת בעלייה, ומה קורה כשצומת חדש מצטרף למערכת שכבר רצה.

ממלאים קובץ מספרים אחד (מודל התעבורה), והכלי עושה את השאר:

| שלב | פקודה | צריך Connext? |
|---|---|---|
| בדיקת המודל וקצבים נגזרים | `ddslab check` | לא |
| מחשבון קיבולת, כולל סריקת מספר צמתים ותקציבים | `ddslab calc` | לא |
| יצירת XML (טיפוסים, QoS, Discovery) ותוכנית פריסה | `ddslab gen` | לא (בודק את ה-XML עם Connext אם מותקן) |
| הרצת מטריצת ניסויים: צמתים אמיתיים, הקלטה, הגבלת רשת | `ddslab run` | כן, עם רישיון |
| ניתוח הקלטות ולוגים של הרצה | `ddslab analyze` | לא |
| דוח HTML להשוואה בין תצורות | `ddslab report` | לא |
| ניתוח הקלטה של **כל** מערכת Connext | `ddslab analyze --pcap` | לא |
| שורות הרצה ל-RTI Perftest לפי Topic מהמודל | `ddslab perftest` | לא |
| הרצה על כמה מחשבים | `ddslab agent` | כן, בכל מחשב |

**ניסוי והדגמה ב-Connext 7.7 LTS:** התיקייה [`connext77/`](connext77/README.md) מממשת את תוכנית הניסוי ל-Connext 7.7. יש בה:

* מריץ גנרי ל-Hub-and-Spoke.
* פרופילי QoS לחמשת מצבי ה-Discovery ולתכונות חיסכון ברוחב הפס.
* קובץ Discovery סטטי.
* חמשת תסריטי ההדגמה.
* מסנני Wireshark מתוקנים.

מטריצות המדידה של אותה מערכת נמצאות ב-`examples/connext77_system/`.

**שלוש רמות עומס:** [`examples/load_levels/`](examples/load_levels/README.md) מגדירה עומס קטן, בינוני וגדול על מערכת גנרית. כל רמה נמדדת עם Static Discovery ועם Discovery דינמי, כולל מצטרף מאוחר וניטור התעבורה.

## התקנה

צריך Python 3.9 ומעלה. החבילה `rti.connext` בגרסה 7.7 צריכה Python 3.10 ומעלה. ב-Linux:

```bash
python3 -m venv .venv
```

```bash
. .venv/bin/activate
```

```bash
pip install -e ".[dds]"
```

ב-Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dds]"
```

החבילה `rti.connext` (ה-Python API של Connext 7.x) נדרשת רק להרצת צמתים. מחשבון, ניתוח ודוחות עובדים גם בלעדיה: `pip install -e .`

**רישיון:** Connext לא יוצר participants בלי רישיון. מגדירים `RTI_LICENSE_FILE` לנתיב של קובץ הרישיון, או שמים `rti_license.dat` בתיקיית העבודה. הקובץ ב-`.gitignore`, אל תכניסו אותו ל-git.

**הקלטה:** ב-Linux צריך `tcpdump` או `dumpcap` (חבילת wireshark) עם הרשאות הקלטה. ב-Windows צריך Wireshark עם Npcap, כולל "Support loopback traffic" בהתקנה.

**הגבלת רשת:** `tc` עם netem, ב-Linux בלבד. צריך root או `sudo -n tc` בלי סיסמה.

בדיקת הסביבה:

```bash
ddslab doctor
```

```bash
ddslab doctor --smoke
```

`--smoke` יוצר שני participants ומודד את הזמן עד שהם מוצאים זה את זה, כלומר בודק שהרישיון והרשת המקומית תקינים.

## התחלה מהירה

```bash
ddslab init my_test
```

ממלאים את `my_test/traffic_model.yaml`: roles (סוגי תהליכים וכמה מכל אחד), topics (גודל, קצב, מי כותב ומי קורא, QoS) ותקציבי קו. כל שדה מוסבר בהערות בתבנית. ערך שעוד לא ידוע: שימו הערכה וסמנו בהערה. את מספרי הצמתים סורקים אחר כך.

```bash
ddslab check my_test/traffic_model.yaml --matrix my_test/matrix.yaml
```

```bash
ddslab calc my_test/traffic_model.yaml --matrix my_test/matrix.yaml --sweep sensor=5:50:5 --html calc.html
```

`calc.html` מראה כמה Mbps המערכת צורכת לפי מספר הצמתים, בכל וריאנט, מול קווי התקציב, וכמה תעבורת Discovery יש בעלייה.

```bash
ddslab run my_test/traffic_model.yaml --matrix my_test/matrix.yaml --out results/first
```

בסוף ההרצה נוצר `results/first/report.html`. הדוח משווה את כל ההרצות: קצב יציב לפי קטגוריה מול התקציב, זמני עלייה, נפח Discovery, הצטרפות מאוחרת ומסירה (אובדן, השהיה). הוא גם משווה את המחשבון למדידה, ומראה כל הרצה לאורך הזמן.

**כיול:** ההרצה כותבת `results/first/calibration.json` עם הגדלים שנמדדו בפועל: הכרזות SPDP/SEDP, כמה הודעות בקרה, inline QoS ועוד. מזינים אותו בחזרה למחשבון ומחשבים מספרי צמתים שלא הרצתם:

```bash
ddslab calc my_test/traffic_model.yaml --calibration results/first/calibration.json --factor 1,2,4,8 --html scaled.html
```

## מודל התעבורה (`traffic_model.yaml`)

| שדה | משמעות |
|---|---|
| `system.domain_id` | domain לבדיקה. כדאי אחד שלא משמש מערכות אחרות ברשת |
| `roles.<שם>.count` | כמה תהליכים מהסוג הזה. כל תהליך = DomainParticipant אחד |
| `topics.<שם>.payload_bytes` | גודל דגימה אחרי סריאליזציה. הכלי מוסיף לכל דגימה 20 בתים של מדידה (מקור, רצף, זמן), וערך קטן מ-20 יישלח כ-20 |
| `instances`, `rate_hz` | קצב צומת כותב = instances × rate_hz |
| `pattern: burst` + `burst` | התפרצויות: `count` הודעות, `interval_ms` ביניהן, כל `every_sec` או ב-`at_sec` |
| `publishers`, `subscribers` | אילו roles כותבים וקוראים |
| `reliability`, `durability`, `history_depth`, `multicast` | QoS לכל Topic |
| `network.mtu`, `network.link_overhead_bytes` | לחישוב פיצול IP ותקורת קו לכל חבילה. Ethernet = 38 |
| `network.budgets_mbps` | קווי תקציב בדוחות (למשל `[2, 10, 100]`) |

## מטריצת הניסוי (`matrix.yaml`)

כל הרצה היא שילוב של **variant** (תצורה) × **scale** (מספר צמתים) × **network** (תנאי רשת). בנוסף:

* `duration_sec`, `warmup_sec`: הקצב "היציב" נמדד מסוף החימום ועד סוף ההרצה.
* `start_spread_ms`: 0 = כל הצמתים עולים יחד. זה התרחיש הקשה ל-Discovery.
* `late_joiner`: צומת שמצטרף באמצע ההרצה, כדי למדוד הצטרפות למערכת רצה.
* `nodes_per_process`: כמה צמתים בתהליך Python אחד. להגדיל רק בסריקות גדולות; ראו מגבלות.
* `hosts`, `capture`: ראו בהמשך.

אפשרויות Discovery לכל variant:

| ערך | מה זה |
|---|---|
| `sdp` | SPDP + SEDP, ברירת המחדל של Connext |
| `sdp2` | SPDP2 + SEDP (Connext 7.x) |
| `static` | SPDP + DPSE: משתתפים נמצאים דינמית, נקודות הקצה מוגדרות מראש ב-XML (בלי SEDP) |
| `static2` | SPDP2 + DPSE |

הכלי מייצר בשביל `static` ספריית `domain_participant_library` עם כל המשתתפים ונקודות הקצה, ו-`rtps_object_id` קבוע לכל כותב וקורא. **לפני מטריצה ארוכה, ודאו שזה עובד בגרסת Connext שלכם:**

```bash
ddslab gen my_test/traffic_model.yaml --matrix my_test/matrix.yaml --out gen
```

```bash
ddslab doctor --check-static gen/static_discovery
```

הפקודה יוצרת עד 12 מהצמתים בתהליך אחד עם ה-QoS האמיתי, ומדווחת אם כל נקודות הקצה הוצמדו.

למתקדמים: `participant_xml`, `writer_xml` ו-`reader_xml` ב-variant מזריקים קטע XML גולמי לפרופיל.

## מה נמדד

**קצב (מההקלטה):**

* **Link Mbps:** הבתים על הקו, כולל `link_overhead_bytes` לכל חבילת IP. זה המספר שמשווים לתקציב.
* **IP Mbps:** בלי תקורת הקו.
* **PPS:** חבילות IP בשנייה, כולל פרגמנטים. ברשתות רדיו ו-WAN זה לעתים קרובות הצוואר האמיתי.
* קטגוריות:
  * נתוני משתמש (DATA/DATA_FRAG/DATA_BATCH)
  * בקרת אמינות (HEARTBEAT/ACKNACK/GAP)
  * גילוי משתתפים (SPDP/SPDP2)
  * גילוי נקודות קצה (SEDP)
  * בקרת Discovery
  * אחר
* פילוח לפי Topic, לפי צומת (שולח ומקבל) ולפי שנייה.
* שיא של שנייה אחת.

**עלייה:**

* **זמן עד התאמה מלאה:** מתחילת ההרצה ועד שהצומת האחרון ראה את כל ההתאמות שציפה להן.
* **דגימה ראשונה:** הזמן עד הדגימה הראשונה, ועד שהגיעו דגימות מכל המקורות הצפויים.
* **נפח Discovery עד התאמה מלאה:** בתים וחבילות.

**הצטרפות מאוחרת:**

* הזמן עד שהצומת החדש מוצמד ומקבל נתונים.
* תעבורת ה-Discovery הנוספת שההצטרפות יצרה, מעבר לרקע שנמדד לפניה.

**מסירה (מהלוגים של הצמתים):**

* נשלח מול יעד. חשוב: אם הקצב לא הושג, המחולל עצמו הוא הצוואר.
* התקבל ואבד. אובדן מזוהה לפי פערים במספרי הרצף, כך שאובדן של הדגימות האחרונות לא נראה.
* השהיה, בנפרד לאותו מחשב ובין מחשבים.

## המחשבון: מה מדויק ומה הערכה

**מדויק:**

* כותרות IP/UDP/RTPS וגדלי ה-submessages (לפי RTPS 2.x).
* פיצול IP לפי MTU.
* פיצול DATA_FRAG.
* ברירות המחדל של Connext 7.7: מספר הכרזות, תקופות, heartbeat.

**הערכה עד שמכיילים:**

* גודל הכרזות SPDP/SEDP.
* inline QoS.
* כמה heartbeats ו-ACKNACKs נשלחים.
* תקורת batch.

כל ערך מוסבר כאן:

```bash
ddslab calc --explain
```

"סה״כ מערכת" הוא סכום כל השידורים, כלומר מה שקו משותף נושא (רדיו, hub, קו WAN יחיד). המספרים "לכל צומת" הם מה שעובר בקו של צומת אחד ברשת עם switch.

SPDP2 (`sdp2`/`static2`) מוערך במחשבון כמו SPDP. את המספר שלו צריך למדוד.

## הרצה על כמה מחשבים

בכל מחשב בדיקה (Linux או Windows):

```bash
ddslab agent --token "$DDSLAB_TOKEN"
```

ב-`matrix.yaml` מגדירים `hosts` (ראו `examples/multi_host/matrix.yaml`). לכל מחשב:

* `address`: הכתובת שהצמתים האחרים מגיעים אליה.
* `agent`: הכתובת של ה-agent.
* `roles`: אילו roles רצים בו.
* `capture_iface`, `netem_dev`: לפי הצורך.

מריצים מכל מחשב שמגיע ל-agents:

```bash
ddslab run traffic_model.yaml --matrix matrix.yaml --out results/lab --token "$DDSLAB_TOKEN"
```

* ה-agent מקבל רק `plan.json` ו-`ddslab.xml`, ומריץ רק צמתים של התוכנית, הקלטה ו-`tc`. בכל בקשה חייב להיות ה-token. התקשורת ב-HTTP לא מוצפן, אז הפעילו agents רק ברשת בדיקות סגורה.
* פתחו TCP 7788 ל-agent, ו-UDP בטווח הפורטים של ה-domain: `7400 + 250×domain` ועוד 250.
* ההפרש בין השעונים נמדד ומתוקן בזמני ההתחלה. בשביל השהיה מדויקת בין מחשבים צריך שעונים מסונכרנים (NTP/PTP).
* כל מחשב מקליט, והניתוח סופר כל חבילה פעם אחת: בהקלטה של המחשב ששלח אותה (לפי ה-GUID או כתובת השולח).

## רשת מוגבלת (netem)

ב-`networks` מגדירים `rate_mbit`, `delay_ms`, `jitter_ms`, `loss_pct`. בהרצה מקומית הכלי מגביל את `lo`, כך שכל הצמתים חולקים "קו" אחד מדומה, כמו רשת רדיו. **בזמן ההרצה זה משפיע על כל תעבורת ה-loopback במחשב.** בכמה מחשבים, כל מחשב מגביל את היציאה שלו (`hosts[].netem_dev`).

אפשר גם ידנית. `--dry-run` מדפיס את הפקודה בלי להריץ:

```bash
ddslab netem apply --dev lo --rate-mbit 2 --delay-ms 30 --loss-pct 1 --dry-run
```

ב-Windows אין netem. אפשר לשים מכונת Linux בין המחשבים, או להשתמש בכלי כמו clumsy, ולהריץ כאן את המטריצה בלי הגבלה.

## הקלטה

* ברירת המחדל ב-Linux היא `any`. ב-Windows בהרצה מקומית: `\Device\NPF_Loopback`. בכמה מחשבים ב-Windows חובה להגדיר `capture_iface`. רשימת ממשקים: `ddslab doctor --interfaces`.
* ה-XML מגדיר UDPv4 בלבד, בלי shared memory, כדי שכל בית יעבור ב-UDP וייקלט. במערכת אמיתית על אותו מחשב Connext היה משתמש ב-shared memory.
* המסנן תופס UDP בטווח הפורטים של ה-domain, וגם פרגמנטים של IP.
* אם צמתים רצים בקונטיינרים (bridge/veth), ב-`any` חבילות עלולות להופיע פעמיים. במקרה כזה הגדירו ממשק אחד ב-`capture.iface`.

## ניתוח הקלטה של כל מערכת Connext

```bash
ddslab analyze --pcap capture.pcapng --html analysis.html
```

הניתוח מזהה קטגוריות ונפח Discovery. שמות המשתתפים נלקחים מהכרזות SPDP ושמות ה-Topics מ-SEDP, אם הם נקלטו. עם `--plan` של הרצה, השמות נלקחים מהתוכנית. נתמכים pcap ו-pcapng של dumpcap, tshark, tcpdump ו-Wireshark, על Ethernet (כולל VLAN), Linux any (SLL/SLL2), loopback ו-raw IP.

## RTI Perftest

ל-Topic יחיד בקצב גבוה, או לבדיקה מול כלי מוכר:

```bash
ddslab perftest traffic_model.yaml --topic Status
```

הפקודה מדפיסה שורות ל-publishers ול-subscribers, עם לולאות ל-bash ול-PowerShell כשיש הרבה תהליכים. שמות הדגלים לפי Perftest 4.x; בדקו מול `perftest_cpp -help` בגרסה שלכם.

## מגבלות חשובות

* **הכלי לא הורץ מול Connext חי בסביבת הפיתוח שלו (לא היה רישיון).**
  * ה-Python API של Connext 7.7 נבדק אוטומטית: אילו מחלקות ושדות קיימים.
  * ה-XML עובר את המפענח של Connext 7.7 בכל הווריאנטים.
  * מחולל הצמתים והתזמור נבדקו מול מימוש מדומה של ה-API.
  * הניתוח נבדק מול הקלטות סינתטיות שבהן כל חבילה ידועה מראש.
  * **בהרצה הראשונה אצלכם:** `ddslab doctor --smoke`, הרצה קצרה ומקומית, ואז `ddslab doctor --check-static` לפני static.
* מחולל העומס כתוב ב-Python. בדקו בדוח את "נשלח מול יעד". אם הקצב לא הושג, הקטינו את `nodes_per_process` או פצלו למחשבים. לקצב גבוה מאוד ב-Topic אחד עדיף Perftest.
* עשרות צמתים על מחשב אחד מתחרים על CPU. זה מאריך את זמני העלייה, ומה שנמדד אז הוא המחשב ולא הרשת. לזמני Discovery מייצגים, פזרו על כמה מחשבים.
* עד 120 participants לכל מחשב בכל domain. זה מגבלה של טווח הפורטים של RTPS, והכלי מתריע עליה.
* בכל הרצה יש לכל היותר צומת מאוחר אחד, והוא רץ בתהליך נפרד משלו.

## מבנה הקוד

| קובץ | תפקיד |
|---|---|
| `ddslab/model.py`, `matrix.py`, `plan.py` | מודל, מטריצה ותוכנית פריסה (צמתים, פורטים, ציפיות התאמה) |
| `ddslab/gen_xml.py` | טיפוסים, פרופילי QoS ו-Discovery סטטי ב-XML אחד |
| `ddslab/calc.py`, `constants.py` | המחשבון וגדלי הפרוטוקול/הכיול |
| `ddslab/node.py` | צומת עומס: התאמות, פרסום, מדידה |
| `ddslab/orchestrate.py`, `agent.py` | הרצת המטריצה, מקומית או דרך agents |
| `ddslab/capture.py`, `netem.py` | הקלטה והגבלת רשת |
| `ddslab/pcapio.py`, `rtps.py`, `analyze.py` | קריאת הקלטות, פענוח RTPS ומדדים |
| `ddslab/report.py` | דוחות HTML (עברית, מצב בהיר/כהה, טבלה מתחת לכל גרף) |
| `examples/` | רשת רדיו צרה; הרצה על כמה מחשבים; מערכת Connext 7.7 (`connext77_system`); שלוש רמות עומס (`load_levels`) |
| `connext77/` | ערכת Connext 7.7: מריץ גנרי, פרופילים, Discovery סטטי ו-CDS, תסריטי הדגמה, מסנני Wireshark |

## פיתוח ובדיקות

```bash
pip install -e ".[test]"
```

```bash
pytest -q
```

הבדיקות לא צריכות Connext ולא רשת:

* מימוש מדומה של ה-API (`tests/fakedds`).
* הקלטות סינתטיות (`tests/synthetic.py`).
* הרצות מלאות של `ddslab run`, מקומית ודרך agent, עם תהליכי צמתים אמיתיים.

כשה-Connext מותקן, בדיקות נוספות מעבירות את ה-XML במפענח שלו. כש-`tshark` מותקן, נבדקים גם מסנני ה-Wireshark. ב-CI, ה-job `connext` מתקין את שניהם, כדי שהבדיקות האלה ירוצו ולא ידולגו.
