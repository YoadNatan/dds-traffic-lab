# ערכת Connext 7.7 LTS: ניסוי והדגמת עומסי תקשורת

התיקייה מממשת את מסמך התוכנית "תוכנית ניסוי והדגמת עומסי תקשורת ב-RTI Connext Professional 7.7 LTS". המערכת היא Hub-and-Spoke: צומת מרכזי ו-N צמתי קצה, עם שלושה Topics:

* **`EntityPicture`:** תמונת מצב בקצב גבוה.
* **`UnitStatus`:** סטטוס מחזורי של כל צומת קצה.
* **`CentralCommand`:** פקודות שנשלחות בהתפרצויות.

מעבר בין תצורות נעשה בבחירת שמות פרופילים בשורת הפקודה, בלי לשנות קוד.

יש שתי דרכים להריץ:

1. **הערכה הזו (`connext77/`):** המריץ הגנרי מהתוכנית, וחמשת תסריטי ההדגמה. מתאימה להדגמה חיה מול הלקוח.
2. **`ddslab`** (הכלי הראשי של המאגר) עם `examples/connext77_system/`: מריץ את מטריצות שלב א׳ ושלב ב׳ אוטומטית, מקליט, ומפיק דוח HTML שמשווה בין התצורות. מתאים לדוח המדידות המסכם.

## מיפוי סעיפי התוכנית לקבצים

| סעיף בתוכנית | קובץ |
|---|---|
| 1. ארכיטקטורה ומשתתפים | `dds_generic_runner.py` (`--role hub` / `--role edge --node-id K`) |
| 2. מודל הנתונים | `idl/GenericDemo.idl`, `xml/system_types.xml` (אותם טיפוסים, נבדקו מול Connext) |
| 3. שלב א׳: חמשת מצבי ה-Discovery | פרופילי `Disc_*` ב-`xml/USER_QOS_PROFILES.xml`, ו-`examples/connext77_system/matrix_phase_a.yaml` |
| 3. שלב ב׳: חיסכון ברוחב פס | פרופילי `QoS_*`, `Transport_*`, `Liveliness_*`, ו-`examples/connext77_system/matrix_phase_b.yaml` |
| 4. `USER_QOS_PROFILES.xml` | `xml/USER_QOS_PROFILES.xml` (שינויים מהתוכנית מסומנים בו `CHANGED:`) |
| 5א. `scenario.json` | `scenarios/scenario.json` (Hub-and-Spoke), `scenarios/scenario_pubsub.json` (מצב pub/sub המקורי) |
| 5ב. `dds_generic_runner.py` | `dds_generic_runner.py` |
| 6. כלי מדידה: Wireshark | `wireshark_filters.py` (מסננים מתוקנים, ראו בהמשך) |
| 6. חמשת תסריטי ההדגמה | `demo.py` |
| 7. `LBEDiscoveryConfig.xml` | נוצר על ידי `gen_configs.py static` |
| 7. דוח מדידות מסכם | `ddslab run` עם המטריצות שב-`examples/connext77_system/` |

## התקנה

מתיקיית השורש של המאגר:

```bash
pip install -e ".[dds]"
```

החבילה `rti.connext` (גרסה 7.7) צריכה Python 3.10 ומעלה. כדי ליצור participants צריך רישיון:

* מגדירים `RTI_LICENSE_FILE` לנתיב של קובץ הרישיון.
* בלי רישיון, המריץ נעצר עם הודעה שמסבירה את זה.

הבדיקה של ה-XML, הטיפוסים וקובצי התצורה עובדת גם בלי רישיון.

כלים נוספים, לפי הצורך:

* **Wireshark או `tshark`:** להקלטה ולמסננים.
* **`tc` עם netem (Linux, root):** לתסריט הנחתת הערוץ.
* **`rticlouddiscoveryservice`:** למצב ה-Discovery השלישי. הוא חלק מהתקנת Connext Professional המלאה, ולא מחבילת ה-pip.

## הרצה בסיסית

כל צומת הוא תהליך אחד. על מחשב אחד, בחמישה חלונות:

```bash
python connext77/dds_generic_runner.py --role hub --edges 4
```

```bash
python connext77/dds_generic_runner.py --role edge --node-id 1 --edges 4
```

ואותו דבר עם `--node-id 2`, `3` ו-`4`.

הצומת המרכזי מציג כל שנייה:

* טבלת סטטוס של צמתי הקצה.
* דגימות שנשלחו והתקבלו לכל Topic.
* השהיה (ממוצע ו-P99).
* CPU של התהליך.

עם `--json-out summary.json` נכתב בסוף סיכום, שכולל:

* הזמן עד Discovery מלא.
* דגימות חסרות (פערים במספרי הרצף).
* אחוזוני השהיה.
* אירועי Liveliness ו-Deadline.
* ציר זמן לפי שנייה.

אפשרויות עיקריות:

| אפשרות | מה היא עושה |
|---|---|
| `--participant-qos A,B,...` | פרופילי participant, מצורפים לפי הסדר. למשל `Disc_2_Unicast_Peers,Transport_SHMEM_UDPv4,Liveliness_Tuned` |
| `--stream-qos PROFILE` או `TOPIC=PROFILE,...` | פרופיל QoS לכל ה-Topics או ל-Topic מסוים |
| `--enable-cft` | Content-Filtered Topic בצד הקורא: כל צומת קצה מקבל רק את הגזרה שלו מ-`EntityPicture` |
| `--peers host1,host2,...` | רשימת peers ל-Discovery ב-Unicast. המריץ מוסיף `16@` לכל כתובת (ראו התיקונים) |
| `--cds HOST[:PORT]` | כתובת ה-Cloud Discovery Service |
| `--static-endpoints FILE` | קובץ ה-Discovery הסטטי (מצב 5) |
| `--set KEY=VALUE` | שינוי התרחיש בלי לערוך אותו. למשל `EntityPicture.instances=1000` או `duration_sec=30` |
| `--role pub` / `--role sub` | ההתנהגות המקורית של התוכנית: לפרסם את כל ה-Streams, או להירשם לכולם. גם `--mode pub` עובד |

בין מחשבים: מריצים צומת אחד בכל מחשב. במצבי Unicast נותנים לכולם את אותה רשימת `--peers`.

## שלב א׳: חמשת מצבי ה-Discovery

| מצב | פרופיל | מה עוד צריך |
|---|---|---|
| 1. Dynamic (Baseline) | `Disc_1_Dynamic_Baseline` (ברירת המחדל) | כלום |
| 2. Dynamic Unicast | `Disc_2_Unicast_Peers` | `--peers` עם כתובות כל המחשבים. על מחשב אחד: בלי `--peers` |
| 3. Cloud Discovery Service | `Disc_3_CloudDiscoveryService` | להפעיל את ה-CDS, ולתת `--cds HOST:7400` לכל הצמתים |
| 4. Optimized Endpoint Discovery | `Disc_4_Optimized_77`, ובפועל `Disc_4b_SPDP2` | ראו "פתוח" בהמשך |
| 5. Static Endpoint Discovery | `Disc_5_Static_DPSE` | קובץ נקודות הקצה מ-`gen_configs.py static` |

### מצב 3: הפעלת ה-CDS

```bash
python connext77/gen_configs.py cds
```

```bash
rticlouddiscoveryservice -cfgFile connext77/generated/cds.xml -cfgName Connext77_CDS
```

השירות מאזין ב-UDP בפורט 7400. כל participant מכריז על עצמו רק לשירות, והשירות מעביר את ההכרזות הלאה. גילוי נקודות הקצה (SEDP) ממשיך ישירות בין הצמתים. בין רשתות עם NAT משתמשים ב-`--alias builtin.udpv4_wan`.

### מצב 5: Discovery סטטי

```bash
python connext77/gen_configs.py static --edges 4
```

הפקודה כותבת את `connext77/generated/LBEDiscoveryConfig.xml`. הקובץ עומד בפני עצמו: טיפוסים, QoS, וכל נקודות הקצה של כל צומת, עם `rtps_object_id` קבוע לכל אחת. אחר כך, בכל צומת:

```bash
python connext77/dds_generic_runner.py --role edge --node-id 1 --edges 4 --participant-qos Disc_5_Static_DPSE --static-endpoints connext77/generated/LBEDiscoveryConfig.xml
```

הקובץ חייב להתאים לריצה:

* אותו מספר צמתי קצה.
* אותם פרופילי `--stream-qos`.
* אותו `--enable-cft`.

אחרת נקודות הקצה לא יתאימו. אחרי כל שינוי מייצרים את הקובץ מחדש עם אותן אפשרויות.

### מדידה אוטומטית של שלב א׳

```bash
ddslab run examples/connext77_system/traffic_model.yaml --matrix examples/connext77_system/matrix_phase_a.yaml --out results/phase_a
```

המטריצה מריצה את חמשת המצבים עם 4, 8, 16 ו-32 צמתי קצה, ומקליטה כל ריצה. הדוח `results/phase_a/report.html` מראה לכל מצב:

* נפח ה-Discovery בבתים, לפי SPDP ו-SEDP.
* הזמן עד התאמה מלאה.
* איך שניהם גדלים עם N.

הערכה בלי להריץ:

```bash
ddslab calc examples/connext77_system/traffic_model.yaml --matrix examples/connext77_system/matrix_phase_a.yaml --sweep edge=4,8,16,32
```

## שלב ב׳: חיסכון ברוחב פס

| תכונה | פרופילים |
|---|---|
| Batching | `QoS_HighRate_Batched` (8 KB, השהיית flush של 10ms) |
| Reliability ו-Durability | `QoS_HighRate_Reliable`, `QoS_Status_BestEffort`, `QoS_Status_KeepAll`, `QoS_Status_Volatile` |
| דחיסה | `QoS_HighRate_Compressed_LZ4`, `_ZLIB`, `_BZIP2` (כולם עם Batching, סף 1024 בתים) |
| `disable_positive_acks` | `QoS_Status_Reliable_LowACK`, `QoS_Command_Reliable_LowACK` |
| CFT ו-Time-Based Filter | `--enable-cft`, `QoS_HighRate_TimeFiltered` |
| Deadline ו-Liveliness | `QoS_Status_Liveliness_Tuned` (Deadline של 3 שניות), `Liveliness_Default_77` מול `Liveliness_Tuned` (2/6 שניות) |
| Transports | `Transport_UDPv4`, `Transport_SHMEM_UDPv4`, `Transport_UDPv4_WAN`, `QoS_HighRate_Multicast` |
| הכול ביחד | `QoS_HighRate_Batched_Compressed` עם `--enable-cft` |

מדידה אוטומטית: 15 וריאנטים, כל אחד ברשת חופשית ובקו של 2 Mbps, עם צומת קצה שמצטרף באיחור אחרי 30 שניות.

```bash
ddslab run examples/connext77_system/traffic_model.yaml --matrix examples/connext77_system/matrix_phase_b.yaml --out results/phase_b
```

`ddslab` יוצר את ה-XML של כל וריאנט בעצמו, ובודק אותו מול המפענח של Connext 7.7. הדוח משווה בין הווריאנטים:

* Mbps ו-PPS לפי סוג תעבורה ולפי Topic.
* תקורת אמינות.
* CPU של התהליך.
* השהיה ואובדן.
* השלמת התמונה לצומת המאוחר.

בכל ריצה מופיעה שורת "הגדרות הווריאנט". המחשבון לא מעריך דחיסה, Time-Based Filter, `disable_positive_acks` ו-Shared Memory: בהרצות האלה הדוח מציין את זה ליד ההשוואה בין המחשבון למדידה.

דחיסה תלויה בתוכן הדגימות. ברירת המחדל היא אפסים, שנדחסים כמעט לכלום. לכן יש גם `payload_fill: random`: הווריאנט `lz4_random_payload` מראה את המקרה הגרוע, ו-`text` נמצא באמצע.

## חמשת תסריטי ההדגמה

```bash
python connext77/demo.py startup --edges 4
```

כל תסריט מריץ את כל הצמתים על המחשב הזה, עם זמן התחלה משותף. בסוף הוא מדפיס טבלת תוצאות וכותב את כל הלוגים והסיכומים ל-`results/connext77/<demo>-<time>/`. עם `--capture` הוא גם מקליט, ומפריד בין תעבורת Discovery לנתונים בכל חלון זמן.

| תסריט | פקודה | מה מוצג |
|---|---|---|
| 1. עלייה ראשונית | `demo.py startup` | זמן עד Discovery מלא לכל צומת. עם `--capture`: בתים ופקטות של Discovery |
| 2. ניתוק וחזרה | `demo.py join-leave --leave-at 15 --rejoin-at 30` | הצומת האחרון נהרג בלי להיפרד, מתי הצומת המרכזי מזהה את זה ואיך, וכמה פקודות הצומת שחזר מקבל מההיסטוריה (`TRANSIENT_LOCAL`) |
| 3. הגדלת עומס | `demo.py scaling --steps 10,100,1000` | דגימות בשנייה, השהיה ו-CPU לכל כמות ישויות. עם `--capture`: גם Mbps ו-PPS |
| 4. הנחתת ערוץ | `sudo python connext77/demo.py degrade --rate-mbit 1 --loss-pct 5` | לפני, במהלך ואחרי ההגבלה: קצב קבלה, השהיה ואובדן |
| 5. החלפת QoS חיה | `demo.py qos-switch --switch-at 20` | באמצע הריצה כל הצמתים עוברים ל-Batching, דחיסה ו-CFT. מוצגים לפני ואחרי ואחוז השינוי |

`demo.py all` מריץ את חמשתם ברצף. כל האפשרויות של המריץ עובדות גם כאן, למשל `--participant-qos Disc_2_Unicast_Peers`.

לתסריט 2 התסריט בוחר כברירת מחדל Liveliness מכוון, כדי שהניתוק יזוהה תוך שניות. עם ברירות המחדל של 7.7, צומת שנעלם בלי להיפרד מזוהה רק אחרי עד 100 שניות.

`--netem-dry-run` מדפיס את פקודות `tc` בלי להגביל את הרשת.

## מסנני Wireshark

```bash
python connext77/wireshark_filters.py
```

הפקודה מדפיסה מסנן לכל סוג תעבורה ולכל Topic. משתמשים בהם ב-`Statistics > I/O Graphs`, גרף לכל מסנן, עם ציר Y של Bytes/s או Packets/s. המסננים נבדקו עם tshark 4.2 על הקלטה סינתטית במבנה של Connext.

| מה | מסנן |
|---|---|
| נתונים מבצעיים (כולל Batch ופרגמנטים) | `rtps.sm.id in {0x15, 0x16, 0x18} && rtps.sm.wrEntityId.entityKind < 0x40` |
| תקורת אמינות | `rtps.sm.id in {0x06, 0x07, 0x08, 0x12, 0x13, 0x17, 0x19} && rtps.sm.wrEntityId.entityKind < 0x40` |
| Discovery ותעבורה מובנית | `rtps.sm.wrEntityId.entityKind >= 0x80` |
| Topic אחד (נתונים ואמינות) | `rtps.sm.wrEntityId == 0x10000002` (`EntityPicture`) |

לכל Topic יש מזהה Writer קבוע: `EntityPicture` הוא `0x10000002`, `UnitStatus` הוא `0x10000102` ו-`CentralCommand` הוא `0x10000202`.

## תיקונים לתוכנית

כל אחד מהם נמצא בבדיקה מול Connext 7.7 או מול tshark.

1. **`MASK_LZ4` לא קיים.** המפענח של 7.7 דוחה את כל הקובץ. הערכים התקינים הם `LZ4`, `ZLIB` ו-`BZIP2`.
2. **סף הדחיסה.** ברירת המחדל של `writer_compression_threshold` היא 8192 בתים. דגימה של `EntityPicture` היא 65 בתים, כך שבלי שינוי שום דבר לא נדחס. הסף בפרופילים הוא 1024.
3. **`CentralCommand` עם פרופיל Deadline.** הפקודות נשלחות רק באירועים, אז Deadline של 3 שניות היה מדווח החמצה בין כל שתי התפרצויות. לפקודות יש עכשיו פרופיל משלהן, `QoS_Command_Reliable`.
4. **Peers בלי `N@`.** כתובת בלי קידומת מגיעה רק לאינדקסים 0 עד 4 של participants באותו מחשב. השישי (צומת מרכזי ועוד חמישה צמתי קצה על מחשב אחד) לא יימצא לעולם. הפרופיל משתמש ב-`16@`, וכך גם `--peers`.
5. **מסנני ה-Wireshark של התוכנית חסרים ושגויים.**
   * `rtps.sm.id == 0x15` לא סופר `DATA_FRAG` ו-`DATA_BATCH`, כך שעם Batching הנתונים פשוט נעלמים מהגרף. הוא גם סופר את ה-DATA של ה-Discovery כנתונים.
   * מסנן ה-Discovery לפי `rdEntityId` מפספס הודעות שנשלחות לקורא לא ידוע (`0x00000000`). כך נשלחות הכרזות SPDP ו-Heartbeats של SEDP.
6. **Discovery סטטי מ-Python.**
   * את מיקום קובץ נקודות הקצה צריך להגדיר במפורש, במאפיין `dds.discovery.endpoint.lbediscovery.config_file` של ה-participant. המריץ ו-`ddslab` עושים את זה.
   * המפענח לא תומך ב-`<include>`, ודוחה ספרייה שנטענת פעמיים. לכן הקובץ הסטטי עומד בפני עצמו ונטען לבד.
7. **LBED הוא תוסף.** ספריית `rtilbedisc` מגיעה רק עם Limited Bandwidth Plugins. לכן מצב 5 משתמש ב-DPSE המובנה (`SPDP|DPSE`), שהוא חלק מ-Connext Professional. הפרופיל `Disc_5b_Static_LBED_Plugin` נשאר בקובץ למקרה שהתוסף ברישיון.
8. **Baseline נקי.** ב-Baseline רשימת ה-`initial_peers` מפורשת. כך משתנה `NDDS_DISCOVERY_PEERS` שהוגדר במחשב לא משנה את המדידה.

## פתוח: לאמת במכונה עם רישיון

הסביבה שבה הערכה נבנתה כוללת את Connext 7.7 בלי רישיון. לכן כל ה-XML, הטיפוסים והפרופילים נבדקו מול המפענח האמיתי, אבל participants לא נוצרו. מה שעדיין צריך לבדוק:

* **"Optimized Endpoint Discovery" של 7.7:** לא מצאנו הגדרת QoS בשם הזה, לא במפענח של 7.7 ולא ב-API. `Disc_4b_SPDP2` (SPDP2, קיים מגרסה 7.0) הוא המועמד. כשהתיעוד של RTI יזכיר את שם ההגדרה, מוסיפים אותה ל-`Disc_4_Optimized_77`.
* **התאמה ב-DPSE:** ההתאמה נעשית לפי שם ה-participant. לבדוק שהשמות `Central_Node` / `Edge_K` מתאימים כמו שהם. אם לא, יש `--name`. בדיקה מהירה ב-ddslab: `ddslab doctor --check-static <run_dir>`.
* **קובץ ה-CDS:** נבנה לפי התיעוד, אבל לא נבדק מול ה-XSD של השירות.
* **`Transport_UDPv4_WAN`:** צריך כתובות ציבוריות ופורטים של רשת הלקוח.
* **Shared Memory:** תעבורה ב-Shared Memory לא נראית בהקלטת רשת. מודדים אותה לפי CPU והשהיה.
* **דחיסה ב-7.7:** האם 7.7 דוחס כל דגימה או את ה-Batch כולו? זה ייראה במדידה, בהשוואה בין `QoS_HighRate_Batched` לבין גרסאות הדחיסה.
* **השהיה בין מחשבים:** טובה רק כמו סנכרון השעונים (NTP/PTP).

## הנושאים הפתוחים בתוכנית (TBD)

* **רישוי ומודולים:**
  * בחבילת ה-pip יש את הליבה, כולל DPSE, SPDP2, דחיסה ו-Shared Memory. כל אלה נבדקו מול המפענח.
  * Cloud Discovery Service ו-Admin Console מגיעים עם ההתקנה המלאה של Connext Professional.
  * Observability Framework (Collector) ו-Limited Bandwidth Plugins צריך לאמת מול הרישיון של הלקוח.
* **שפה:** Python עם DynamicData, בלי קוד מחולל, כמו בתוכנית.
  * תסריט הגדלת העומס מראה את ה-CPU של הצומת המרכזי.
  * אם ה-CPU מתקרב ל-100% ב-1,000 ישויות, צוואר הבקבוק הוא Python ולא הרשת. לנקודה הזו כדאי למדוד גם עם RTI Perftest ב-C++: `ddslab perftest` מייצר את שורות ההרצה לפי ה-Topics.
* **מספרים:** ערכי ברירת המחדל ב-`scenarios/scenario.json` וב-`examples/connext77_system/traffic_model.yaml`:

  | פרמטר | ערך |
  |---|---|
  | צמתי קצה | 4 (מטריצת שלב א׳ סורקת 4 עד 32) |
  | `EntityPicture` | 200 ישויות ב-10Hz |
  | `UnitStatus` | 1Hz |
  | `CentralCommand` | התפרצויות של 10 פקודות בשניות 10, 25 ו-45 |
  | תקציבי קו | 1, 2 ו-10 Mbps |

  משנים לפי הלקוח, בקובץ או עם `--set`.

## בדיקות

```bash
pytest -q tests/test_connext77_*.py tests/test_phase_b_matrix.py
```

בלי Connext, הבדיקות רצות מול מימוש מדומה של ה-API. כשהחבילה `rti.connext` מותקנת, נוספות בדיקות מול המפענח האמיתי: הפרופילים, הטיפוסים, קובץ ה-Discovery הסטטי, וכל הרצה בשתי המטריצות. כש-`tshark` מותקן, נבדקים גם המסננים. ב-CI יש job בשם `connext` שמריץ את כל אלה.

## מקורות

* Limited Bandwidth Endpoint Discovery (LBED), מדריך למשתמש: https://community.rti.com/static/documentation/connext-dds/current/doc/manuals/connext_dds_professional/limited_bandwidth_endpoint_disc/users_manual/RTI_LimitedBandwidth_EndpointDiscoveryPlugin_UsersManual.pdf
* הגדרת LBED (7.3.1): https://community.rti.com/static/documentation/connext-dds/7.3.1/doc/manuals/connext_dds_professional/limited_bandwidth_endpoint_disc/users_manual/limited_bandwidth_endpoint_disc/users_manual/Configuring_LBED_Plugin_.htm
* Cloud Discovery Service 7.7: https://community.rti.com/static/documentation/connext-dds/7.7.0/doc/manuals/addon_products/cloud_discovery_service/
* קובץ התצורה של CDS: https://community.rti.com/static/documentation/connext-dds/current/doc/manuals/addon_products/cloud_discovery_service/configuration.html
* מה חדש ב-7.0 (SPDP2): https://community.rti.com/static/documentation/connext-dds/current/doc/manuals/connext_dds_professional/whats_new/whats_new/WhatsNew700.htm
* Limited Bandwidth Plugins: https://community.rti.com/static/documentation/connext-dds/current/doc/manuals/addon_products/limited_bandwidth_plugins/users_manual/RTI_LimitedBandwidth_Plugins_UsersManual.pdf
