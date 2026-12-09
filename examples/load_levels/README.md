# שלוש רמות עומס: קטן, בינוני וגדול

מערכת גנרית של צומת מרכזי (`hub`) וצמתי קצה (`edge`) בשלוש רמות עומס. המטרה היא למדוד Discovery ותעבורה לפני שמכירים את המערכת האמיתית. המספרים הם הנחות פתיחה. כשיהיו נתונים אמיתיים, משנים אותם בקבצי ה-YAML וכל השאר נשאר.

| קובץ | מה יש בו |
|---|---|
| `small.yaml`, `medium.yaml`, `large.yaml` | שלוש רמות העומס: אותם Topics, גדלים, קצבים ומספר צמתים שונים |
| `matrix.yaml` | מה מריצים על כל רמה: שתי תצורות Discovery, מצטרף מאוחר, לכידה |

## מה כל רמה שולחת

| Topic | מה הוא מדמה | קטן (4 קצוות) | בינוני (8 קצוות) | גדול (16 קצוות) |
|---|---|---|---|---|
| `Tracks` | תמונת מצב מהמרכז לכל הקצוות, best effort | 50 ישויות × 2 Hz, 100 B | 200 × 5 Hz, 200 B | 1000 × 10 Hz, 200 B |
| `Status` | סטטוס מכל קצה למרכז, reliable | 1 Hz, 100 B | 2 Hz, 200 B | 5 Hz, 200 B |
| `Commands` | פרץ פקודות בשניות 20 ו-40, reliable | 5 × 100 B | 10 × 150 B | 20 × 200 B |
| `Imagery` | קובץ או תמונה מהמרכז לקצוות, reliable | 1 KB × 1 Hz | 4 KB × 1 Hz | 16 KB × 2 Hz |

## שתי תצורות לכל רמה

* `static`: התצורה הראשית. Static Discovery: רשימת ה-readers וה-writers ידועה מראש מקובץ XML, ולכן אין SEDP ברשת.
* `dynamic`: Simple Discovery הרגיל של Connext, להשוואה.

ההבדל היחיד בין השתיים הוא ה-Discovery. בשתיהן `Tracks` נשלח ב-batching (עד 8 KB לחבילה, עיכוב של 20 ms לכל היותר). זה ה-Topic היחיד שבו writer אחד שולח הרבה דגימות קטנות בשנייה. שאר ה-Topics לא מרוויחים מאריזה.

## מה נמדד בכל ריצה

* **Discovery בעלייה:** כל הצמתים עולים יחד. נמדדים הבתים והחבילות של Discovery, והזמן עד שכל צומת מצא את כל השותפים שלו.
* **מצטרף מאוחר:** צומת קצה נוסף עולה בשנייה 30. נמדד כמה זמן עבר עד שהתחבר ועד שקיבל דגימה ראשונה.
* **ניטור במצב יציב:**
  * Mbps וחבילות לשנייה: בסך הכל, לכל Topic ולכל צומת.
  * שיא לשנייה וגרף לאורך זמן.
  * כמה נשלח מול כמה התקבל.

## הערכה מראש, בלי רישיון

`ddslab calc` מחשב את המספרים האלה בלי להריץ DDS:

| רמה | צמתים | Mbps | חבילות בשנייה | Discovery בעלייה (static / dynamic) | מצטרף מאוחר (static / dynamic) |
|---|---|---|---|---|---|
| קטן | 5 | 0.70 | 230 | 116 kB / 191 kB | 38 kB / 76 kB |
| בינוני | 9 | 14.9 | 1,309 | 416 kB / 688 kB | 70 kB / 138 kB |
| גדול | 17 | 291 | 24,745 | 1.57 MB / 2.60 MB | 133 kB / 262 kB |

מה רואים בטבלה:

* Static Discovery חוסך כ-40% מהבתים בעלייה וכחצי מהבתים של מצטרף מאוחר. בבתים, החיסכון גדל עם מספר הצמתים: מ-75 kB ברמה הקטנה לכ-1 MB ברמה הגדולה.
* בלי batching, הרמה הבינונית הייתה 8,109 חבילות בשנייה, והרמה הגדולה 160,745 חבילות בשנייה ו-443 Mbps.
* ברמה הגדולה רוב התעבורה היא `Tracks`, שנשלח בנפרד לכל אחד מ-16 הקצוות. אם הרשת תומכת ב-multicast, `data_multicast: true` ל-`Tracks` מוריד את הרמה הגדולה לכ-23 Mbps.

אלה הערכות לפי ערכי ברירת מחדל. המספרים האמיתיים מגיעים מהריצה. אחרי ריצה אפשר לכייל את המחשבון לפי `calibration.json` שלה.

```bash
ddslab calc examples/load_levels/medium.yaml --matrix examples/load_levels/matrix.yaml --html results/calc_medium.html
```

## הרצה (צריך רישיון Connext)

בדיקה חד-פעמית ש-Static Discovery עובד:

```bash
ddslab gen examples/load_levels/small.yaml --matrix examples/load_levels/matrix.yaml --out results/gen_small
```

```bash
ddslab doctor --check-static results/gen_small/static
```

הריצות עצמן, כל רמה לתיקייה משלה (כ-2.5 דקות לרמה):

```bash
ddslab run examples/load_levels/small.yaml --matrix examples/load_levels/matrix.yaml --out results/load_small
```

```bash
ddslab run examples/load_levels/medium.yaml --matrix examples/load_levels/matrix.yaml --out results/load_medium
```

```bash
ddslab run examples/load_levels/large.yaml --matrix examples/load_levels/matrix.yaml --out results/load_large
```

הדוח של כל רמה נמצא ב-`results/load_<רמה>/report.html`. כדי לבנות אותו מחדש:

```bash
ddslab report results/load_small
```

**הרמה הגדולה על מחשב אחד:** מחולל העומס כתוב ב-Python, וברמה הגדולה צומת אחד כותב 10,000 דגימות בשנייה. בדקו בדוח את עמודת "מהיעד" (כמה נשלח מתוך מה שתוכנן). אם היעד לא הושג, פצלו את הצמתים לכמה מחשבים עם `hosts` במטריצה (ראו `examples/multi_host/matrix.yaml`).

## כשמגיעה מערכת אמיתית

* משנים את המספרים ב-YAML: גודל, מספר ישויות, קצב, מספר צמתים, מי שולח למי.
* אם יש לכידה (pcap) מהמערכת האמיתית, `ddslab analyze --pcap FILE` מראה אילו Topics יש בה ואת התעבורה של כל אחד. מזה ממלאים את המודל.
