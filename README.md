<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:040705,55:0F3B2C,100:C8F58A&height=210&section=header&text=Raqib&fontSize=66&fontColor=C8F58A&fontAlignY=36&desc=Find%20personal%20data.%20Measure%20compliance.%20Fix%20what%20matters.&descSize=16&descAlignY=58" width="100%" alt="Raqib"/>
</p>

<p align="center">
  <a href="https://github.com/RiyadhAlotaibi/Raqib/actions/workflows/tests.yml"><img src="https://github.com/RiyadhAlotaibi/Raqib/actions/workflows/tests.yml/badge.svg" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-C8F58A?style=flat-square&labelColor=0C120E&logo=python&logoColor=C8F58A" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/Saudi%20PDPL-mapped-C8F58A?style=flat-square&labelColor=0C120E" alt="PDPL"/>
  <img src="https://img.shields.io/badge/NCA%20ECC-mapped-C8F58A?style=flat-square&labelColor=0C120E" alt="NCA ECC"/>
  <img src="https://img.shields.io/badge/PCI%20DSS-mapped-C8F58A?style=flat-square&labelColor=0C120E" alt="PCI DSS"/>
  <img src="https://img.shields.io/badge/license-MIT-C8F58A?style=flat-square&labelColor=0C120E" alt="MIT license"/>
</p>

<div dir="rtl">

يفحص **Raqib** (من الكلمة العربية *رقيب*) قواعد بياناتك وملفات التصدير والسجلات، ويحدد أين توجد البيانات الشخصية، ويقيس مدى انكشافها وفق **نظام حماية البيانات الشخصية السعودي (PDPL)** و**الضوابط الأساسية للأمن السيبراني (NCA ECC)** و**PCI DSS**. ومع كل ملاحظة أدلتها، والضوابط التي تمسها، وإصلاح عملي محدد، بالعربية والإنجليزية.

الهدف منه الإجابة عن سؤال صار على كل شركة سعودية أن تجيب عنه اليوم: *أين توجد أرقام الهوية الوطنية لعملائنا، وأرقام IBAN، والبطاقات، والسجلات الصحية، ومن يستطيع قراءتها؟*

<p align="center">
  <img src="docs/overview.jpg" width="94%" alt="نظرة عامة على لوحة متابعة Raqib"/>
</p>

## لماذا Raqib

- **مصمم للبيانات السعودية.** يتحقق من رقم الهوية الوطنية ورقم الإقامة بخانة التحقق (checksum)، ومن أرقام IBAN بخوارزمية mod-97، ومن البطاقات بخوارزمية Luhn، ومن أرقام الجوال بكل صيغها المحلية. ويفهم أسماء الأعمدة بالعربية والإنجليزية (`رقم_الهوية`، `الجوال`، `iqama_number`).
- **المحتوى أهم من الاسم.** إذا امتلأ عمود اسمه `ref_code` بأرقام هوية وطنية صحيحة، فسيجده Raqib رغم اسمه. ولا يبلّغ عن الأرقام العشوائية، لأن أدوات الكشف تتحقق من صحة كل ما تطابقه.
- **يكشف التسريبات في النصوص الحرة.** يعثر على أرقام الهوية والجوال والبطاقات وIBAN المخفية داخل تذاكر الدعم وحقول الملاحظات وأسطر السجلات، ويحصيها.
- **امتثال، لا مجرد اكتشاف.** عشرة فحوص آلية تحوّل جرد البيانات إلى ملاحظات مرتبطة بضوابط PDPL وNCA ECC وPCI DSS، مع درجة للخصوصية ونسبة تغطية لكل إطار.
- **بيانات اختبار آمنة.** ينشئ الأمر `raqib mask` نسخة من قاعدة البيانات ببيانات مستعارة (pseudonymised) لأغراض التطوير: تحتفظ القيم الوهمية بصيغتها وتبقى خانات التحقق فيها صحيحة، والقيمة الأصلية نفسها تتحول دائما إلى القيمة الوهمية نفسها، فتظل عمليات join تعمل.
- **بياناتك تبقى عندك.** يعمل Raqib على جهازك، ويأخذ عينات من الصفوف بدل نسخ الجداول، ولا يطبع أي قيمة كاملة أبدا (كل القيم تظهر محجوبة)، ويخفي كلمات المرور في سلاسل الاتصال.

## ما يفحصه Raqib

| الخطورة | الفحص | الضوابط المرتبطة |
|---:|---:|---:|
| حرجة | كلمات مرور مخزنة بنص واضح | PDPL Security، NCA ECC 2-2، 2-8، PCI DSS Req. 8 |
| حرجة | أرقام بطاقات دفع كاملة مخزنة | PDPL Security، NCA ECC 2-8، PCI DSS Req. 3 |
| عالية | أرقام الهوية الوطنية والإقامة بنص واضح | PDPL Security، NCA ECC 2-7 |
| عالية | أرقام الحسابات البنكية (IBAN) بنص واضح | PDPL Security، NCA ECC 2-7 |
| عالية | بيانات صحية دون موافقة مسجلة | PDPL Sensitive data، NCA ECC 2-7 |
| عالية | بيانات شخصية تتسرب إلى السجلات والنصوص الحرة | PDPL Minimisation، NCA ECC 2-12 |
| عالية | بيانات شخصية في ملفات مصدّرة | PDPL Minimisation، NCA ECC 2-7 |
| متوسطة | بيانات شخصية محفوظة بعد انتهاء مدة الاحتفاظ | PDPL Retention، NCA ECC 2-7 |
| متوسطة | معرّفات منسوخة في أماكن كثيرة | PDPL Minimisation |
| متوسطة | ملف قاعدة البيانات غير مشفّر أثناء التخزين | PDPL Security، NCA ECC 2-8 |

أما الضوابط التي لا يمكن التحقق منها من البيانات وحدها (الإبلاغ عن التسريبات، ونقل البيانات خارج المملكة، وحقوق صاحب البيانات، والنسخ الاحتياطية) فتظهر بحالة **يدوي**، وبذلك يبين التقرير بالضبط ما الذي لا يزال يحتاج إلى أدلة.

### البيانات الشخصية التي يتعرف عليها

رقم الهوية الوطنية / الإقامة، وجواز السفر، والاسم الكامل، وتاريخ الميلاد، ورقم الجوال، والبريد الإلكتروني، والعنوان، ورقم IBAN، وبطاقة الدفع، والراتب، والبيانات الصحية، وكلمات المرور، وعناوين IP.

<p align="center">
  <img src="docs/datamap.jpg" width="94%" alt="خريطة البيانات: أي مجموعة بيانات تحتوي على أي نوع من البيانات الشخصية"/>
</p>

## البدء السريع

</div>

```bash
git clone https://github.com/RiyadhAlotaibi/Raqib.git
cd Raqib
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .

raqib demo                         # builds a fictional company with planted problems and scans it
raqib serve                        # dashboard on http://127.0.0.1:8000
```

<div dir="rtl">

الشركة التجريبية وهمية بالكامل: كل الأسماء وأرقام الهوية وأرقام IBAN والبطاقات مولّدة عشوائيا.

### فحص بياناتك

</div>

```bash
raqib scan ./customers.db ./exports ./logs
raqib scan "postgresql+psycopg://readonly@db.internal/crm"   # pip install -e ".[postgres]"
raqib scan "mysql+pymysql://readonly@db.internal/shop"       # pip install -e ".[mysql]"
```

<div dir="rtl">

يعمل Raqib مع أي قاعدة بيانات يدعمها SQLAlchemy. استخدم حسابا **للقراءة فقط**، إذ لا ينفذ Raqib إلا عبارات `SELECT`.

| الخيار | الغرض |
|---:|---:|
| <span dir="ltr">`--sample 500`</span> | عدد الصفوف التي تؤخذ عينة من كل جدول |
| <span dir="ltr">`--retention-years 5`</span> | مدة الاحتفاظ التي يعتمدها فحص الاحتفاظ |
| <span dir="ltr">`--html report.html`</span> | تقرير مستقل يمكنك إرساله بالبريد أو أرشفته (يعمل دون اتصال بالإنترنت) |
| <span dir="ltr">`--json result.json`</span> | النتيجة الكاملة بصيغة تقرؤها البرامج (`-` للإخراج إلى stdout) |
| <span dir="ltr">`--fail-on high`</span> | الخروج برمز 2 عند وجود ملاحظة بهذه الخطورة |

### في CI

</div>

```yaml
- run: pip install git+https://github.com/RiyadhAlotaibi/Raqib.git
- run: raqib scan ./fixtures ./exports --fail-on high --html raqib-report.html
```

<div dir="rtl">

أي pull request يضيف ملف CSV فيه بيانات عملاء حقيقية، أو fixture فيه أرقام بطاقات حقيقية، يتسبب في فشل البناء.

### نسخ مقنّعة للتطوير

</div>

```bash
raqib mask production.db dev.db --secret "$MASK_KEY"
```

<div dir="rtl">

| البيانات | تصبح |
|---:|---:|
| رقم الهوية الوطنية / الإقامة | رقم آخر يبدو صحيحا، ويبدأ بالخانة نفسها |
| IBAN، البطاقة، الجوال، البريد الإلكتروني | قيم وهمية بالصيغة نفسها تجتاز الفحوص نفسها |
| الأسماء | `Person 48213` |
| تاريخ الميلاد | السنة فقط |
| الراتب | مقرّب إلى أقرب 5,000 |
| البيانات الصحية، العناوين، كلمات المرور | محذوفة |
| النص الحر | تستبدل البيانات الشخصية داخل الجملة، ويبقى باقي النص كما هو |

## لوحة متابعة بلغتين

كل شاشة وملاحظة وإصلاح متاح بالعربية، بتخطيط كامل من اليمين إلى اليسار. بدّل اللغة بنقرة واحدة، أو افتح التقرير بإضافة <span dir="ltr">`?lang=ar`</span> إلى رابطه.

<p align="center">
  <img src="docs/arabic.jpg" width="94%" alt="لوحة متابعة Raqib بالعربية"/>
</p>

<p align="center">
  <img src="docs/controls.jpg" width="94%" alt="الضوابط حسب الإطار"/>
</p>

## واجهة REST API

| الطريقة | المسار | الوصف |
|---:|---:|---:|
| `POST` | <span dir="ltr">`/api/scan`</span> | <span dir="ltr">`{"targets": [...], "sample": 500, "retention_years": 5}`</span> |
| `POST` | <span dir="ltr">`/api/demo`</span> | إنشاء الشركة التجريبية وفحصها |
| `GET` | <span dir="ltr">`/api/last`</span> | آخر نتيجة |
| `GET` | <span dir="ltr">`/report.html`</span> | تنزيل آخر نتيجة كتقرير مستقل |

لا يقبل Raqib طلبات الفحص إلا من الجهاز المحلي. ولإتاحته لفريق، ضعه خلف نظام المصادقة الخاص بك واضبط `RAQIB_ALLOW_REMOTE=1`.

## كيف يعمل

</div>

```text
targets --> sources.py      read tables and files, sample rows, find the oldest record dates
        --> detectors.py    classify each column by content (validated) and by name (Arabic and English)
        --> compliance.py   10 checks -> findings -> PDPL / NCA ECC / PCI DSS controls -> score
        --> report.py       JSON, terminal summary, standalone HTML
            mask.py         deterministic, format-preserving pseudonymisation for SQLite
```

<div dir="rtl">

تبدأ الدرجة من 100، وكل ملاحظة تخصم نسبة مما تبقى منها (الحرجة 20%، والعالية 10%، والمتوسطة 5%)، وبذلك تفرّق الدرجة بين السيئ والسيئ جدا بدل أن تهبط إلى الصفر.

## تنبيه مهم

ما يقدمه Raqib من ربط بضوابط PDPL وNCA ECC وPCI DSS إرشاد هندسي يساعدك على ترتيب أولويات العمل. وهو ليس استشارة قانونية، ولا يغني عن تقييم يجريه مختص مؤهل في الامتثال. وأسماء ضوابط PDPL تسميات وصفية، وليست أرقام مواد. أما مراجع ضوابط NCA فتتبع ترقيم ECC-1:2018.

## خارطة الطريق

- فحوص للوضع الأمني في PostgreSQL وMySQL (الأدوار، والصلاحيات، وTLS، وrow-level security)
- مصادر MongoDB وS3
- فحوص مجدولة مع سجل يبين تطور النتائج
- تقنيع البيانات في PostgreSQL وMySQL

## المؤلف

من تطوير **Riyadh Alotaibi**، خبير تقنية معلومات ومتخصص في الذكاء الاصطناعي ومهندس قواعد بيانات، مقيم في الرياض بالمملكة العربية السعودية.

[![GitHub](https://img.shields.io/badge/GitHub-RiyadhAlotaibi-C8F58A?style=flat-square&labelColor=0C120E&logo=github&logoColor=C8F58A)](https://github.com/RiyadhAlotaibi)

إذا استخدمت Raqib في عملك أو بنيت عليه، فاحتفظ من فضلك بإشعار حقوق النشر واذكر المؤلف الأصلي.

## الترخيص

حقوق النشر: Copyright (c) 2026 Riyadh Alotaibi. والمشروع منشور بموجب [MIT License](LICENSE).

</div>
