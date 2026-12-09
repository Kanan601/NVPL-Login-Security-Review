# NVPL-CY-01: Login Security Review — Təhlükəsizlik Analizi və Risk Qiymətləndirməsi

**Namizəd:** Kənan Yusifov  
**İstiqamət:** Cybersecurity (Junior) — NV ProjectLab  
**Sənəd ID:** NVPL-CY-01  
**Tarix:** 9 Dekabr 2026  

---

## 1. İcraçı Xülasə (Executive Summary) və Etik Bəyannamə

Bu hesabat startapın istifadəçilərə açılmazdan əvvəl korporativ autentifikasiya (login) modulunun təhlükəsizlik yoxlamasını (Security Review), aşkarlanmış boşluqların CVSS v3.1 və OWASP Top 10 standartları üzrə risk qiymətləndirməsini və kod səviyyəsində həll yollarını əhatə edir.

**Hüquqi və Etik Çərçivə:**  
Bütün təhlükəsizlik testləri və istismar ssenariləri (Proof of Concept) yalnız müəllifin şəxsi iş stansiyasında yaradılmış izolə edilmiş lokal laboratoriya mühitində (`127.0.0.1` / lokal şəbəkə) aparılmışdır. Heç bir kənar və ya icazəsiz sistemə sorğu göndərilməmişdir.

---

## 2. Test Mühitinin Təsviri və Metodologiya

Testlər ağ-qutu (White-Box — mənbə kodunun statik analizi) və qara-qutu (Black-Box — HTTP sorğularının dinamik manipulyasiyası) metodologiyalarının kombinasiyası ilə icra edilmişdir:

* **Host Əməliyyat Sistemi:** Windows 11 (Lokal Lab Mühiti)
* **Hədəf Tətbiq Stack-i:** Python 3.15.2, Flask Web Framework, SQLite3 Verilənlər Bazası
* **Test və Analiz Alətləri:** Burp Suite (Proxy & Repeater), Brauzer DevTools, PowerShell / Python HTTP klienti
* **Qiymətləndirmə Standartları:** OWASP Top 10 (2021), CWE (Common Weakness Enumeration), CVSS v3.1

---

## 3. Aşkarlanmış Boşluqların Xülasəsi (Summary of Findings)

Lokal test zamanı aşağıdakı əsas təhlükəsizlik boşluqları aşkarlanmış və `fixed-app` versiyasında aradan qaldırılmışdır:

| ID | Boşluq (Vulnerability) | Risk Səviyyəsi | Tətbiq Edilmiş Həll (Remediation) |
| :--- | :--- | :---: | :--- |
| **FINDING #01** | SQL Injection (Authentication Bypass) | **Critical** | Parametrləşdirilmiş SQL sorğuları (`?` placeholder) tətbiq edildi. |
| **FINDING #02** | Təhlükəsiz Olmayan Session / Cookie Manipulyasiyası | **Critical / High** | İmzalanmış Flask session mexanizmi, `HttpOnly` və `SameSite` bayraqları əlavə edildi. |
| **FINDING #03** | Şifrələrin Açıq Mətnlə (Plaintext) Saxlanması | **High** | Şifrələr bazada hash-lənmiş (salted hash) formada saxlandı. |
| **FINDING #04** | Rate-Limiting Olmaması (Brute-Force Riski) | **Medium** | Kiçik səhvlərdə istifadəçini daimi bloklamadan müvəqqəti sorğu limiti (rate-limiting) əlavə edildi. |
| **FINDING #05** | İstifadəçi Adının Müəyyən Edilməsi (Username Enumeration) | **Low / Medium** | Mövcud olmayan istifadəçi və səhv şifrə üçün vahid xəta mesajı (*"Invalid username or password"*) tətbiq edildi. |

> **Qeyd:** Hər bir boşluğun ətraflı texniki təhlili, Burp Suite / DevTools sübutları (PoC) və kod müqayisəsi əlavə edilmiş **PDF hesabatında** təqdim olunmuşdur.

---

## 4. Layihənin Strukturu

```text
NVPL-Login-Security-Review/
├── vulnerable-app/      # Zəiflikləri olan ilkin Flask tətbiqi
├── fixed-app/           # Bütün boşluqları düzəldilmiş təhlükəsiz versiya
├── report.pdf           # Tam Təhlükəsizlik Hesabatı (PDF)
└── README.md            # Layihənin xülasəsi və işə salma təlimatı
```

---

## 5. Lokal Mühitdə İşə Salma Qaydası

**1. Tələb olunan kitabxananın quraşdırılması:**
```bash
pip install flask
```

**2. Zəif versiyanın işə salınması (`vulnerable-app`):**
```bash
python vulnerable-app/app.py
```

**3. Düzəldilmiş versiyanın işə salınması (`fixed-app`):**
```bash
python fixed-app/app.py
```

Brauzerdə `http://127.0.0.1:5000/login` ünvanına keçid edərək hər iki versiyanı test edə bilərsiniz.

---

## 6. Düşünmə Hissəsi: Brute-Force Hücumlarının Qarşısının Alınması

**Sual:** *Hücumçu bir hesaba dəqiqədə 1000 şifrə yoxlayırsa, bunun qarşısını necə alardınız — özü də şifrəni 2 dəfə səhv yazan real istifadəçini bloklamadan?*

Bu vəziyyətdə əsas məqsəd Brute Force hücumunun qarşısını almaqla yanaşı, real istifadəçilərin hesablarına girişini məhdudlaşdırmamaqdır. Bunun üçün sadəcə uğursuz giriş cəhdlərinin sayına əsaslanan sərt Account Lockout mexanizmindən istifadə etməzdim.

İlk növbədə, hesab səviyyəsində Rate Limiting tətbiq edərdim. Qısa müddət ərzində çoxsaylı uğursuz giriş cəhdləri aşkarlandıqda növbəti sorğulara Progressive Delay tətbiq edərək gözləmə müddətini tədricən artırardım. Beləliklə, hücumçunun minlərlə şifrəni qısa müddətdə yoxlamasının qarşısını alardım, lakin iki dəfə səhv şifrə daxil edən real istifadəçinin hesabını bloklamazdım.

Məhdudiyyətləri yalnız IP ünvanı əsasında tətbiq etməzdim. Çünki hücumçu fərqli IP ünvanlarından istifadə etməklə bu məhdudiyyətləri keçə bilər. Buna görə giriş cəhdlərini hesab, IP ünvanı və cihaz səviyyəsində birlikdə qiymətləndirərdim.

Əlavə olaraq, şübhəli giriş aktivliyi aşkarlandıqda CAPTCHA, riskli hallarda isə MFA tələb edərdim. Bütün uğursuz giriş cəhdlərini loglarda qeydə alaraq SIEM üzərindən monitorinq edər, anormal davranışlar üçün alert yaradardım.

**Əlavə texniki tədbirlər:**
- **Account Lockout DoS riskinin aradan qaldırılması:** Sərt kilidləmə əvəzinə Progressive Delay və müvəqqəti məhdudiyyət (`HTTP 429 Too Many Requests`) tətbiq edildiyi üçün hücumçu qəsdən başqasının hesabını bloklaya bilmir.
- **Ortaq IP (NAT) mühafizəsi:** Giriş cəhdlərini yalnız IP üzrə deyil, hesab + IP + cihaz kontekstində qiymətləndirmək eyni ofis və ya mobil şəbəkə (NAT) arxasındakı günahsız istifadəçilərin təsirlənməsinin qarşısını alır.
- **WAF / Reverse Proxy qatında filtrasiya:** Dəqiqədə 1000 sorğu kimi yüksək həcmli trafik tətbiq serverinə və verilənlər bazasına yük salmasın deyə, anomal sorğu sıçrayışları tətbiqə çatmadan WAF və ya Reverse Proxy səviyyəsində məhdudlaşdırılır.

Nəticə etibarilə, yanaşmam istifadəçini ilk səhvlərinə görə bloklamaq deyil, giriş davranışını analiz edərək avtomatlaşdırılmış hücumları məhdudlaşdırmaq və normal istifadəçinin xidmətə əlçatanlığını qorumaq olardı.