# spot-phishing-urls — check a suspicious link without opening it

[![CI](https://github.com/DarkSoul-96/spot-phishing-urls/actions/workflows/ci.yml/badge.svg)](https://github.com/DarkSoul-96/spot-phishing-urls/actions/workflows/ci.yml)

For anyone who gets a "verify your account" link and wants a second opinion:
this dependency-free Python CLI scores a URL's phishing signals **offline** —
it never visits the link, so checking it can't hurt you.

> **Transparency:** Built with AI assistance under Mohamed's supervision and
> review — not hand-written by him.
> **الشفافية:** اتعمل بمساعدة الذكاء الاصطناعي وتحت إشراف محمد ومراجعته،
> مش مكتوب بإيده.

## Try it | جرّبه

```bash
python3 spot_phishing_urls.py https://paypal.com.secure-login.example.xyz/verify
```

```text
[HIGH risk, score 85/100] https://paypal.com.secure-login.example.xyz/verify
  +15  3 subdomains — deep nesting hides the real domain
  +15  '.xyz' endings are common in throwaway phishing domains
  +40  mentions 'paypal' but the real domain is 'example.xyz', not paypal.com
  +15  pressure words in the host itself: login, secure
```

Check many links at once, or get JSON for scripts and CI:

```bash
python3 spot_phishing_urls.py < examples/sample-urls.txt
python3 spot_phishing_urls.py --json https://example.com/
```

Exit code is `1` when any URL scores **high** risk, `0` otherwise.

## Details | التفاصيل

Signals it looks for, each with a point weight and a plain-English reason:

- **Brand impersonation** — `paypal`, `apple`, `microsoft`, … appearing in the
  subdomain, path, or the part before an `@`, while the real domain is
  something else.
- **`@` userinfo tricks** — `google.com@evil.example` really goes to
  `evil.example`.
- Raw **IP-address hosts**, **punycode** (`xn--`) look-alike domains, and
  non-ASCII homograph hosts.
- **URL shorteners** that hide the destination, throwaway TLDs (`.xyz`,
  `.top`, `.zip`, …), deep subdomain nesting, hyphen/digit-heavy hosts,
  non-standard ports, and pressure words (`login`, `verify`, `suspended`)
  baked into the host itself.
- Plain `http://` and unusual schemes.

No dependencies; Python 3.9+. A high score means "verify through an official
channel before you click" — it is not proof of malice, and a low score is
not a guarantee of safety.

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## بالعربية

أداة بايثون صغيرة من غير أي مكتبات خارجية: بتفحص أي رابط مشبوه **من غير ما
تفتحه أصلًا**، وبتدّيه درجة خطورة مع سبب كل نقطة بلغة بسيطة — زي انتحال اسم
شركة معروفة في نطاق فرعي، أو خدعة علامة `@` اللي بتخفي النطاق الحقيقي، أو
روابط مختصرة بتخبي الوجهة. الدرجة العالية معناها: اتأكد من القناة الرسمية
قبل ما تضغط. والدرجة القليلة مش ضمان أمان.

## License

MIT — see [LICENSE](LICENSE).
