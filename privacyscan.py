#!/usr/bin/env python3
"""
privacyscan - heuristic website privacy-compliance scanner (GDPR + Sri Lanka PDPA No. 9 of 2022)

Usage:
    python privacyscan.py https://example.com
    python privacyscan.py https://example.com --json report.json

What it does (static scan, no JS execution):
  1. Finds the privacy policy page and checks it for GDPR Art. 13/14-style disclosures
  2. Detects third-party trackers present in the page source
  3. Detects cookie-consent tools and cookies set on first load
  4. Checks HTTPS + security headers
  5. Checks forms that collect personal data for consent / privacy-notice links

NOT legal advice. Keyword heuristics produce leads for a human GRC review.
"""
import argparse, json, re, sys
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

UA = "Mozilla/5.0 (compatible; PrivacyScan/0.1; +compliance-audit)"
TIMEOUT = 15
SEV_WEIGHT = {"high": 3, "medium": 2, "low": 1}

POLICY_LINK = re.compile(r"privacy|data[- ]protection|personal data", re.I)

# id, label, regex, GDPR ref, PDPA ref, severity
POLICY_CHECKS = [
    ("controller", "Identity & contact details of controller",
     r"data controller|controller of|registered (office|address)|contact (us|our)|[\w.+-]+@[\w-]+\.[\w.]+",
     "GDPR Art.13(1)(a)", "PDPA transparency", "high"),
    ("dpo", "Data Protection Officer contact",
     r"data protection officer|\bDPO\b", "GDPR Art.13(1)(b)", "PDPA DPO obligation", "medium"),
    ("purposes", "Purposes of processing",
     r"purposes?|why we (collect|use)|we (use|process|collect) your",
     "GDPR Art.13(1)(c)", "PDPA purpose specification", "high"),
    ("legal_basis", "Legal basis for processing",
     r"legal basis|lawful basis|legitimate interests?|contractual necessity|legal obligation|your consent",
     "GDPR Art.6 / 13(1)(c)", "PDPA lawfulness", "high"),
    ("recipients", "Recipients / third-party sharing",
     r"third[- ]part(y|ies)|recipients?|service providers?|processors?|share (your )?(data|information)",
     "GDPR Art.13(1)(e)", "PDPA transparency", "high"),
    ("transfers", "International / cross-border transfers",
     r"international transfers?|cross[- ]border|outside (of )?(the )?(EEA|European|Sri Lanka)|standard contractual clauses|adequacy",
     "GDPR Art.13(1)(f), Ch.V", "PDPA cross-border transfer rules", "medium"),
    ("retention", "Retention period",
     r"retain|retention|how long we (keep|store)|stored for|keep (your )?(data|information) for",
     "GDPR Art.13(2)(a)", "PDPA retention limitation", "high"),
    ("r_access", "Right of access",
     r"right to access|access (to )?your (personal )?(data|information)|request a copy",
     "GDPR Art.15", "PDPA right of access", "high"),
    ("r_rectify", "Right to rectification",
     r"rectif|correct (any )?inaccura|update your (data|information)",
     "GDPR Art.16", "PDPA right to correction", "medium"),
    ("r_erase", "Right to erasure",
     r"erasure|right to be forgotten|delete your (personal )?(data|information)|request deletion",
     "GDPR Art.17", "PDPA right to erasure", "high"),
    ("r_object", "Right to object / restrict",
     r"right to object|object to (the )?processing|restrict(ion)? of processing",
     "GDPR Art.18, 21", "PDPA right to object", "medium"),
    ("r_portability", "Right to data portability", r"portab", "GDPR Art.20", "-", "low"),
    ("withdraw", "Right to withdraw consent",
     r"withdraw (your )?consent|opt[- ]out|unsubscribe",
     "GDPR Art.7(3)", "PDPA withdrawal of consent", "high"),
    ("complaint", "Right to complain to regulator",
     r"supervisory authority|lodge a complaint|data protection authority|regulator",
     "GDPR Art.13(2)(d)", "PDPA Data Protection Authority", "medium"),
    ("automated", "Automated decision-making / profiling",
     r"automated decision|profiling", "GDPR Art.22", "PDPA automated processing review", "low"),
    ("children", "Children's data statement",
     r"children|minors|under (the age of )?(13|16|18)", "GDPR Art.8", "PDPA child data", "low"),
    ("cookies", "Cookie / tracking disclosure",
     r"cookies?|tracking technolog|pixels?", "ePrivacy Art.5(3)", "PDPA transparency", "medium"),
    ("security", "Security measures mentioned",
     r"encrypt|security measures|safeguard|protect your (data|information)",
     "GDPR Art.32", "PDPA integrity & confidentiality", "medium"),
    ("breach", "Breach notification statement",
     r"breach|incident", "GDPR Art.33-34", "PDPA breach notification", "low"),
    ("updated", "Last-updated date",
     r"(last )?(updated|revised|effective)[^.]{0,40}(\d{4}|\d{1,2}[/-]\d{1,2})",
     "Good practice / Art.5(2)", "PDPA accountability", "low"),
]

TRACKERS = {
    "Google Analytics": ["google-analytics.com", "gtag/js", "analytics.js"],
    "Google Tag Manager": ["googletagmanager.com"],
    "Meta (Facebook) Pixel": ["connect.facebook.net", "fbevents.js"],
    "TikTok Pixel": ["analytics.tiktok.com"],
    "LinkedIn Insight": ["snap.licdn.com"],
    "Hotjar": ["static.hotjar.com", "hotjar.com"],
    "Microsoft Clarity": ["clarity.ms"],
    "Google Ads / DoubleClick": ["doubleclick.net", "googleadservices.com"],
    "Twitter/X Pixel": ["static.ads-twitter.com"],
    "HubSpot": ["js.hs-scripts.com", "hs-analytics.net"],
}

CMPS = {
    "Cookiebot": ["cookiebot.com", "Cookiebot"], "OneTrust": ["onetrust", "optanon"],
    "CookieYes": ["cookieyes"], "Osano": ["osano"], "Termly": ["termly.io"],
    "Complianz": ["complianz"], "Iubenda": ["iubenda"], "Quantcast": ["quantcast"],
}

SEC_HEADERS = {
    "Strict-Transport-Security": ("HSTS missing", "medium"),
    "Content-Security-Policy": ("CSP missing", "low"),
    "X-Content-Type-Options": ("X-Content-Type-Options missing", "low"),
    "Referrer-Policy": ("Referrer-Policy missing", "low"),
}


def get(url):
    return requests.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT, allow_redirects=True)


def visible_text(soup):
    for t in soup(["script", "style", "noscript"]):
        t.decompose()
    return re.sub(r"\s+", " ", soup.get_text(" ")).strip()


def find_policy_url(soup, base):
    cands = []
    for a in soup.find_all("a", href=True):
        label = (a.get_text(" ") + " " + a["href"]).strip()
        if POLICY_LINK.search(label):
            cands.append(urljoin(base, a["href"]))
    # prefer links that look like the main policy rather than "cookie policy" only
    cands.sort(key=lambda u: ("privacy" not in u.lower(), len(u)))
    return cands[0] if cands else None


def scan(url):
    if not url.startswith("http"):
        url = "https://" + url
    findings, meta = [], {"target": url}

    def add(cat, title, status, severity, ref="", detail=""):
        findings.append(dict(category=cat, title=title, status=status,
                             severity=severity, ref=ref, detail=detail))

    r = get(url)
    meta["final_url"] = r.url
    html = r.text
    soup_raw = BeautifulSoup(html, "html.parser")

    # --- Transport & headers
    add("Security", "Served over HTTPS", "pass" if r.url.startswith("https") else "fail",
        "high", "GDPR Art.32")
    for h, (msg, sev) in SEC_HEADERS.items():
        add("Security", h, "pass" if h in r.headers else "fail", sev, "GDPR Art.32",
            "" if h in r.headers else msg)

    # --- Trackers
    lower = html.lower()
    found_trackers = [n for n, sigs in TRACKERS.items() if any(s.lower() in lower for s in sigs)]
    meta["trackers"] = found_trackers
    found_cmp = [n for n, sigs in CMPS.items() if any(s.lower() in lower for s in sigs)]
    banner_words = bool(re.search(r"accept (all )?cookies|cookie (settings|preferences)|we use cookies", lower))
    meta["consent_tools"] = found_cmp
    has_consent_ui = bool(found_cmp) or banner_words
    add("Cookies & Tracking", "Cookie consent mechanism detected",
        "pass" if has_consent_ui else ("fail" if found_trackers else "info"),
        "high" if found_trackers else "low", "ePrivacy Art.5(3), GDPR Art.7",
        ", ".join(found_cmp) or ("keyword only" if banner_words else "none found"))
    for t in found_trackers:
        add("Cookies & Tracking", f"Tracker in page source: {t}",
            "warn" if has_consent_ui else "fail", "high" if not has_consent_ui else "medium",
            "ePrivacy Art.5(3), GDPR Art.6/7",
            "Verify it is blocked until consent (static scan can't confirm)." if has_consent_ui
            else "No consent tool found - likely loads before consent.")
    first_party_cookies = [c.name for c in r.cookies]
    meta["cookies_set_on_load"] = first_party_cookies
    if first_party_cookies:
        add("Cookies & Tracking", "Cookies set on first response", "warn", "low",
            "ePrivacy Art.5(3)", ", ".join(first_party_cookies))
    for c in r.cookies:
        if urlparse(r.url).scheme == "https" and not c.secure:
            add("Security", f"Cookie '{c.name}' missing Secure flag", "fail", "low", "GDPR Art.32")

    # --- Forms
    for i, f in enumerate(soup_raw.find_all("form"), 1):
        inputs = f.find_all("input")
        pii = any((x.get("type") in ("email", "tel", "password")) or
                  re.search(r"e-?mail|phone|name|address", (x.get("name") or "") + (x.get("placeholder") or ""), re.I)
                  for x in inputs)
        if not pii:
            continue
        has_check = any(x.get("type") == "checkbox" for x in inputs)
        has_link = bool(POLICY_LINK.search(f.get_text(" ")) or
                        any(POLICY_LINK.search(a["href"]) for a in f.find_all("a", href=True)))
        ok = has_link
        add("Forms", f"Form #{i} collects personal data", "pass" if ok else "fail", "high",
            "GDPR Art.13 / Art.7", f"privacy link in form: {has_link}, consent checkbox: {has_check}")

    # --- Privacy policy
    policy_url = find_policy_url(soup_raw, r.url)
    meta["policy_url"] = policy_url
    if not policy_url:
        add("Privacy Policy", "Privacy policy link on homepage", "fail", "high",
            "GDPR Art.12-14", "No link containing 'privacy' / 'data protection' found")
    else:
        add("Privacy Policy", "Privacy policy link on homepage", "pass", "high", "GDPR Art.12-14", policy_url)
        try:
            pr = get(policy_url)
            text = visible_text(BeautifulSoup(pr.text, "html.parser"))
            meta["policy_words"] = len(text.split())
            if meta["policy_words"] < 300:
                add("Privacy Policy", "Policy length", "warn", "medium", "GDPR Art.12",
                    f"Only {meta['policy_words']} words - likely incomplete or JS-rendered")
            for cid, label, rx, gdpr, pdpa, sev in POLICY_CHECKS:
                ok = bool(re.search(rx, text, re.I))
                add("Privacy Policy", label, "pass" if ok else "fail", sev,
                    gdpr + (f" | {pdpa}" if pdpa != "-" else ""))
            # trackers present but policy silent about them
            if found_trackers and not re.search(r"cookies?|analytics|tracking", text, re.I):
                add("Privacy Policy", "Trackers used but not disclosed in policy", "fail", "high",
                    "GDPR Art.13(1)(e)", ", ".join(found_trackers))
        except requests.RequestException as e:
            add("Privacy Policy", "Policy page reachable", "fail", "high", "", str(e))

    # --- Score
    scored = [f for f in findings if f["status"] in ("pass", "fail")]
    total = sum(SEV_WEIGHT[f["severity"]] for f in scored)
    got = sum(SEV_WEIGHT[f["severity"]] for f in scored if f["status"] == "pass")
    meta["score"] = round(100 * got / total) if total else 0
    return meta, findings


def print_report(meta, findings):
    icon = {"pass": "[PASS]", "fail": "[FAIL]", "warn": "[WARN]", "info": "[INFO]"}
    print(f"\nPrivacy scan: {meta['target']}")
    print(f"Compliance-signal score: {meta['score']}/100  (heuristic, not a legal verdict)")
    print(f"Policy: {meta.get('policy_url')}  |  Trackers: {', '.join(meta['trackers']) or 'none'}")
    cat = None
    order = {"fail": 0, "warn": 1, "info": 2, "pass": 3}
    for f in sorted(findings, key=lambda x: (x["category"], order[x["status"]],
                                             -SEV_WEIGHT[x["severity"]])):
        if f["category"] != cat:
            cat = f["category"]
            print(f"\n== {cat} ==")
        extra = f"  -> {f['detail']}" if f["detail"] and f["status"] != "pass" else ""
        print(f"{icon[f['status']]} ({f['severity']}) {f['title']} [{f['ref']}]{extra}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--json", help="write full report to this JSON file")
    a = ap.parse_args()
    try:
        meta, findings = scan(a.url)
    except requests.RequestException as e:
        sys.exit(f"Could not fetch site: {e}")
    print_report(meta, findings)
    if a.json:
        with open(a.json, "w") as fh:
            json.dump({"meta": meta, "findings": findings}, fh, indent=2)
        print(f"\nSaved {a.json}")
