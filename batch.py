#!/usr/bin/env python3
"""
Batch mode: CSV of domains -> scan all -> rank worst compliance score first -> ZIP with
ranked_leads.csv + one PDF report per site.

CLI:  python batch.py leads.csv -o ranked-leads.zip --workers 5
CSV:  needs a column named domain/url/website/site (or just one column, no header).
      Optional column: company/name.
"""
import argparse, csv, io, re, sys, zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import privacyscan
from report import build_pdf


def parse_csv(text):
    rows = [r for r in csv.reader(io.StringIO(text)) if r and any(c.strip() for c in r)]
    if not rows:
        return []
    head = [c.strip().lower() for c in rows[0]]
    key = next((i for i, c in enumerate(head) if c in ("domain", "url", "website", "site")), None)
    name_i = next((i for i, c in enumerate(head) if c in ("company", "name")), None)
    data = rows[1:] if key is not None else rows
    key = key if key is not None else 0
    items, seen = [], set()
    for r in data:
        if key >= len(r) or not r[key].strip():
            continue
        url = r[key].strip()
        url = url if url.startswith("http") else "https://" + url
        dom = urlparse(url).netloc.lower().removeprefix("www.")
        if not dom or dom in seen:
            continue
        seen.add(dom)
        company = r[name_i].strip() if name_i is not None and name_i < len(r) else ""
        items.append({"domain": dom, "url": url, "company": company})
    return items


def scan_one(item):
    try:
        meta, findings = privacyscan.scan(item["url"])
        return {**item, "ok": True, "meta": meta, "findings": findings}
    except Exception as e:  # scanning arbitrary sites can fail in many ways
        return {**item, "ok": False, "error": str(e)[:160]}


def hook(r):
    """One-line outreach angle from the worst gap found."""
    m, f = r["meta"], r["findings"]
    fails = [x for x in f if x["status"] == "fail"]
    if not m.get("policy_url"):
        return "No privacy policy link found on homepage"
    if any(x["title"].startswith("Tracker in page source") for x in fails):
        return f"Trackers ({', '.join(m['trackers'])}) with no consent tool detected"
    if any("not disclosed" in x["title"] for x in fails):
        return "Trackers used but not disclosed in privacy policy"
    pf = [x for x in fails if x["category"] == "Privacy Policy"]
    if pf:
        return f"Policy missing {len(pf)} expected disclosures (e.g. {pf[0]['title'].lower()})"
    return "Only minor gaps found"


def run_batch(items, workers=5, progress=None):
    results = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(scan_one, it) for it in items]
        for n, fu in enumerate(as_completed(futs), 1):
            r = fu.result()
            results.append(r)
            if progress:
                progress(n, len(items), r)
    ok = [r for r in results if r["ok"]]
    bad = [r for r in results if not r["ok"]]
    high = lambda r: sum(1 for f in r["findings"] if f["status"] == "fail" and f["severity"] == "high")
    ok.sort(key=lambda r: (r["meta"]["score"], -high(r)))   # worst score first
    for i, r in enumerate(ok, 1):
        r["rank"], r["high_fails"], r["hook"] = i, high(r), hook(r)
    return ok + bad


def build_zip(ranked):
    buf, csv_buf = io.BytesIO(), io.StringIO()
    w = csv.writer(csv_buf)
    w.writerow(["rank", "company", "domain", "score", "high_fails", "total_fails", "policy_found",
                "trackers", "consent_tool", "outreach_hook", "report_pdf"])
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r in ranked:
            if not r["ok"]:
                w.writerow(["", r["company"], r["domain"], "", "", "", "", "", "",
                            f"Could not scan: {r['error']}", ""])
                continue
            m = r["meta"]
            fn = f"reports/{r['rank']:03d}_{re.sub(r'[^a-z0-9.-]', '_', r['domain'])}_score{m['score']}.pdf"
            z.writestr(fn, build_pdf(m, r["findings"]))
            w.writerow([r["rank"], r["company"], r["domain"], m["score"], r["high_fails"],
                        sum(f["status"] == "fail" for f in r["findings"]),
                        "yes" if m.get("policy_url") else "no", "; ".join(m["trackers"]),
                        "; ".join(m["consent_tools"]), r["hook"], fn])
        z.writestr("ranked_leads.csv", csv_buf.getvalue())
    return buf.getvalue()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_file")
    ap.add_argument("-o", "--out", default="ranked-leads.zip")
    ap.add_argument("--workers", type=int, default=5)
    a = ap.parse_args()
    items = parse_csv(open(a.csv_file, encoding="utf-8-sig").read())
    if not items:
        sys.exit("No domains found in CSV")
    show = lambda n, t, r: print(f"[{n}/{t}] {r['domain']}: " +
                                 (f"score {r['meta']['score']}" if r["ok"] else f"ERROR {r['error']}"))
    ranked = run_batch(items, a.workers, show)
    open(a.out, "wb").write(build_zip(ranked))
    print(f"\nWorst first (top 10):")
    for r in ranked[:10]:
        print(f"  #{r.get('rank', '-')} {r['domain']}  " +
              (f"score {r['meta']['score']} | {r['hook']}" if r["ok"] else "could not scan"))
    print(f"\nSaved {a.out}")
