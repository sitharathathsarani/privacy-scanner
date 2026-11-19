"""Privacy Scanner web app. Run: uvicorn app:app --reload"""
import base64, ipaddress, os, secrets, socket, time
from urllib.parse import urljoin, urlparse

import requests
from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import batch
import privacyscan
from report import build_pdf

ALLOW_PRIVATE = os.getenv("ALLOW_PRIVATE") == "1"  # only for local testing
app = FastAPI(title="Privacy Scanner")

PASSWORD = os.getenv("APP_PASSWORD")  # set on the host; leave unset for local testing


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if PASSWORD and request.url.path != "/health":
        ok, auth = False, request.headers.get("authorization", "")
        if auth.startswith("Basic "):
            try:
                given = base64.b64decode(auth[6:]).decode().partition(":")[2]
                ok = secrets.compare_digest(given.encode(), PASSWORD.encode())
            except Exception:
                ok = False
        if not ok:
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="scanner"'})
    return await call_next(request)


def check_public(url):
    """SSRF guard: only public http(s) hosts."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only http(s) URLs are allowed")
    if ALLOW_PRIVATE:
        return
    for info in socket.getaddrinfo(p.hostname, None):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("Private/internal addresses are blocked")


def safe_get(url):
    """Follows redirects manually so every hop is checked."""
    for _ in range(5):
        check_public(url)
        r = requests.get(url, headers={"User-Agent": privacyscan.UA},
                         timeout=privacyscan.TIMEOUT, allow_redirects=False)
        if r.is_redirect:
            url = urljoin(url, r.headers["location"])
            continue
        return r
    raise ValueError("Too many redirects")


privacyscan.get = safe_get  # scanner now uses the guarded fetcher

HITS = {}


def rate_limit(ip, limit=10):
    now = time.time()
    hits = [t for t in HITS.get(ip, []) if now - t < 60]
    if len(hits) >= limit:
        raise HTTPException(429, "Too many scans, try again in a minute")
    HITS[ip] = hits + [now]


class ScanReq(BaseModel):
    url: str


class ReportReq(BaseModel):
    meta: dict
    findings: list[dict]


@app.post("/api/scan")
def api_scan(req: ScanReq, request: Request):
    rate_limit(request.client.host)
    try:
        meta, findings = privacyscan.scan(req.url.strip())
    except (ValueError, requests.RequestException) as e:
        raise HTTPException(400, str(e))
    return {"meta": meta, "findings": findings}


@app.post("/api/report")
def api_report(req: ReportReq):
    pdf = build_pdf(req.meta, req.findings)
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="privacy-report.pdf"'})



@app.post("/api/batch")
def api_batch(request: Request, file: UploadFile = File(...)):
    rate_limit("batch:" + request.client.host, limit=2)
    items = batch.parse_csv(file.file.read().decode("utf-8-sig", "ignore"))
    if not items:
        raise HTTPException(400, "No domains found in CSV")
    if len(items) > 50:
        raise HTTPException(400, "Max 50 domains per upload on the web version (use batch.py for more)")
    data = batch.build_zip(batch.run_batch(items))
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="ranked-leads.zip"'})

@app.get("/health")
def health():
    return {"status": "ok"}


app.mount("/", StaticFiles(directory="static", html=True), name="static")
