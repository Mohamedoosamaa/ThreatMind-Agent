"""Scope-bound web assessment adapters with conservative, read-only requests."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urljoin, urlparse

from ..core.base_scanner import BaseScanner
from ..core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ..targets import WebTarget

SECURITY_HEADERS = {
    "content-security-policy": "Content Security Policy",
    "strict-transport-security": "HTTP Strict Transport Security",
    "x-content-type-options": "MIME sniffing protection",
    "x-frame-options": "Frame embedding protection",
    "referrer-policy": "Referrer policy",
    "permissions-policy": "Browser permissions policy",
}
SENSITIVE_HEADERS = {"set-cookie", "authorization", "proxy-authorization"}
SENSITIVE_COOKIE_KEYS = {"authorization", "token", "access_token", "refresh_token", "session", "sessionid", "password", "secret", "jwt"}


def url_in_scope(target, url):
    host = (urlparse(url).hostname or "").casefold().rstrip(".")
    if not host: return False
    for entry in target.authorized_scope:
        allowed = (urlparse(entry if "://" in entry else "https://" + entry).hostname or "").casefold().rstrip(".")
        if host == allowed: return True
    return False


def browser_scope_arguments(target):
    """Chromium options that make every host outside the authorized scope unreachable.

    Names and addresses outside the scope do not resolve, which also covers redirects and
    subresources. A proxy would resolve names itself and so bypass that rule; the browser
    therefore always connects directly, even when the system has a proxy configured.
    """
    allowed = sorted({host for entry in target.authorized_scope
                      if (host := urlparse(entry if "://" in entry else "https://" + entry).hostname)})
    rules = "MAP * ~NOTFOUND" + "".join(f", EXCLUDE {host}" for host in allowed)
    return [f"--host-resolver-rules={rules}", "--no-proxy-server", "--disable-background-networking"]


def redact_headers(headers):
    result = {}
    for key, value in headers.items():
        name = str(key).lower()
        if name in SENSITIVE_HEADERS: result[str(key)] = "[REDACTED]"
        else: result[str(key)] = str(value)[:500]
    return result


def cookie_metadata(cookie_header):
    """Return attributes only; never persist cookie values."""
    cookies = []
    for item in str(cookie_header or "").split(","):
        pieces = [x.strip() for x in item.split(";")]
        if not pieces: continue
        name = pieces[0].split("=", 1)[0].strip()
        flags = {x.lower().split("=", 1)[0].strip() for x in pieces[1:]}
        cookies.append({"name": name[:80], "secure": "secure" in flags, "httponly": "httponly" in flags, "samesite": next((x.split("=", 1)[1] for x in pieces[1:] if x.lower().startswith("samesite=")), None)})
    return cookies


def inspect_response(target, response, redirect_chain, blocked_redirect=None, body=""):
    final_url = str(response.url)
    headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
    findings = []
    if target.identifier.startswith("https://") and getattr(response, "tls_verified", True) is False:
        findings.append({"title": "TLS certificate validation failed", "severity": Severity.MEDIUM, "description": "The HTTPS connection could not verify its certificate chain.", "evidence": {"url": final_url}})
    missing = [name for key, name in SECURITY_HEADERS.items() if key not in headers and not (key == "strict-transport-security" and not final_url.startswith("https://"))]
    if missing:
        findings.append({"title": "Security headers absent", "severity": Severity.LOW, "description": "One or more recommended browser security headers were absent; impact depends on application behavior.", "evidence": {"missing_headers": missing, "url": final_url}, "classification": "configuration_warning"})
    cookies = cookie_metadata(headers.get("set-cookie", ""))
    weak = [c["name"] for c in cookies if not c["secure"] or not c["httponly"] or not c["samesite"]]
    if weak:
        findings.append({"title": "Cookie security attributes need review", "severity": Severity.LOW, "description": "Some response cookies lack one or more common security attributes.", "evidence": {"cookies": cookies}, "classification": "configuration_warning"})
    if blocked_redirect:
        findings.append({"title": "Out-of-scope redirect blocked", "severity": Severity.INFORMATIONAL, "description": "A redirect outside the authorized hostname scope was recorded and not followed.", "evidence": {"destination_host": urlparse(blocked_redirect).hostname}, "classification": "observation"})
    if target.identifier.startswith("https://") and final_url.startswith("http://"):
        findings.append({"title": "HTTPS request redirected to HTTP", "severity": Severity.MEDIUM, "description": "The authorized HTTPS URL redirected to an unencrypted HTTP URL.", "evidence": {"url": final_url}, "classification": "configuration_warning"})
    metadata = {"url": final_url, "status_code": response.status_code, "headers": redact_headers(response.headers), "cookies": cookies, "redirect_chain": redirect_chain, "blocked_redirect": blocked_redirect, "content_type": headers.get("content-type"), "content_length": headers.get("content-length"), "body": body}
    return metadata, findings


class WebScanner(BaseScanner):
    supported_target_types = {"web"}
    def __init__(self, timeout=8, max_redirects=5): self.timeout = max(1, min(float(timeout), 30)); self.max_redirects = max(0, min(int(max_redirects), 10)); self.raw_results = {}
    def validate_target(self, target):
        super().validate_target(target)
        parsed = urlparse(target.identifier)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname: raise ValueError("target must be an absolute HTTP(S) URL")
        target.validate()
    def check_dependencies(self): return self._dependency(self.package)
    def _dependency(self, name):
        try: return importlib.util.find_spec(name) is not None, f"Install Python dependency '{name}'."
        except (ImportError, ValueError): return False, f"Install Python dependency '{name}'."
    def _finding(self, data):
        return Finding(data["title"], data["description"], self.target.target_id, self.name, data["severity"], evidence=data["evidence"], recommendation="Review the response configuration with the application owner.", confidence=0.85, classification=data.get("classification", "potential_risk"))
    def _exec(self, data, start, message=""):
        self.raw_results = data
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, message, [self._finding(f) for f in data.get("findings", [])], round(time.perf_counter() - start, 4))
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed): return [self._finding(f) for f in parsed.get("findings", [])]


class RequestsScanner(WebScanner):
    name = "requests"
    package = "requests"
    def _fetch(self, session, method="GET"):
        url = self.target.identifier
        chain, blocked, response = [], None, None
        for _ in range(self.max_redirects + 1):
            response = session.request(method, url, timeout=self.timeout, allow_redirects=False, verify=True, stream=True)
            if response.status_code not in {301, 302, 303, 307, 308} or "location" not in response.headers: break
            dest = urljoin(url, response.headers["location"])
            chain.append({"status": response.status_code, "url": url, "destination": dest})
            if not url_in_scope(self.target, dest): blocked = dest; break
            response.close(); url = dest
        body = ""
        if method == "GET" and response is not None:
            try: body = response.raw.read(256_000, decode_content=True).decode(response.encoding or "utf-8", errors="replace")
            except Exception: body = ""
        response.url = url
        return response, chain, blocked, body
    def run_scan(self):
        start = time.perf_counter()
        try:
            self.validate_target(self.target)
            import requests
            with requests.Session() as session:
                session.headers.update({"User-Agent": "TreatMind-Security-Assessment/0.1 (authorized, read-only)"})
                head = session.request("HEAD", self.target.identifier, timeout=self.timeout, allow_redirects=False, verify=True)
                response, chain, blocked, body = self._fetch(session, "GET")
                data, findings = inspect_response(self.target, response, chain, blocked, body)
                data["head_status_code"] = head.status_code
                data["findings"] = findings
                return self._exec(data, start)
        except requests.exceptions.SSLError as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"TLS certificate verification failed: {type(exc).__name__}", duration_seconds=round(time.perf_counter()-start, 4))
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"HTTP request failed: {type(exc).__name__}: {str(exc)[:150]}", duration_seconds=round(time.perf_counter()-start, 4))


class HTTPXScanner(WebScanner):
    name = "httpx"
    package = "httpx"
    async def _request_async(self):
        import httpx
        timeout = httpx.Timeout(self.timeout)
        async with httpx.AsyncClient(timeout=timeout, verify=True, follow_redirects=False, headers={"User-Agent": "TreatMind-Security-Assessment/0.1"}) as client:
            url, chain, blocked = self.target.identifier, [], None
            for _ in range(self.max_redirects + 1):
                response = await client.get(url)
                if response.status_code not in {301,302,303,307,308} or "location" not in response.headers: break
                dest = urljoin(url, response.headers["location"]); chain.append({"status": response.status_code, "url": url, "destination": dest})
                if not url_in_scope(self.target, dest): blocked = dest; break
                url = dest
            body = response.text[:256_000]
            return response, chain, blocked, body, str(response.http_version)
    def run_scan(self):
        start = time.perf_counter()
        try:
            self.validate_target(self.target)
            import httpx
            with httpx.Client(timeout=httpx.Timeout(self.timeout),verify=True,follow_redirects=False,headers={"User-Agent":"TreatMind-Security-Assessment/0.1"}) as client:
                head=client.head(self.target.identifier)
                url,chain,blocked=self.target.identifier,[],None
                for _ in range(self.max_redirects+1):
                    response=client.get(url)
                    if response.status_code not in {301,302,303,307,308} or "location" not in response.headers:break
                    dest=urljoin(url,response.headers["location"]);chain.append({"status":response.status_code,"url":url,"destination":dest})
                    if not url_in_scope(self.target,dest):blocked=dest;break
                    url=dest
                body=response.text[:256_000];version=str(response.http_version)
            data, findings = inspect_response(self.target, response, chain, blocked, body)
            data["head_status_code"] = head.status_code; data["http_version"] = version; data["findings"] = findings
            return self._exec(data, start)
        except Exception as exc: return ToolExecution(self.name, ExecutionStatus.FAILED, f"HTTPX request failed: {type(exc).__name__}: {str(exc)[:150]}", duration_seconds=round(time.perf_counter()-start, 4))


class AiohttpScanner(WebScanner):
    name = "aiohttp"
    package = "aiohttp"
    def __init__(self, timeout=8, concurrency=2, max_redirects=5):
        super().__init__(timeout, max_redirects); self.concurrency = max(1, min(int(concurrency), 4))
    async def _run(self):
        import aiohttp
        connector = aiohttp.TCPConnector(ssl=True, limit=self.concurrency)
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout, auto_decompress=True, headers={"User-Agent": "TreatMind-Security-Assessment/0.1"}) as session:
            semaphore=asyncio.Semaphore(self.concurrency)
            async def probe(method):
                url,chain,blocked=self.target.identifier,[],None
                for _ in range(self.max_redirects+1):
                    async with semaphore:
                        async with session.request(method,url,allow_redirects=False) as response:
                            status,headers=response.status,dict(response.headers)
                            body=(await response.content.read(256_000)).decode(response.charset or "utf-8",errors="replace") if method=="GET" else ""
                    if status not in {301,302,303,307,308} or "Location" not in headers:
                        class Response: pass
                        final=Response();final.status_code=status;final.headers=headers;final.url=url
                        return final,chain,blocked,body
                    dest=urljoin(url,headers["Location"]);chain.append({"status":status,"url":url,"destination":dest})
                    if not url_in_scope(self.target,dest):
                        class Response: pass
                        final=Response();final.status_code=status;final.headers=headers;final.url=url
                        return final,chain,dest,body
                    url=dest
                raise RuntimeError("redirect limit exceeded")
            head_result,get_result=await asyncio.gather(probe("HEAD"),probe("GET"))
            response,chain,blocked,body=get_result
            metadata,findings=inspect_response(self.target,response,chain,blocked,body)
            metadata["head_status_code"]=head_result[0].status_code
            return {**metadata,"findings":findings}
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target); data=asyncio.run(self._run()); return self._exec(data,start)
        except Exception as exc: return ToolExecution(self.name, ExecutionStatus.FAILED, f"aiohttp request failed: {type(exc).__name__}: {str(exc)[:150]}", duration_seconds=round(time.perf_counter()-start,4))


class HTMLScanner(WebScanner):
    name = "beautifulsoup4"
    package = "bs4"
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            from bs4 import BeautifulSoup
            import requests
            response=requests.get(self.target.identifier, timeout=self.timeout, allow_redirects=False, verify=True, headers={"User-Agent":"TreatMind-Security-Assessment/0.1"}, stream=True)
            if response.is_redirect or response.is_permanent_redirect:
                dest=urljoin(self.target.identifier, response.headers.get("Location", ""))
                if not url_in_scope(self.target, dest):
                    class Resp: pass
                    item=Resp(); item.url=self.target.identifier; item.status_code=response.status_code; item.headers=response.headers
                    data, findings=inspect_response(self.target,item,[],dest)
                    data.update({"html":{},"findings":findings}); return self._exec(data,start)
            body=response.raw.read(1_000_000, decode_content=True).decode(response.encoding or "utf-8", errors="replace")
            soup=BeautifulSoup(body,"html.parser")
            forms=[]
            for form in soup.find_all("form"):
                forms.append({"method":str(form.get("method","get")).lower(),"action":urljoin(response.url,form.get("action",response.url)),"inputs":[{"type":i.get("type","text"),"name":i.get("name"),"autocomplete":i.get("autocomplete")} for i in form.find_all("input")]})
            links=[urljoin(response.url,a.get("href")) for a in soup.find_all("a",href=True)][:200]
            resources=[]
            for tag,attr in (("script","src"),("iframe","src"),("img","src"),("link","href")):
                resources.extend(urljoin(response.url,x.get(attr)) for x in soup.find_all(tag) if x.get(attr))
            external=sorted({urlparse(x).hostname for x in resources if urlparse(x).hostname and not url_in_scope(self.target,x)})
            html={"title":soup.title.string.strip() if soup.title and soup.title.string else None,"forms":forms,"links":links,"external_resource_hosts":external,"scripts":len(soup.find_all("script")),"iframes":len(soup.find_all("iframe")),"password_fields":sum(i.get("type","text").lower()=="password" for i in soup.find_all("input")),"meta":{m.get("name",m.get("property")):m.get("content") for m in soup.find_all("meta") if m.get("name") or m.get("property")}}
            if response.url.startswith("https://"):
                html["mixed_content"]=[x for x in resources if x.startswith("http://")]
            metadata, findings=inspect_response(self.target,response,[],None,"")
            if external: findings.append({"title":"External resources referenced","description":"HTML references resources on external hosts; they were recorded but not requested.","severity":Severity.INFORMATIONAL,"evidence":{"hosts":external},"classification":"observation"})
            if html.get("mixed_content"): findings.append({"title":"Mixed content references","description":"HTTPS page markup references HTTP resources.","severity":Severity.LOW,"evidence":{"count":len(html["mixed_content"])},"classification":"configuration_warning"})
            metadata.update({"html":html,"findings":findings}); return self._exec(metadata,start)
        except Exception as exc: return ToolExecution(self.name,ExecutionStatus.FAILED,f"HTML inspection failed: {type(exc).__name__}: {str(exc)[:150]}",duration_seconds=round(time.perf_counter()-start,4))


class SeleniumScanner(WebScanner):
    name="selenium"; package="selenium"
    def __init__(self,timeout=8,max_redirects=5): super().__init__(timeout,max_redirects); self.driver=None
    def check_dependencies(self):
        ok,msg=self._dependency(self.package)
        if not ok:return ok,msg
        browser=any(shutil.which(name) for name in ("chrome","chromium","chromium-browser","msedge","google-chrome"))
        driver=bool(shutil.which("chromedriver"))
        if not browser:return False,"Chrome/Chromium/Edge browser executable was not found."
        if not driver:return False,"ChromeDriver was not found on PATH."
        return True,""
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            from selenium.webdriver.chrome.service import Service
            opts=Options(); opts.add_argument("--headless=new"); opts.add_argument("--disable-dev-shm-usage"); opts.add_argument("--no-sandbox")
            for argument in browser_scope_arguments(self.target): opts.add_argument(argument)
            # A named driver keeps Selenium Manager from looking for downloads and sending usage statistics.
            service=Service(executable_path=shutil.which("chromedriver"))
            self.driver=webdriver.Chrome(options=opts,service=service); self.driver.set_page_load_timeout(self.timeout); self.driver.get(self.target.identifier)
            final=self.driver.current_url
            if not self.target.scope_matches(final): return ToolExecution(self.name,ExecutionStatus.FAILED,"Browser navigation left authorized host scope; page inspection stopped.",duration_seconds=round(time.perf_counter()-start,4))
            data={"url":final,"title":self.driver.title,"forms":self.driver.execute_script("return Array.from(document.forms).map(f=>({method:f.method,action:f.action,inputs:Array.from(f.elements).map(e=>({type:e.type,name:e.name}))}))"),"cookies":[{"name":c.get("name"),"secure":c.get("secure",False),"httponly":c.get("httpOnly",False),"samesite":c.get("sameSite")} for c in self.driver.get_cookies()],"scripts":self.driver.execute_script("return document.scripts.length"),"javascript_enabled":True}
            return self._exec({**data,"findings":[]},start)
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"Selenium browser check failed: {type(exc).__name__}: {str(exc)[:150]}",duration_seconds=round(time.perf_counter()-start,4))
        finally:self.cleanup()
    def cleanup(self):
        if self.driver:
            try:self.driver.quit()
            finally:self.driver=None


class PlaywrightScanner(WebScanner):
    name="playwright"; package="playwright"
    def check_dependencies(self):
        ok,msg=self._dependency(self.package)
        if not ok:return ok,msg
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                if not os.path.isfile(p.chromium.executable_path):return False,"UNSUPPORTED: Playwright Chromium is not installed; run 'playwright install chromium'."
        except Exception as exc:return False,f"UNSUPPORTED: Playwright browser runtime unavailable: {type(exc).__name__}"
        return True,""
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            from playwright.sync_api import sync_playwright
            requests_seen=[]; responses=[]; console=[]; page_errors=[]
            with sync_playwright() as p:
                browser=p.chromium.launch(headless=True,args=browser_scope_arguments(self.target)); page=browser.new_page()
                page.route("**/*", lambda route: route.continue_() if url_in_scope(self.target, route.request.url) else route.abort())
                page.on("request",lambda r: requests_seen.append({"url":r.url,"method":r.method}) if len(requests_seen)<200 else None)
                page.on("response",lambda r: responses.append({"url":r.url,"status":r.status}) if len(responses)<200 else None)
                page.on("console",lambda m: console.append({"type":m.type,"text":m.text[:200]}) if m.type=="error" and len(console)<50 else None)
                page.on("pageerror",lambda e: page_errors.append(str(e)[:200]) if len(page_errors)<50 else None)
                response=page.goto(self.target.identifier,timeout=int(self.timeout*1000),wait_until="domcontentloaded")
                if not url_in_scope(self.target,page.url): raise ValueError("Browser navigation left authorized host scope")
                data={"url":page.url,"title":page.title(),"status_code":response.status if response else None,"headers":redact_headers(response.all_headers()) if response else {},"requests":requests_seen,"responses":responses,"console_errors":console,"page_errors":page_errors,"forms":page.locator("form").count(),"cookies":[{"name":c.get("name"),"secure":c.get("secure"),"httpOnly":c.get("httpOnly"),"sameSite":c.get("sameSite")} for c in page.context.cookies()]}
                browser.close()
            data["findings"]=[]
            if page_errors or console:data["findings"].append({"title":"Browser JavaScript errors observed","description":"The browser reported JavaScript errors during page load.","severity":Severity.INFORMATIONAL,"evidence":{"console_errors":console,"page_errors":page_errors},"classification":"observation"})
            return self._exec(data,start)
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"Playwright browser check failed: {type(exc).__name__}: {str(exc)[:150]}",duration_seconds=round(time.perf_counter()-start,4))


class WAFScanner(WebScanner):
    name="wafw00f"; package="wafw00f"
    def _command(self):
        command=shutil.which("wafw00f")
        if command:return command
        candidate=os.path.join(os.path.dirname(sys.executable),"wafw00f.exe" if sys.platform=="win32" else "wafw00f")
        return candidate if os.path.isfile(candidate) else None
    def check_dependencies(self):
        ok,msg=self._dependency(self.package)
        if not ok:return ok,msg
        if not self._command():return False,"WAFW00F command was not found on PATH or the active Python environment."
        return True,""
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            # Disable WAFW00F redirect following: only the authorized URL may be probed.
            with tempfile.TemporaryDirectory(prefix="treatmind-waf-") as directory:
                output=os.path.join(directory,"result.json")
                proc=subprocess.run([self._command(),"-r","-f","json","-o",output,self.target.identifier],capture_output=True,text=True,timeout=self.timeout,check=False)
                try:
                    with open(output,encoding="utf-8") as stream:raw=json.load(stream)
                except (OSError,json.JSONDecodeError): raw={"output":proc.stdout[:2000],"returncode":proc.returncode}
            parsed=self.parse_results(raw)
            return self._exec(parsed,start)
        except subprocess.TimeoutExpired:return ToolExecution(self.name,ExecutionStatus.FAILED,"WAF fingerprinting timed out.",duration_seconds=round(time.perf_counter()-start,4))
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"WAF fingerprinting failed: {type(exc).__name__}: {str(exc)[:150]}",duration_seconds=round(time.perf_counter()-start,4))
    def parse_results(self,raw):
        item=raw[0] if isinstance(raw,list) and raw else raw
        if not isinstance(item,dict):return {"detected":None,"vendor":None,"evidence":str(item)[:500],"findings":[]}
        vendor=item.get("firewall") or item.get("waf") or item.get("vendor")
        # WAFW00F writes the text "None" when it identifies nothing.
        if str(vendor or "").strip().casefold() in {"","none"} or item.get("detected") is False:vendor=None
        detected=bool(vendor)
        findings=[]
        if vendor:findings.append({"title":"Web application firewall detected","description":"WAFW00F identified a possible WAF vendor.","severity":Severity.INFORMATIONAL,"evidence":{"vendor":vendor},"classification":"observation"})
        return {"detected":detected,"vendor":vendor,"evidence":item,"findings":findings}


class MitmproxyScanner(WebScanner):
    name="mitmproxy"; package="mitmproxy"
    def check_dependencies(self):
        if sys.platform == "win32":return False,"UNSUPPORTED: mitmproxy capture integration is supported on Linux/macOS; Windows host support is not provided."
        ok,msg=self._dependency(self.package)
        if not ok:return ok,msg
        if not os.getenv("TREATMIND_MITMPROXY_URL"):return False,"CONFIG: Set TREATMIND_MITMPROXY_URL to an explicitly configured local testing proxy."
        return True,""
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            proxy=os.environ["TREATMIND_MITMPROXY_URL"]; parsed=urlparse(proxy)
            if parsed.scheme not in {"http","https"} or parsed.hostname not in {"127.0.0.1","localhost","::1"}:raise ValueError("Mitmproxy endpoint must be a local HTTP(S) proxy")
            import requests
            with requests.Session() as session:
                session.proxies={"http":proxy,"https":proxy}; session.trust_env=False
                response=session.get(self.target.identifier,timeout=self.timeout,allow_redirects=False,verify=True,stream=True)
                body=""
                try:body=response.raw.read(128_000,decode_content=True).decode(response.encoding or "utf-8",errors="replace")
                except Exception:pass
                metadata,findings=inspect_response(self.target,response,[],None,body)
                metadata["traffic_summary"]={"request_method":"GET","request_headers":{"User-Agent":"TreatMind-Security-Assessment/0.1"},"response_status":response.status_code,"response_headers":redact_headers(response.headers),"body_recorded":False}
                metadata["body"]=""; metadata["findings"]=findings
                return self._exec(metadata,start,"Used explicitly configured local mitmproxy; traffic bodies and secrets are not included in summaries.")
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"Local proxy inspection failed: {type(exc).__name__}: {str(exc)[:150]}",duration_seconds=round(time.perf_counter()-start,4))


WEB_SCANNERS=(RequestsScanner,HTTPXScanner,AiohttpScanner,HTMLScanner,SeleniumScanner,PlaywrightScanner,WAFScanner,MitmproxyScanner)
def register_web_plugins(plugin_manager):
    for scanner in WEB_SCANNERS:plugin_manager.register(scanner)
    return plugin_manager
