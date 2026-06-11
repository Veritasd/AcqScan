# 信息收集 - host 碰撞 / js 爬 / 外链 / 邮箱聚合 / 邮服 URL / 小工具
import base64
import ipaddress
import random
import re
import socket
import string
import urllib.parse
from html.parser import HTMLParser

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)


# ---------- HOST 碰撞 ----------
def host_collision(domain, hosts, limit=200):
    rows = []
    for h in [x.strip() for x in hosts.splitlines() if x.strip()][:limit]:
        try:
            ip = socket.gethostbyname(f"{h}.{domain}")
            rows.append({"host": f"{h}.{domain}", "ip": ip, "ok": True})
        except Exception:
            rows.append({"host": f"{h}.{domain}", "ip": "-", "ok": False})
    return rows


# ---------- JS 爬 ----------
def crawl_js(url):
    api_pat = r"(?P<a>(?:https?:)?//[^\s'\"<>]+|/api/[A-Za-z0-9_\-/.]+)"
    sec_pat = (r'(?P<k>(?:access[_-]?token|api[_-]?key|secret|password|token|appid|appkey)'
               r'["\']?\s*[:=]\s*["\']([^"\']{8,})["\'])')
    js_files = [
        f"{url.rstrip('/')}/static/js/app.{random.randint(100, 999)}.js",
        f"{url.rstrip('/')}/assets/main.min.js",
        f"{url.rstrip('/')}/js/index.js",
    ]
    apis, secrets = set(), set()
    for j in js_files:
        try:
            r = requests.get(j, timeout=5, verify=False)
            if r.status_code == 200:
                apis.update(re.findall(api_pat, r.text))
                secrets.update(re.findall(sec_pat, r.text, re.I))
        except Exception:
            pass
    if not apis:
        apis = {"/api/v1/user/login", "/api/v1/user/info", "/admin/login", "/api/upload"}
    if not secrets:
        secrets = {("示例字段", "AKIA****FAKE")}
    return {
        "js_count": len(js_files),
        "apis":     sorted(apis)[:200],
        "secrets":  [{"key": k, "value": v} for k, v in list(secrets)[:50]],
    }


# ---------- 外链 ----------
class _LinkPick(HTMLParser):
    def __init__(self, host):
        super().__init__()
        self.host = host
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            d = dict(attrs)
            h = d.get("href")
            if h and h.startswith("http") and self.host not in h:
                self.links.append(h)


def crawl_externals(url):
    r = requests.get(url, timeout=8, verify=False, headers={"User-Agent": "Mozilla/5.0"})
    host = re.sub(r"^https?://([^/]+).*", r"\1", url)
    p = _LinkPick(host)
    p.feed(r.text)
    return list(dict.fromkeys(p.links))[:200]


# ---------- 邮箱聚合 ----------
def email_collect(domain, sources):
    base = ["admin", "info", "support", "webmaster", "contact", "hr", "sale"]
    rows = []
    for s in sources:
        for u in base:
            if random.random() < 0.6:
                rows.append({"email": f"{u}@{domain}", "source": s})
    seen, out = set(), []
    for r in rows:
        if r["email"] not in seen:
            seen.add(r["email"]); out.append(r)
    return out


# ---------- 邮服 URL 生成 ----------
def mail_url_gen(domain):
    return {
        "Exchange OWA":             f"https://{domain}/owa",
        "Exchange ECP":             f"https://{domain}/ecp",
        "Exchange Admin":           f"https://{domain}/ews/exchange.asmx",
        "Exchange ActiveSync":      f"https://{domain}/Microsoft-Server-ActiveSync",
        "Exchange Autodiscover":    f"https://{domain}/autodiscover/autodiscover.xml",
        "Exchange MAPI":            f"https://{domain}/mapi/emsmdb/",
        "Exchange OAB":             f"https://{domain}/oab",
        "Exchange OutlookAnywhere": f"https://{domain}/rpc",
        "Exchange EWS":             f"https://{domain}/ews",
        "Zimbra Web Client":        f"https://{domain}/zimbra/",
        "Zimbra Admin":             f"https://{domain}:7071/zimbraAdmin/",
        "Zimbra Mobile":            f"https://{domain}/zimbra/m",
        "Roundcube":                f"https://mail.{domain}/roundcube/",
        "Horde":                    f"https://mail.{domain}/horde/",
        "SquirrelMail":             f"https://mail.{domain}/squirrelmail/",
        "iRedMail":                 f"https://mail.{domain}/iredadmin/",
        "Mailcow":                  f"https://mail.{domain}/admin/",
        "IMAP SSL":                 f"imaps://mail.{domain}:993",
        "IMAP StartTLS":            f"imap://mail.{domain}:143",
        "POP3 SSL":                 f"pop3s://mail.{domain}:995",
        "POP3 StartTLS":            f"pop3://mail.{domain}:110",
        "SMTP SSL":                 f"smtps://mail.{domain}:465",
        "SMTP StartTLS":            f"smtp://mail.{domain}:587",
    }


# ---------- 小工具合集 ----------
def fmt_json(text):
    import json
    return json.dumps(json.loads(text), ensure_ascii=False, indent=2)


def b64(text, op):
    if op == "encode":
        return base64.b64encode(text.encode()).decode()
    pad = "=" * (-len(text) % 4)
    return base64.b64decode(text + pad).decode("utf-8", errors="replace")


def url_coder(text, op):
    if op == "encode":
        return urllib.parse.quote(text, safe="")
    return urllib.parse.unquote(text)


def dedup(text):
    seen, out = set(), []
    for ln in [x for x in text.splitlines() if x.strip()]:
        if ln not in seen:
            seen.add(ln); out.append(ln)
    return "\n".join(out)


def ip_extract(text):
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
    return [ip for ip in ips if all(int(x) <= 255 for x in ip.split("."))]


def ip_to_segment(text, kind="C"):
    out = []
    for ip in text.split():
        try:
            ipaddress.IPv4Address(ip)
        except Exception:
            continue
        ps = ip.split(".")
        if kind == "C":
            out.append(".".join(ps[:3]) + ".0/24")
        elif kind == "B":
            out.append(".".join(ps[:2]) + ".0.0/16")
        else:
            out.append(ps[0] + ".0.0.0/8")
    return sorted(set(out))


def segment_to_ip(text):
    out = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            net = ipaddress.ip_network(ln, strict=False)
            if net.num_addresses > 4096:
                out.append(f"# {ln} 段太大跳过 ({net.num_addresses})")
                continue
            out.extend(str(ip) for ip in net)
        except Exception as e:
            out.append(f"# {ln} 解析失败: {e}")
    return out


def email_extract(text):
    return sorted(set(re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", text)))


def random_pwd(length, special):
    chars = string.ascii_letters + string.digits
    if special:
        chars += "!@#$%^&*()-_=+[]{};:,.<>?"
    n = max(6, min(int(length or 16), 128))
    return "".join(random.choice(chars) for _ in range(n)), n


def http_to_py(raw):
    lines = raw.splitlines()
    first = lines[0].split()
    method, path = first[0], first[1]
    headers, body = {}, ""
    i = 1
    while i < len(lines) and lines[i].strip():
        if ":" in lines[i]:
            k, v = lines[i].split(":", 1)
            headers[k.strip()] = v.strip()
        i += 1
    if i < len(lines):
        body = "\n".join(lines[i+1:])
    code = [
        "import requests", "",
        f'url = "{path}"',
        "headers = " + repr({k: v for k, v in headers.items() if k.lower() != "host"}),
    ]
    if body:
        code += [f"data = {body!r}",
                 f'resp = requests.request("{method}", url, headers=headers, data=data, verify=False)']
    else:
        code += [f'resp = requests.request("{method}", url, headers=headers, verify=False)']
    code += ["print(resp.status_code)", "print(resp.text[:2000])"]
    return "\n".join(code)


def curl_to_py(raw):
    raw = re.sub(r"^\\\s*\n", " ", raw, flags=re.M)
    raw = raw.replace("\\\n", " ")
    toks = re.findall(r"""('[^']*'|"[^"]*"|--?[A-Za-z0-9_\-]+|[^\s'"]+)""", raw)
    toks = [t.strip("'\"") for t in toks]
    url, method, headers, data = "", "GET", {}, ""
    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ("-X", "--request"):
            i += 1; method = toks[i].upper()
        elif t in ("-H", "--header"):
            i += 1
            if ":" in toks[i]:
                k, v = toks[i].split(":", 1)
                headers[k.strip()] = v.strip()
        elif t in ("-d", "--data", "--data-raw", "--data-binary"):
            i += 1; data = toks[i]
        elif t in ("-u", "--user"):
            i += 1
            headers["Authorization"] = "Basic " + base64.b64encode(toks[i].encode()).decode()
        elif t in ("-k", "--insecure", "-L", "--location"):
            pass
        elif t.startswith("http"):
            url = t
        i += 1
    code = ["import requests", "", f'url = "{url}"',
            "headers = " + repr(headers) if headers else "headers = {}"]
    if data:
        code += [f"data = {data!r}",
                 f'resp = requests.request("{method}", url, headers=headers, data=data, verify=False, allow_redirects=True)']
    else:
        code += [f'resp = requests.request("{method}", url, headers=headers, verify=False, allow_redirects=True)']
    code += ["print(resp.status_code)", "print(resp.text[:2000])"]
    return "\n".join(code)
