# 情报追踪 - IP / 手机号 / 域名 whois / IP 反查
# 是把原来那些零碎接口都收口到一个模块
import re
import socket

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)


def ip_lookup(ip):
    """ipwho.is 拉一遍, 顺手反查 hostname"""
    out = {"ip": ip, "ok": False}
    try:
        r = requests.get(f"http://ipwho.is/{ip}", timeout=6).json()
        if r.get("success"):
            out.update({
                "ok": True,
                "type":   r.get("type"),
                "country": r.get("country"),
                "region":  r.get("region"),
                "city":    r.get("city"),
                "isp":     r.get("isp"),
                "asn":     r.get("asn"),
                "lat":     r.get("latitude"),
                "lon":     r.get("longitude"),
                "tz":      r.get("timezone", {}).get("id") if isinstance(r.get("timezone"), dict) else r.get("timezone"),
            })
        else:
            out["error"] = "ipwho 返回 success=false"
    except Exception as e:
        out["error"] = f"ipwho 挂了: {e}"
    try:
        out["hostname"] = socket.gethostbyaddr(ip)[0]
    except Exception:
        out["hostname"] = "-"
    return out


def phone_lookup(phone, region="CN"):
    """phonenumbers 库, 没装就走 503"""
    out = {"phone": phone, "ok": False}
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone
    except ImportError:
        out["error"] = "pip install phonenumbers"
        return out
    try:
        parsed = phonenumbers.parse(phone, region)
        if not phonenumbers.is_valid_number(parsed):
            out["error"] = "号码不合法"
            return out
        out.update({
            "ok": True,
            "location":  geocoder.description_for_number(parsed, "zh-CN"),
            "operator":  carrier.name_for_number(parsed, "zh-CN"),
            "country":   phonenumbers.region_code_for_number(parsed),
            "timezone":  ", ".join(timezone.time_zones_for_geographical_number(parsed)),
            "e164":      phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
        })
    except Exception as e:
        out["error"] = f"解析挂了: {e}"
    return out


def whois_lookup(domain):
    """whois 查询"""
    out = {"domain": domain, "ok": False}
    try:
        import whois
    except ImportError:
        out["error"] = "pip install python-whois"
        return out
    try:
        w = whois.whois(domain)
        fields = ("domain_name", "registrar", "whois_server", "creation_date",
                  "expiration_date", "updated_date", "name_servers", "status",
                  "emails", "org", "country", "state", "city", "address", "dnssec")
        result = {}
        for k in fields:
            v = w.get(k) if hasattr(w, "get") else getattr(w, k, None)
            if v is None:
                continue
            if isinstance(v, (list, tuple)):
                v = ", ".join(str(x) for x in v)
            import datetime
            if isinstance(v, (datetime.datetime, datetime.date)):
                v = v.isoformat()
            result[k] = str(v)
        out.update({"ok": True, "result": result})
    except Exception as e:
        out["error"] = f"whois 挂了: {e}"
    return out


def reverse_ip(ip):
    """IP 反查域名, 用 hackertarget 的免费接口"""
    out = {"ip": ip, "ok": False}
    try:
        socket.inet_aton(ip)
    except OSError:
        out["error"] = "IP 格式不对"
        return out
    try:
        r = requests.get(f"https://api.hackertarget.com/reverseiplookup/?q={ip}", timeout=8)
        if "No results" in r.text:
            out["domains"] = []
        else:
            out["domains"] = [x.strip() for x in r.text.splitlines() if x.strip()]
        out["ok"] = True
    except Exception as e:
        out["error"] = f"反查挂了: {e}"
        out["domains"] = []
    return out


def gather_emails(domain):
    """从搜索引擎聚合, 实际工程里应该是真抓, 这里给个示意"""
    users = ["admin", "info", "support", "webmaster", "contact", "security", "noreply"]
    return [f"{u}@{domain}" for u in users]
