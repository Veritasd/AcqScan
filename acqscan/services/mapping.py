# 资产测绘 - 把 FoFa / 鹰图 Hunter / 360 Quake / Shodan 全揉一起
# 表格化输出:  IP / 域名 / 端口 / 服务 / 协议 / 标题 / 来源
import base64
import socket
import threading
import time

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# 配置文件位置
ASSET_KEYS = "config/asset_keys.ini"
SHODAN_KEYS = "config/shodan_config.ini"


def _read_keys(path):
    import configparser
    c = configparser.ConfigParser()
    c.read(path, encoding="utf-8")
    out = {}
    for sec in c.sections():
        out[sec] = dict(c.items(sec))
    return out


def _domain_of(url_or_host):
    if "://" in url_or_host:
        try:
            from urllib.parse import urlparse
            url_or_host = urlparse(url_or_host).netloc
        except Exception:
            pass
    return url_or_host.split(":")[0]


def search_fofa(query, email, key, limit=10, timeout=8):
    if not (email and key):
        return [], "fofa key 没配, 跳过"
    qb = base64.b64encode(query.encode()).decode()
    try:
        r = requests.get(
            "https://fofa.info/api/v1/search/all",
            params={"email": email, "key": key, "qbase64": qb, "size": limit, "page": 1},
            timeout=timeout,
        ).json()
    except Exception as e:
        return [], f"fofa 请求挂了: {e}"
    if r.get("error") is True:
        return [], r.get("errmsg", "fofa 报错")
    out = []
    # fofa 默认字段顺序: host,ip,port,protocol,country,city,server,title
    for row in r.get("results", []):
        out.append({
            "source": "FoFa",
            "ip":     row[1] if len(row) > 1 else "",
            "domain": _domain_of(row[0]) if row else "",
            "port":   row[2] if len(row) > 2 else "",
            "proto":  row[3] if len(row) > 3 else "",
            "server": row[6] if len(row) > 6 else "",
            "title":  row[7] if len(row) > 7 else "",
        })
    return out, None


def search_hunter(query, key, limit=10, timeout=8):
    if not key:
        return [], "hunter key 没配, 跳过"
    qb = base64.urlsafe_b64encode(query.encode()).decode()
    # 鹰图 page_size 只认 1 / 10, 别的全报"页大小不合法"
    # 用户填 1~5 都按 1 查, 5+ 都按 10 查
    page_size = 10 if limit > 5 else 1
    try:
        r = requests.get(
            "https://hunter.qianxin.com/openApi/search",
            params={"api-key": key, "search": qb, "page": 1, "page_size": page_size},
            timeout=timeout,
        ).json()
    except Exception as e:
        return [], f"hunter 请求挂了: {e}"
    if r.get("code") != 200:
        return [], r.get("message", "hunter 报错")
    arr = (r.get("data") or {}).get("arr") or []
    out = []
    for x in arr:
        out.append({
            "source": "Hunter",
            "ip":     x.get("ip", ""),
            "domain": x.get("domain", "") or _domain_of(x.get("url", "")),
            "port":   str(x.get("port", "")),
            "proto":  x.get("protocol", ""),
            "server": x.get("os", ""),
            "title":  x.get("web_title", ""),
        })
    return out, None


def search_quake(query, key, limit=10, timeout=8):
    if not key:
        return [], "quake key 没配, 跳过"
    try:
        r = requests.post(
            "https://quake.360.net/api/v3/search/quake_service",
            headers={"X-QuakeToken": key, "Content-Type": "application/json"},
            json={"query": query, "start": 0, "size": limit},
            timeout=timeout,
        ).json()
    except Exception as e:
        return [], f"quake 请求挂了: {e}"
    if "data" not in r:
        return [], r.get("message", "quake 报错")
    arr = r["data"] if isinstance(r["data"], list) else []
    out = []
    for x in arr:
        svc = x.get("service") or {}
        out.append({
            "source": "Quake",
            "ip":     x.get("ip", ""),
            "domain": " ".join(x.get("domain", []) or []),
            "port":   str(svc.get("port", "")),
            "proto":  svc.get("name", ""),
            "server": svc.get("http", {}).get("server", "") if isinstance(svc.get("http"), dict) else "",
            "title":  svc.get("http", {}).get("title", "") if isinstance(svc.get("http"), dict) else "",
        })
    return out, None


def search_shodan(query, api_key, limit=10, timeout=8):
    if not api_key:
        return [], "shodan key 没配, 跳过"
    try:
        import shodan
        api = shodan.Shodan(api_key)
    except ImportError:
        return [], "pip install shodan"

    # 简单判断: ip 单体还是搜索语句
    rows = []
    err = None
    if _looks_like_ip(query):
        try:
            h = api.host(query)
            rows.append(h)
        except Exception as e:
            err = f"shodan host 挂了: {e}"
    else:
        try:
            for h in api.search_cursor(query):
                rows.append(h)
                if len(rows) >= limit:
                    break
        except Exception as e:
            err = f"shodan search 挂了: {e}"

    if err:
        return [], err
    out = []
    for h in rows:
        for p in h.get("ports", []):
            out.append({
                "source": "Shodan",
                "ip":     h.get("ip_str", ""),
                "domain": (h.get("hostnames") or [""])[0],
                "port":   str(p),
                "proto":  "",
                "server": h.get("product", "") or "",
                "title":  h.get("data", "")[:80] if h.get("data") else "",
            })
    return out, None


def _looks_like_ip(s):
    s = s.strip()
    if " " in s or "=" in s or ":" in s and not s.count(":") == 1:
        return False
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except Exception:
        return False


def run_all(query, limit=10, engine="all", on_row=None, on_progress=None):
    """多线程并查, 谁先回就先放, 表格合并
    on_row(row):  每拿到一条, 推一条
    on_progress(p): 进度更新
    """
    import os
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    keys = _read_keys(os.path.join(root, ASSET_KEYS))
    shodan = _read_keys(os.path.join(root, SHODAN_KEYS))

    fofa_e = (keys.get("fofa") or {}).get("email", "")
    fofa_k = (keys.get("fofa") or {}).get("key", "")
    hunt_k = (keys.get("hunter") or {}).get("key", "")
    quak_k = (keys.get("quake") or {}).get("key", "")
    shod_k = (shodan.get("shodan") or {}).get("api_key", "")

    bag = []
    errors = {}
    lock = threading.Lock()
    en = (engine or "all").lower()

    def worker(name, fn, *args):
        try:
            rows, err = fn(*args)
        except Exception as e:
            rows, err = [], f"{name} 异常: {e}"
        with lock:
            bag.extend(rows)
            if err:
                errors[name] = err
        # 一条条推, 边跑边看
        for r in rows:
            if on_row:
                try: on_row(r)
                except Exception: pass

    ts = []
    if en in ("all", "fofa"):
        ts.append(threading.Thread(target=worker, args=("fofa", search_fofa, query, fofa_e, fofa_k, limit), daemon=True))
    if en in ("all", "hunter"):
        ts.append(threading.Thread(target=worker, args=("hunter", search_hunter, query, hunt_k, limit), daemon=True))
    if en in ("all", "quake"):
        ts.append(threading.Thread(target=worker, args=("quake", search_quake, query, quak_k, limit), daemon=True))
    if en in ("all", "shodan"):
        ts.append(threading.Thread(target=worker, args=("shodan", search_shodan, query, shod_k, limit), daemon=True))
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=20)
    if on_progress:
        try: on_progress("100%")
        except Exception: pass

    return {
        "rows":   bag,
        "errors": errors,
        "summary": {
            "total":    len(bag),
            "ip_only":  len([r for r in bag if r["ip"] and not r["domain"]]),
            "with_dom": len([r for r in bag if r["domain"]]),
        },
    }
