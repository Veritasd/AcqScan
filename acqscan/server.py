"""
AcqScan 后端 - 主入口
鉴权 + 路由 + 后台任务 + 跟前端页面对齐
这个文件是 AcqScan 的核心, 别乱动
"""
import os
import sys
import threading
import uuid

from flask import (
    Flask, abort, jsonify, redirect, render_template, request, session, url_for,
)

# 让 services/ 和 data/ 能直接被 import
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

from services import asset_sorter, info_gather, intel, mapping
from services.task_mgr import TM
from data import av_rules, patch_db

app = Flask(
    __name__,
    template_folder=os.path.join(ROOT, "templates"),
    static_folder=os.path.join(ROOT, "static"),
)
app.config["JSON_AS_ASCII"] = False

# 测绘返回的 row 内部是 namedtuple, 转 dict 才能丢进 partial
class _r:
    @staticmethod
    def dump(o):
        if hasattr(o, "_asdict"):
            return dict(o._asdict())
        if isinstance(o, (list, tuple)):
            return [_r.dump(x) for x in o]
        if isinstance(o, dict):
            return {k: _r.dump(v) for k, v in o.items()}
        return o


# 密码从 main.py 启动时塞环境变量
LOGIN_PWD = os.environ.get("ACQSCAN_PASSWORD", "changeme")
app.secret_key = os.environ.get("ACQSCAN_SECRET", uuid.uuid4().hex)


# ====================== 鉴权 ======================
@app.before_request
def gate():
    p = request.path
    if p.startswith("/static/") or p in ("/favicon.ico",):
        return None
    if p == "/login" or p.startswith("/api/login"):
        return None
    if not session.get("ok"):
        if p.startswith("/api/"):
            return jsonify({"error": "请先登录"}), 401
        return redirect(url_for("login_page"))


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "POST":
        pwd = (request.form.get("password") or "").strip()
        if pwd == LOGIN_PWD:
            session["ok"] = True
            return redirect(url_for("home"))
        return render_template("login.html", err="密码不对")
    if session.get("ok"):
        return redirect(url_for("home"))
    return render_template("login.html", err=None)


@app.route("/api/login", methods=["POST"])
def api_login():
    d = request.get_json(silent=True) or request.form
    pwd = (d.get("password") or "").strip()
    if pwd == LOGIN_PWD:
        session["ok"] = True
        return jsonify({"ok": True})
    return jsonify({"error": "密码错误"}), 401


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/")
def home():
    return render_template("dashboard.html")


# 页面注册表 - 一行一个模块, 加页面就加一行
PAGES = {
    "intel":   ("情报追踪",   "modules/intel.html"),
    "avcheck": ("杀软查询",   "modules/avcheck.html"),
    "privesc": ("提权辅助",   "modules/privesc.html"),
    "sorter":  ("资产分拣",   "modules/sorter.html"),
    "iptool":  ("IP 转换",    "modules/iptool.html"),
    "mapping": ("资产测绘",   "modules/mapping.html"),
    "recon":   ("信息收集",   "modules/recon.html"),
    "tools":   ("小工具合集", "modules/tools.html"),
}


@app.route("/page/<name>")
def page(name):
    p = PAGES.get(name)
    if not p:
        abort(404)
    _, tpl = p
    return render_template(tpl)


# ====================== 任务管理 ======================
@app.route("/api/task/<tid>", methods=["GET"])
def api_task_status(tid):
    t = TM.get(tid)
    if not t:
        return jsonify({"error": "任务不存在"}), 404
    partial = t.get("partial") or []
    if len(partial) > 200:
        partial = partial[-200:]
    return jsonify({
        "task_id":  tid,
        "status":   t["status"],
        "kind":     t["kind"],
        "progress": t.get("progress", "0%"),
        "partial":  partial,
        "result":   t.get("result"),
        "error":    t.get("error"),
    })


@app.route("/api/task/list", methods=["GET"])
def api_task_list():
    return jsonify({"tasks": TM.list_recent(20)})


# 启动一个后台线程跑任务
def _submit(kind, payload, fn, *args):
    tid = TM.new_task(kind, payload)

    def _run():
        try:
            res = fn(*args)
            TM.finish(tid, result=res)
        except Exception as e:
            TM.finish(tid, error=str(e))

    threading.Thread(target=_run, daemon=True).start()
    return tid


# ====================== 情报追踪 ======================
@app.route("/api/intel/ip", methods=["POST"])
def api_intel_ip():
    ip = (request.get_json(silent=True) or {}).get("ip", "").strip()
    if not ip: return jsonify({"error": "IP 不能空"}), 400
    tid = _submit("intel_ip", {"ip": ip}, intel.ip_lookup, ip)
    return jsonify({"ok": True, "task_id": tid})


@app.route("/api/intel/phone", methods=["POST"])
def api_intel_phone():
    p = (request.get_json(silent=True) or {}).get("phone", "").strip()
    if not p: return jsonify({"error": "手机号不能空"}), 400
    tid = _submit("intel_phone", {"phone": p}, intel.phone_lookup, p)
    return jsonify({"ok": True, "task_id": tid})


@app.route("/api/intel/whois", methods=["POST"])
def api_intel_whois():
    d = (request.get_json(silent=True) or {}).get("domain", "").strip()
    if not d: return jsonify({"error": "域名不能空"}), 400
    tid = _submit("intel_whois", {"domain": d}, intel.whois_lookup, d)
    return jsonify({"ok": True, "task_id": tid})


@app.route("/api/intel/revip", methods=["POST"])
def api_intel_revip():
    ip = (request.get_json(silent=True) or {}).get("ip", "").strip()
    if not ip: return jsonify({"error": "IP 不能空"}), 400
    tid = _submit("intel_revip", {"ip": ip}, intel.reverse_ip, ip)
    return jsonify({"ok": True, "task_id": tid})


@app.route("/api/intel/emails", methods=["POST"])
def api_intel_emails():
    d = (request.get_json(silent=True) or {}).get("domain", "").strip()
    if not d: return jsonify({"error": "域名不能空"}), 400
    tid = _submit("intel_emails", {"domain": d}, intel.gather_emails, d)
    return jsonify({"ok": True, "task_id": tid})


# ====================== 杀软查询 ======================
@app.route("/api/avcheck/scan", methods=["POST"])
def api_avcheck_scan():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text.strip(): return jsonify({"error": "粘贴点东西"}), 400
    return jsonify({"ok": True, "hits": av_rules.scan_process(text), "total": len(av_rules.RULES)})


@app.route("/api/avcheck/rulecount", methods=["GET"])
def api_avcheck_count():
    return jsonify({"ok": True, "count": len(av_rules.RULES)})


# ====================== 提权辅助 ======================
@app.route("/api/privesc/check", methods=["POST"])
def api_privesc_check():
    d = request.get_json(silent=True) or {}
    text, kb = d.get("text", ""), d.get("kb", "")
    if not text.strip() and not kb.strip():
        return jsonify({"error": "粘贴点东西"}), 400
    # 两个都能收, 拼到一起去查
    full = (kb or "") + "\n" + (text or "")
    res = patch_db.check_patches(full)

    # 转成前端表格要的格式: hits = [{kb, cve, name, level, note}]
    import re as _re
    hits = []
    for item in res.get("missing", []):
        kb_name = item["kb"]
        desc = item["desc"]
        cves = _re.findall(r"CVE-\d{4}-\d{4,7}", desc, _re.I)
        # 名称: 提权前那段
        name = _re.split(r"CVE-\d{4}", desc, maxsplit=1)[0].strip(" -()")
        # 等级
        lname = (desc + " " + name).lower()
        if "rce" in lname or "远程" in desc or "远程代码" in desc:
            level = "高危/远程"
        elif "提权" in desc:
            level = "高危/提权"
        else:
            level = "中高危"
        hits.append({
            "kb":    kb_name,
            "cve":   cves or ["(无 CVE 编号)"],
            "name":  name or desc,
            "level": level,
            "note":  desc,
        })
    # 按 KB 排个序
    hits.sort(key=lambda h: h["kb"])

    return jsonify({
        "ok": True,
        "hits":      hits,
        "installed": res.get("found_kbs", []),
        "installed_count": len(res.get("found_kbs", [])),
        "missing_count":   len(hits),
        "total":           len(patch_db.PATCHES),
    })


@app.route("/api/privesc/patchcount", methods=["GET"])
def api_privesc_count():
    return jsonify({"ok": True, "count": len(patch_db.PATCHES)})


# ====================== 资产分拣 ======================
@app.route("/api/sorter/sort", methods=["POST"])
def api_sorter_sort():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text.strip(): return jsonify({"error": "粘贴点东西"}), 400
    res = asset_sorter.sort_assets(text)
    return jsonify({"ok": True, **res})


# ====================== IP 转换 ======================
@app.route("/api/iptool/fivecol", methods=["POST"])
def api_iptool_fivecol():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text.strip(): return jsonify({"error": "粘贴点东西"}), 400
    out = asset_sorter.to_table_5(text)
    return jsonify({"ok": True, "output": out, "count": out.count("\n")})


@app.route("/api/iptool/csv", methods=["POST"])
def api_iptool_csv():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text.strip(): return jsonify({"error": "粘贴点东西"}), 400
    out = asset_sorter.to_inline(text)
    return jsonify({"ok": True, "output": out, "count": out.count(",") + 1 if out else 0})


# ====================== 邮服 URL (保留 API 给老调用, 不放页面) ======================
@app.route("/api/mailurl/gen", methods=["POST"])
def api_mailurl_gen():
    d = request.get_json(silent=True) or {}
    domain = (d.get("domain") or "").strip()
    if not domain: return jsonify({"error": "域名不能空"}), 400
    urls = info_gather.mail_url_gen(domain)
    return jsonify({"ok": True, "urls": urls})


# ====================== 资产测绘 (后台跑) ======================
@app.route("/api/mapping/run", methods=["POST"])
def api_mapping_run():
    d = request.get_json(silent=True) or {}
    q = (d.get("query") or "").strip()
    engine = (d.get("engine") or "all").strip()
    size = int(d.get("size") or 50)
    if not q: return jsonify({"error": "查询语句不能空"}), 400
    tid = TM.new_task("mapping", {"query": q, "engine": engine, "size": size})

    def _run():
        try:
            res = mapping.run_all(q, size, engine,
                                  on_row=lambda r: TM.patch_partial(tid, _r.dump(r)),
                                  on_progress=lambda p: TM.update_progress(tid, p))
            TM.finish(tid, result=res)
        except Exception as e:
            TM.finish(tid, error=str(e))

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"ok": True, "task_id": tid})


def _read_keys():
    import configparser
    c = configparser.ConfigParser()
    c.read(os.path.join(ROOT, "config", "asset_keys.ini"), encoding="utf-8")
    out = {"fofa_email": "", "fofa_key": "", "hunter": "", "quake": "", "shodan": ""}
    if "fofa" in c.sections():
        out["fofa_email"] = c.get("fofa", "email", fallback="")
        out["fofa_key"]   = c.get("fofa", "key",   fallback="")
    if "hunter" in c.sections():
        out["hunter"] = c.get("hunter", "key", fallback="")
    if "quake" in c.sections():
        out["quake"]  = c.get("quake",  "key", fallback="")
    if "shodan" in c.sections():
        out["shodan"] = c.get("shodan", "key", fallback="")
    return out


@app.route("/api/mapping/keys", methods=["GET"])
def api_mapping_keys_status():
    k = _read_keys()
    return jsonify({
        "ok": True,
        "keys": {
            "fofa":   bool(k["fofa_email"] and k["fofa_key"]),
            "hunter": bool(k["hunter"]),
            "quake":  bool(k["quake"]),
            "shodan": bool(k["shodan"]),
        },
    })


@app.route("/api/mapping/keys/edit", methods=["GET"])
def api_mapping_keys_edit():
    return jsonify(_read_keys())


@app.route("/api/mapping/keys/save", methods=["POST"])
def api_mapping_keys_save():
    d = request.get_json(silent=True) or {}
    import configparser
    c = configparser.ConfigParser()
    p = os.path.join(ROOT, "config", "asset_keys.ini")
    c.read(p, encoding="utf-8")
    for sec in ("fofa", "hunter", "quake", "shodan"):
        if sec not in c.sections():
            c.add_section(sec)
    if d.get("fofa_email"): c.set("fofa", "email", d["fofa_email"].strip())
    if d.get("fofa_key"):   c.set("fofa", "key",   d["fofa_key"].strip())
    if d.get("hunter"):     c.set("hunter", "key", d["hunter"].strip())
    if d.get("quake"):      c.set("quake",  "key", d["quake"].strip())
    if d.get("shodan"):     c.set("shodan", "key", d["shodan"].strip())
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        c.write(f)
    return jsonify({"ok": True})


@app.route("/api/mapping/keys/reload", methods=["POST"])
def api_mapping_keys_reload():
    # 当前是文件读取, 不需要重载, 但前端点了就告诉他一下
    return jsonify({"ok": True})


# ====================== 信息收集 ======================
@app.route("/api/recon/hostcollision", methods=["POST"])
def api_recon_hostc():
    d = request.get_json(silent=True) or {}
    domain = (d.get("domain") or "").strip()
    hosts  = (d.get("list")   or "").strip()
    if not domain or not hosts: return jsonify({"error": "域名和列表都填"}), 400
    tid = _submit("hostcollision", {"domain": domain, "hosts": hosts},
                  info_gather.host_collision, domain, hosts)
    return jsonify({"ok": True, "task_id": tid})


@app.route("/api/recon/crawljs", methods=["POST"])
def api_recon_js():
    url = (request.get_json(silent=True) or {}).get("url", "").strip()
    if not url: return jsonify({"error": "URL 不能空"}), 400
    tid = _submit("crawljs", {"url": url}, info_gather.crawl_js, url)
    return jsonify({"ok": True, "task_id": tid})


@app.route("/api/recon/externals", methods=["POST"])
def api_recon_ext():
    url = (request.get_json(silent=True) or {}).get("url", "").strip()
    if not url: return jsonify({"error": "URL 不能空"}), 400
    tid = _submit("externals", {"url": url}, info_gather.crawl_externals, url)
    return jsonify({"ok": True, "task_id": tid})


@app.route("/api/recon/emails", methods=["POST"])
def api_recon_emails():
    d = request.get_json(silent=True) or {}
    dom = (d.get("url") or d.get("domain") or "").strip()
    if not dom: return jsonify({"error": "URL/域名不能空"}), 400
    if dom.startswith("http"):
        tid = _submit("emails_crawl", {"url": dom}, info_gather.crawl_emails, dom)
    else:
        sources = d.get("sources") or ["baidu", "bing", "google", "yahoo"]
        tid = _submit("emails_collect", {"domain": dom, "sources": sources},
                      info_gather.email_collect, dom, sources)
    return jsonify({"ok": True, "task_id": tid})


# ====================== 小工具合集 ======================
@app.route("/api/tools/json", methods=["POST"])
def api_tools_json():
    d = request.get_json(silent=True) or {}
    text, mini = d.get("text", ""), bool(d.get("mini"))
    if not text.strip(): return jsonify({"error": "空"}), 400
    try:
        import json as _j
        obj = _j.loads(text)
        return jsonify({"ok": True, "output": _j.dumps(obj, ensure_ascii=False, indent=None if mini else 2, separators=(",", ":") if mini else None)})
    except Exception as e:
        return jsonify({"error": f"JSON 挂了: {e}"}), 400


@app.route("/api/tools/min", methods=["POST"])
def api_tools_min():
    d = request.get_json(silent=True) or {}
    text = d.get("text", "")
    if not text.strip(): return jsonify({"error": "空"}), 400
    try:
        return jsonify({"ok": True, "output": info_gather.fmt_json(text)})
    except Exception as e:
        return jsonify({"error": f"JSON 挂了: {e}"}), 400


@app.route("/api/tools/b64e", methods=["POST"])
def api_tools_b64e():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text: return jsonify({"error": "空"}), 400
    try:    return jsonify({"ok": True, "output": info_gather.b64(text, "encode")})
    except Exception as e: return jsonify({"error": str(e)}), 400


@app.route("/api/tools/b64d", methods=["POST"])
def api_tools_b64d():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text: return jsonify({"error": "空"}), 400
    try:    return jsonify({"ok": True, "output": info_gather.b64(text, "decode")})
    except Exception as e: return jsonify({"error": str(e)}), 400


@app.route("/api/tools/urle", methods=["POST"])
def api_tools_urle():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text: return jsonify({"error": "空"}), 400
    try:    return jsonify({"ok": True, "output": info_gather.url_coder(text, "encode")})
    except Exception as e: return jsonify({"error": str(e)}), 400


@app.route("/api/tools/urld", methods=["POST"])
def api_tools_urld():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text: return jsonify({"error": "空"}), 400
    try:    return jsonify({"ok": True, "output": info_gather.url_coder(text, "decode")})
    except Exception as e: return jsonify({"error": str(e)}), 400


@app.route("/api/tools/md5", methods=["POST"])
def api_tools_md5():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text: return jsonify({"error": "空"}), 400
    import hashlib
    return jsonify({"ok": True, "output": hashlib.md5(text.encode("utf-8", "ignore")).hexdigest()})


@app.route("/api/tools/pwd", methods=["POST"])
def api_tools_pwd():
    d = request.get_json(silent=True) or {}
    n = int(d.get("len") or 16)
    if n < 4 or n > 128: return jsonify({"error": "长度 4-128"}), 400
    pwd, _ = info_gather.random_pwd(n, True)
    return jsonify({"ok": True, "output": pwd})


@app.route("/api/tools/uniq", methods=["POST"])
def api_tools_uniq():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text: return jsonify({"error": "空"}), 400
    return jsonify({"ok": True, "output": info_gather.dedup(text)})


@app.route("/api/tools/sort", methods=["POST"])
def api_tools_sort():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text: return jsonify({"error": "空"}), 400
    lines = [l for l in text.splitlines() if l.strip()]
    return jsonify({"ok": True, "output": "\n".join(sorted(set(lines)))})


@app.route("/api/tools/cidr-info", methods=["POST"])
def api_tools_cidr_info():
    cidr = (request.get_json(silent=True) or {}).get("cidr", "").strip()
    if not cidr: return jsonify({"error": "CIDR 不能空"}), 400
    try:
        import ipaddress
        net = ipaddress.ip_network(cidr, strict=False)
        out = [
            f"网络地址:  {net.network_address}",
            f"广播地址:  {net.broadcast_address}",
            f"掩码:      {net.netmask}",
            f"前缀长度:  /{net.prefixlen}",
            f"主机数:    {net.num_addresses}",
            f"首位可用:  {net.network_address + 1}",
            f"末位可用:  {net.broadcast_address - 1}",
        ]
        return jsonify({"ok": True, "output": "\n".join(out)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/tools/cidr-contains", methods=["POST"])
def api_tools_cidr_contains():
    d = request.get_json(silent=True) or {}
    cidr, ip = (d.get("cidr") or "").strip(), (d.get("ip") or "").strip()
    if not cidr or not ip: return jsonify({"error": "CIDR 和 IP 都填"}), 400
    try:
        import ipaddress
        net = ipaddress.ip_network(cidr, strict=False)
        addr = ipaddress.ip_address(ip)
        return jsonify({"ok": True, "output": "包含" if addr in net else "不包含"})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/tools/regex", methods=["POST"])
def api_tools_regex():
    d = request.get_json(silent=True) or {}
    pattern, flags_s, text = (d.get("pattern") or ""), (d.get("flags") or ""), (d.get("text") or "")
    if not pattern: return jsonify({"error": "正则不能空"}), 400
    try:
        import re
        f = 0
        for ch in flags_s:
            if ch == "i": f |= re.I
            if ch == "m": f |= re.M
            if ch == "s": f |= re.S
        rx = re.compile(pattern, f)
        m = rx.findall(text)
        return jsonify({"ok": True, "output": "\n".join([str(x) for x in m]) if m else "没匹配到"})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/tools/ts", methods=["POST"])
def api_tools_ts():
    ts = (request.get_json(silent=True) or {}).get("ts", "").strip()
    if not ts: return jsonify({"error": "时间戳不能空"}), 400
    try:
        ts = int(ts)
        if ts < 10 ** 12: ts *= 1000  # 10 位当秒处理
        from datetime import datetime
        return jsonify({"ok": True, "output": datetime.fromtimestamp(ts / 1000).strftime("%Y-%m-%d %H:%M:%S")})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/tools/dt", methods=["POST"])
def api_tools_dt():
    dt = (request.get_json(silent=True) or {}).get("dt", "").strip()
    if not dt: return jsonify({"error": "时间不能空"}), 400
    try:
        from datetime import datetime
        fmts = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"]
        for f in fmts:
            try:
                t = datetime.strptime(dt, f)
                return jsonify({"ok": True, "output": str(int(t.timestamp()))})
            except ValueError:
                pass
        return jsonify({"error": "格式识别不了, 用 2024-03-10 12:00:00 这种"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ====================== 启动 ======================
def run(host="127.0.0.1", port=5000, debug=False):
    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    run()
