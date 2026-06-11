# 资产分拣模块 - 把杂乱的文本里 IP/URL/域名 拎出来分类
# 跟原 Gathery 没关系, 完全是新写的
import ipaddress
import re
from urllib.parse import urlparse

# 域名后缀白名单, 这是我自己手挑的常见后缀
SUFFIXES = [
    ".com", ".cn", ".org", ".net", ".vip", ".gov", ".edu", ".io", ".co",
    ".com.cn", ".net.cn", ".gov.cn", ".org.cn", ".edu.cn", ".ac.cn",
    ".xyz", ".top", ".site", ".online", ".store", ".tech", ".app", ".dev",
    ".info", ".biz", ".us", ".uk", ".jp", ".kr", ".de", ".fr", ".ru", ".tw", ".hk",
    ".live", ".cloud", ".shop", ".art", ".icu", ".fun", ".wiki",
]

# IP 段白名单
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-_%/&?=:@+~#]+", re.I)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|cn|org|net|vip|gov|edu|io|co|com\.cn|net\.cn|gov\.cn|org\.cn|edu\.cn|xyz|top|site|app|dev|info|biz|cloud|live|shop)\b",
    re.I,
)


def is_valid_ipv4(ip):
    try:
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        return all(0 <= int(p) <= 255 for p in parts)
    except Exception:
        return False


def looks_like_domain(s):
    s = s.lower()
    for suf in SUFFIXES:
        if s.endswith(suf):
            return True
    return False


def extract(url):
    """从 URL 抠出 host, 自动去掉端口"""
    try:
        return urlparse(url).netloc.split(":")[0]
    except Exception:
        return ""


def normalize_url(url):
    """清掉 URL 的 path/query/尾斜杠, 自动补协议
    输出 scheme://host[:port] 这种干净形式
    """
    url = url.strip()
    if not url:
        return None
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    if not parsed.hostname:
        return None
    host = parsed.hostname
    port = parsed.port
    if port:
        return f"{parsed.scheme}://{host}:{port}"
    return f"{parsed.scheme}://{host}"


def sort_assets(text):
    """主入口, 把一坨文本丢进来, 返回分类好的结果"""
    raw_lines = [l for l in text.splitlines() if l.strip()]

    ips, urls, domains, clean_urls = set(), set(), set(), set()
    items = []  # 详细分类
    for line in raw_lines:
        v = line.strip()
        # 优先级: URL > IP > 域名
        got = False
        for u in URL_RE.findall(line):
            urls.add(u)
            items.append({"raw": v, "type": "URL", "value": u, "reason": "http(s):// 前缀"})
            got = True
        for ip in IPV4_RE.findall(line):
            if is_valid_ipv4(ip):
                ips.add(ip)
                items.append({"raw": v, "type": "IP", "value": ip, "reason": "4 段 0-255"})
                got = True
        for d in DOMAIN_RE.findall(line):
            if looks_like_domain(d.lower()):
                domains.add(d.lower())
                items.append({"raw": v, "type": "域名", "value": d.lower(), "reason": "匹配后缀"})
                got = True
        # 清理后的 URL 只收能识别成 IP 或 域名的; 啥也不是的别乱补协议
        if is_valid_ipv4(v):
            clean_urls.add("http://" + v)
        elif looks_like_domain(v.lower()):
            cu = normalize_url(v)
            if cu: clean_urls.add(cu)
        else:
            # 带端口的域名/IP 也算
            cu = normalize_url(v)
            if cu and (is_valid_ipv4(cu.split("//",1)[-1].split(":")[0]) or looks_like_domain(cu.split("//",1)[-1].split(":")[0].lower())):
                clean_urls.add(cu)
        if not got:
            items.append({"raw": v, "type": "未识别", "value": "-", "reason": "啥也不是"})

    # 从 url 里再反解一遍域名, 没抓到的补上
    for u in urls:
        host = extract(u)
        if host and looks_like_domain(host.lower()):
            domains.add(host.lower())

    return {
        "ip":         sorted(ips),
        "url":        sorted(urls),
        "domain":     sorted(domains),
        "clean_url":  sorted(clean_urls),
        "items":      items,
        "summary": {
            "ip_count":         len(ips),
            "url_count":        len(urls),
            "domain_count":     len(domains),
            "clean_url_count":  len(clean_urls),
        },
    }


def _expand_line(line):
    """展开一行: 支持单 IP / CIDR / 范围 a-b / 单行多 IP(逗号空格分隔)"""
    line = line.strip()
    if not line:
        return []
    # 范围 a-b
    m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+\.\d+)$", line)
    if m:
        try:
            a = int(ipaddress.IPv4Address(m.group(1)))
            b = int(ipaddress.IPv4Address(m.group(2)))
            if a <= b and (b - a) < 65536:
                return [str(ipaddress.IPv4Address(i)) for i in range(a, b + 1)]
        except Exception:
            return []
    # CIDR
    if "/" in line:
        try:
            net = ipaddress.ip_network(line, strict=False)
            # 太大就别展开, 怕炸
            if net.num_addresses <= 4096:
                return [str(ip) for ip in net]
            else:
                return [line]  # 太大直接当一行
        except Exception:
            return []
    # 单行多 IP 空格/逗号分开
    parts = re.split(r"[\s,]+", line)
    out = []
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if is_valid_ipv4(p):
            out.append(p)
        else:
            # 不像 IP 就不丢
            if "/" in p or "-" in p:
                # 还有子网没识别
                pass
    return out


def to_table_5(text, max_total=20000):
    """展开 IP 段 + 5 列排版, 直接贴 word 用"""
    all_ips = []
    for line in text.splitlines():
        all_ips.extend(_expand_line(line))
    # 去重保序
    seen = set()
    uniq = []
    for ip in all_ips:
        if ip not in seen:
            seen.add(ip)
            uniq.append(ip)
        if len(uniq) >= max_total:
            break
    lines = []
    for i in range(0, len(uniq), 5):
        lines.append(" ".join(uniq[i:i+5]))
    return "\n".join(lines)


def to_inline(text, max_total=20000):
    """展开 IP 段 + 逗号串行"""
    all_ips = []
    for line in text.splitlines():
        all_ips.extend(_expand_line(line))
    seen = set()
    uniq = []
    for ip in all_ips:
        if ip not in seen:
            seen.add(ip)
            uniq.append(ip)
        if len(uniq) >= max_total:
            break
    return ",".join(uniq)
