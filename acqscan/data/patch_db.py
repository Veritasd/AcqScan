# Windows 常见提权 KB -> CVE 关联
# 没打某个 KB 大概率就意味着对应漏洞还没修
# 这是从公开资料里抄的常见组合, 不保证百分百准确, 实战用
PATCHES = {
    # ---- MS17-010 EternalBlue ----
    "kb4012212": "MS17-010 (CVE-2017-0143/0144/0145/0146/0148) EternalBlue 永恒之蓝 - 远程代码执行",
    "kb4012213": "MS17-010 (CVE-2017-0143/0144/0145/0146/0148) EternalBlue 永恒之蓝 - 远程代码执行",
    "kb4012214": "MS17-010 (CVE-2017-0143/0144/0145/0146/0148) EternalBlue 永恒之蓝 - 远程代码执行",
    "kb4012215": "MS17-010 (CVE-2017-0143/0144/0145/0146/0148) EternalBlue 永恒之蓝 - 远程代码执行",
    "kb4012216": "MS17-010 (CVE-2017-0143/0144/0145/0146/0148) EternalBlue 永恒之蓝 - 远程代码执行",
    "kb4012217": "MS17-010 (CVE-2017-0143/0144/0145/0146/0148) EternalBlue 永恒之蓝 - 远程代码执行",
    "kb4012598": "MS17-010 (CVE-2017-0143/0144/0145/0146/0148) EternalBlue 永恒之蓝 - 远程代码执行",
    "kb4013429": "MS17-010 周年更新",
    "kb4015438": "MS17-010 7 月额外",
    "kb4015549": "MS17-010 12 月额外",
    "kb4015550": "MS17-010 12 月额外",
    "kb4015551": "MS17-010 12 月额外",
    "kb4015552": "MS17-010 12 月额外",
    "kb4015553": "MS17-010 12 月额外",
    "kb4019193": "MS17-010 滚动",
    "kb4019215": "MS17-010 滚动",
    "kb4019216": "MS17-010 滚动",
    "kb4019263": "MS17-010 滚动",
    "kb4019264": "MS17-010 滚动",
    "kb4019472": "MS17-010 滚动",

    # ---- MS17-012 ----
    "kb4013082": "MS17-012 SMB 提权",
    "kb4013083": "MS17-012 SMB 提权",

    # ---- MS16-032 ----
    "kb3124280": "MS16-032 Secondary Logon 提权 (CVE-2016-0099)",
    "kb3139852": "MS16-032 Secondary Logon 提权 (CVE-2016-0099)",

    # ---- MS15-051 Win32k ----
    "kb3045171": "MS15-051 Win32k 提权 (CVE-2015-1701)",
    "kb3057191": "MS15-051 Win32k 提权 (CVE-2015-1701)",

    # ---- MS14-058 Win32k ----
    "kb3000061": "MS14-058 Win32k.sys 提权 (CVE-2014-4113)",
    "kb2975687": "MS14-058 Win32k.sys 提权 (CVE-2014-4113)",

    # ---- MS14-040 ----
    "kb2975687": "MS14-040 AFD 提权 (CVE-2014-1767)",

    # ---- BlueKeep MS19-0708 ----
    "kb4499175": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4499149": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4499164": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4500331": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4503293": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4503327": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4508434": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4509476": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",
    "kb4511553": "MS19-0708 BlueKeep RDP 远程代码执行 (CVE-2019-0708)",

    # ---- Zerologon ----
    "kb4557222": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4565349": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4571692": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4577051": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4580325": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4586785": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4586843": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4592441": "CVE-2020-1472 Zerologon Netlogon 提权",
    "kb4592449": "CVE-2020-1472 Zerologon Netlogon 提权",

    # ---- PrintNightmare ----
    "kb5004945": "CVE-2021-1675 PrintNightmare Windows Print Spooler 提权/RCE",
    "kb5004947": "CVE-2021-1675 PrintNightmare Windows Print Spooler 提权/RCE",
    "kb5004948": "CVE-2021-1675 PrintNightmare Windows Print Spooler 提权/RCE",
    "kb5003690": "CVE-2021-1675 PrintNightmare (CVE-2021-34527 后续)",
    "kb5004760": "PrintNightmare 后续加固",
    "kb5004950": "PrintNightmare 后续加固",
    "kb5004951": "PrintNightmare 后续加固",
    "kb5004954": "PrintNightmare 后续加固",
    "kb5005030": "PrintNightmare 7 月累计",
    "kb5005033": "PrintNightmare 7 月累计",
    "kb5005565": "PrintNightmare 8 月累计",
    "kb5005611": "PrintNightmare 9 月累计",
    "kb5006670": "PrintNightmare 10 月累计",
    "kb5007186": "PrintNightmare 11 月累计",

    # ---- HiveNightmare / SeriousSAM ----
    "kb5003637": "CVE-2021-28312 SeriousSAM SAM 读取",
    "kb5003681": "CVE-2021-28312 SeriousSAM SAM 读取",
    "kb5003697": "CVE-2021-28312 SeriousSAM SAM 读取",
    "kb5003698": "CVE-2021-28312 SeriousSAM SAM 读取",
    "kb5003702": "CVE-2021-28312 SeriousSAM SAM 读取",
    "kb5003703": "CVE-2021-28312 SeriousSAM SAM 读取",

    # ---- Log4j 提示用户安装 Java 补丁 ----
    # Log4j 不属于 Windows 补丁, 这里不写, 留个位置

    # ---- ProxyLogon ----
    "kb5000871": "CVE-2021-26855 ProxyLogon Exchange 远程代码执行",
    "kb5000970": "CVE-2021-26855 ProxyLogon Exchange 远程代码执行",
    "kb5000803": "CVE-2021-26855 ProxyLogon Exchange 远程代码执行",
    "kb5000808": "CVE-2021-26855 ProxyLogon Exchange 远程代码执行",
    "kb5000812": "CVE-2021-26855 ProxyLogon Exchange 远程代码执行",

    # ---- ProxyShell ----
    "kb5001779": "CVE-2021-34473 ProxyShell Exchange",
    "kb5001780": "CVE-2021-34473 ProxyShell Exchange",
    "kb5001778": "CVE-2021-34473 ProxyShell Exchange",

    # ---- Follina ----
    "kb5012666": "CVE-2022-30190 Follina MSDT 远程代码执行",
    "kb5012632": "CVE-2022-30190 Follina MSDT 远程代码执行",
    "kb5012649": "CVE-2022-30190 Follina MSDT 远程代码执行",

    # ---- 其他常用 MS 提权 ----
    "kb2503665": "MS11-046 AFD 提权",
    "kb2478960": "MS11-011 内核提权",
    "kb2393802": "MS11-011 内核提权",
    "kb982799": "MS10-065 IIS 提权",
    "kb2160329": "MS10-070 ASP.NET 提权",
    "kb2124261": "MS10-070 ASP.NET 提权",
    "kb982666": "MS10-018 内核提权",
    "kb977165": "MS10-016 内核提权",
    "kb971486": "MS09-041 DCE/RPC 提权",
    "kb958644": "MS08-067 SMB 远程代码执行(经典)",
    "kb957097": "MS08-067 SMB 远程代码执行(经典)",
    "kb958687": "MS08-067 SMB 远程代码执行(经典)",

    # ---- 一些常见的打印机 / Win32k 补丁 ----
    "kb4493472": "Win32k 提权 (CVE-2019-0808)",
    "kb4489878": "Win32k 提权 (CVE-2019-0808)",
    "kb4489885": "Win32k 提权 (CVE-2019-0808)",
    "kb4489899": "Win32k 提权 (CVE-2019-0808)",
    "kb4493464": "Win32k 提权 (CVE-2019-0808)",
    "kb4343902": "Win32k 提权 (CVE-2018-8120)",
    "kb4338818": "Win32k 提权 (CVE-2018-8120)",
    "kb4345454": "Win32k 提权 (CVE-2018-8120)",

    # ---- 19 年 ALPC ----
    "kb4457128": "CVE-2018-8440 ALPC 提权 (SandWorm)",
    "kb4457142": "CVE-2018-8440 ALPC 提权 (SandWorm)",
    "kb4458010": "CVE-2018-8440 ALPC 提权 (SandWorm)",

    # ---- 2020 SMBGhost ----
    "kb4551762": "CVE-2020-0796 SMBGhost 提权/RCE",
    "kb4550995": "CVE-2020-0796 SMBGhost 提权/RCE",
    "kb4551853": "CVE-2020-0796 SMBGhost 提权/RCE",
}


def check_patches(text):
    """输入可以是完整 systeminfo 输出, 也可以只是一行行 KB 号
    返回: { 'installed': [...], 'missing': [...], 'cve_map': { cve: [kb,...] } }
    """
    import re

    # 把 systeminfo 输出里所有 KB 都抠出来, 大小写统一
    kbs_found = set()
    for m in re.finditer(r"KB\d{6,8}", text, re.I):
        kbs_found.add(m.group(0).upper())

    installed, missing = [], []
    for kb, desc in PATCHES.items():
        if kb in kbs_found:
            installed.append({"kb": kb, "desc": desc})
        else:
            missing.append({"kb": kb, "desc": desc})

    # 按 CVE 聚合
    cve_map = {}
    for kb, desc in PATCHES.items():
        import re as _re
        for cm in _re.finditer(r"CVE-\d{4}-\d{4,7}", desc, _re.I):
            cve = cm.group(0).upper()
            cve_map.setdefault(cve, {"desc": desc.split("CVE")[0].strip(" -"), "kbs": []})["kbs"].append(kb)

    return {
        "found_kbs": sorted(kbs_found),
        "installed": installed,
        "missing": missing,
        "cve_map": cve_map,
    }
