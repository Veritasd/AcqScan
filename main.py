# AcqScan 启动入口
# python main.py 就完事, 密码终端会打
import os
import random
import string
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))


# 避开 0O1l 这类容易看错
def gen_pwd(n=12):
    pool = "".join(c for c in (string.ascii_letters + string.digits) if c not in "O0Il1")
    return "".join(random.SystemRandom().choice(pool) for _ in range(n))


def banner(pwd, host, port):
    return f"""
============================================================
  AcqScan  v1.0
  资产 / 情报 / 测绘  一体化 Web 控制台
============================================================
  URL     :  http://{host}:{port}/
  账号    :  admin
  密码    :  {pwd}
  退出    :  Ctrl + C
============================================================
"""


def main():
    host = os.environ.get("ACQSCAN_HOST", "127.0.0.1")
    port = int(os.environ.get("ACQSCAN_PORT", "5000"))
    pwd = gen_pwd()

    os.environ["ACQSCAN_PASSWORD"] = pwd
    os.environ["ACQSCAN_SECRET"] = os.urandom(32).hex()

    try:
        import urllib3
        urllib3.disable_warnings()
    except Exception:
        pass

    sys.path.insert(0, ROOT)
    from acqscan.server import run

    print(banner(pwd, host, port))
    run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
