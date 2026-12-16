#!/usr/bin/env python3
"""Single-site TLS and HTTPS diagnostics. Python 3.9+, OpenSSL 1.1.1+."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys

LABELS = ["Certificate valid", "TLS 1.3 support", "X25519 support",
          "OCSP Stapling support", "HTTP/2 (H2) support",
          "Cloudflare CDN", "Amazon CDN", "Fastly CDN"]
GIT = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git"


def endpoint(raw):
    """将单个 DNS 名称转换为 ASCII，并校验可选端口。

    IDNA 让国际化域名在 SNI、证书匹配和 HTTP Host 中保持一致。
    只接受主机名格式，避免将路径、凭据或控制字符写入请求头。"""
    name, sep, port = raw.partition(":")
    port = port if sep else "443"
    name = name.rstrip(".").encode("idna").decode().lower()
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) <= 65535:
        raise ValueError("Invalid port")
    if len(name) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                              for x in name.split(".")):
        raise ValueError("Expected a DNS hostname or hostname:port")
    return name, int(port)


def openssl():
    """优先使用 PATH 中的 OpenSSL，再尝试 Git for Windows 的默认安装路径。"""
    exe = shutil.which("openssl")
    if not exe and os.name == "nt":
        exe = str(GIT / "usr/bin/openssl.exe")
    if not exe or not Path(exe).is_file():
        raise ValueError("OpenSSL not found. Install OpenSSL or Git for Windows.")
    return exe


def handshake(exe, name, dest, timeout, *extra):
    """只与指定地址协商 TLS，保留原域名作为 SNI。

    -status 请求装订响应，-alpn 同时提供 h2 与 HTTP/1.1。
    关闭标准输入后立即结束交互，不向 h2 连接发送 HTTP/1.1 文本。
    合并两个输出流，兼容 OpenSSL 各版本输出握手摘要的位置差异。"""
    # 参数通过数组传递，不经 shell 解析。extra 只来自程序内部。
    cmd = [exe, "s_client", "-connect", dest, "-servername", name, "-alpn",
           "h2,http/1.1", "-status", "-no_ign_eof", *extra]
    p = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout)
    return p.stdout.decode("ascii", "replace")


def negotiated(log):
    """从握手摘要提取协议版本，排除无密码套件的失败连接。

    不能搜索任意 TLS 字符串，诊断日志可能包含客户端尝试过的版本。"""
    match = re.search(r"(?:New, |Reused, |Protocol\s*:\s*|Protocol version: )(TLSv1(?:\.[0-3])?)\b", log)
    if not match or "Cipher is (NONE)" in log or "Cipher is 0000" in log:
        return None
    return match[1]


def stapling(log):
    """区分未发送、响应错误和证书状态，返回展示级别与文字。

    successful 仅说明响应结构中的处理状态成功。这里不验证签名、
    证书序列号或更新时间，所以即使状态为 good 也保留 unverified。"""
    if re.search(r"OCSP response:\s*no response sent", log, re.I):
        return "warn", "No response sent"
    result = re.search(r"OCSP Response Status:\s*([a-zA-Z]+)", log)
    if not result:
        return "unknown", "Unknown"
    if result[1].lower() != "successful":
        return "bad", "Response error: " + result[1]
    status = re.search(r"Cert Status:\s*(good|revoked|unknown)", log, re.I)
    state = status[1].lower() if status else "unknown"
    return {"good":"ok", "revoked":"bad", "unknown":"warn"}[state], "Stapled (" + state + ", unverified)"


def cdns(headers):
    """按界面顺序返回三种 CDN 的响应头线索。

    仅匹配供应商特征。单独的缓存命中、Varnish 等通用信息不足以
    标识服务商。代理可改写头部，因此缺失特征时标记为 unknown。"""
    h = {k.lower(): v.lower() for k, v in headers}
    cf = "cf-ray" in h or "cloudflare" in h.get("server", "")
    aws = any(k in h for k in ("x-amz-cf-id", "x-amz-cf-pop")) or any(
        "cloudfront" in h.get(k, "") for k in ("server", "via", "x-cache"))
    fastly = any(k.startswith(("x-fastly-", "fastly-")) for k in h) or any(
        "fastly" in h.get(k, "") for k in ("server", "via", "x-served-by"))
    return [("warn", "Detected (headers)") if x else ("unknown", "Not detected")
            for x in (cf, aws, fastly)]


def web(name, port, address, timeout, ca):
    """通过独立的受信任 TLS 连接验证证书，然后获取站点响应头。

    http.client 只处理 HTTP/1.x，所以本连接仅宣告 HTTP/1.1。
    默认信任库由 Python 选择，指定 cafile 时改用提供的 PEM 文件。"""
    ctx = ssl.create_default_context(cafile=ca)
    ctx.set_alpn_protocols(["http/1.1"])
    missing = [("unknown", "Unknown")] * 3
    try:
        with socket.create_connection((address, port), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as s:
                valid = ("ok", "Valid")
                host = name if port == 443 else f"{name}:{port}"
                try:
                    # 只读取根路径的响应头，不跟随跳转，也不下载正文。
                    s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    with http.client.HTTPResponse(s) as reply:
                        reply.begin()
                        return valid, cdns(reply.getheaders())
                except (OSError, http.client.HTTPException):
                    # HTTP 失败不会推翻此前已完成的证书验证。
                    return valid, missing
    except ssl.SSLCertVerificationError as e:
        return ("bad", "Invalid: " + e.verify_message), missing
    except OSError as e:
        return ("unknown", "Unknown: " + type(e).__name__), missing


def check(args):
    """协调各次连接，将八个结果按固定顺序映射到终端与 JSON 共用的字段。"""
    name, port = endpoint(args.target)
    exe = openssl()
    # 仅解析一次并固定首个地址，避免多个连接因 DNS 轮询而切换节点。
    records = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
    address = records[0][4][0]
    # OpenSSL 要求 IPv6 地址带方括号。Python 的 socket 接收裸地址。
    dest = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    log = handshake(exe, name, dest, args.timeout)
    ver = negotiated(log)
    if not ver:
        raise ValueError("TLS handshake failed or protocol not recognized at " + dest)
    tls = ("ok", "Supported") if ver == "TLSv1.3" else ("bad", "Negotiated " + ver)
    h2 = ("ok", "Supported") if re.search(r"ALPN protocol: h2\b", log) else ("warn", "Not negotiated")
    x = ("ok", "Supported")
    # 混合组 X25519MLKEM768 无法证明单独支持 X25519。必要时仅提供后者复测。
    if not re.search(r"Temp Key:\s*X25519\b", log, re.I):
        try:
            only = handshake(exe, name, dest, args.timeout, "-groups", "X25519")
            if not negotiated(only) or not re.search(r"Temp Key:\s*X25519\b", only, re.I):
                x = ("warn", "Not confirmed (X25519 only)")
        except subprocess.TimeoutExpired:
            x = ("unknown", "Timeout")
    cert, providers = web(name, port, address, args.timeout, args.cafile)
    rows = [cert, tls, x, stapling(log), h2] + providers
    return dict(target=f"{name}:{port}", ip=address, protocol=ver,
                checks={k:dict(level=v, detail=d) for k,(v,d) in zip(LABELS, rows)})


def display(data, plain):
    """在交互式终端中使用颜色，重定向、NO_COLOR 或显式关闭时输出纯文本。"""
    use = not plain and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if use and os.name == "nt":
        import ctypes
        # 启用 Windows 控制台虚拟终端序列。控制台不兼容时保留纯文本。
        kernel = ctypes.windll.kernel32
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_uint()
        use = kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4)
    print(f"--- Checking {data['target']} ---  {data['ip']}")
    for title, item in data["checks"].items():
        icon, color = {"ok": ("✓",32), "bad": ("✗",31), "warn": ("!",33), "unknown": ("?",36)}[item["level"]]
        if not (sys.stdout.encoding or "").lower().startswith("utf"):
            icon = {"✓":"+", "✗":"x"}.get(icon, icon)
        msg = icon + " " + item["detail"]
        if use:
            msg = f"\033[{color}m{msg}\033[0m"
        print(f"{title+':':<26}{msg}")
    print("-" * 58)


def main():
    """解析命令行并返回进程退出码。证书验证结果与其他诊断项分开处理。"""
    p = argparse.ArgumentParser(prog="tls-checker", description=__doc__)
    p.add_argument("target", help="hostname[:port] (default 443)")
    p.add_argument("--timeout", type=int, choices=range(1,121), metavar="SECONDS", default=8, help="per operation, 1-120 (default 8)")
    p.add_argument("--cafile", help="custom PEM trust bundle")
    p.add_argument("--json", action="store_true", help="print structured JSON")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    args = p.parse_args()
    try:
        data = check(args)
    except (ValueError, OSError, subprocess.TimeoutExpired) as e:
        print(json.dumps({"error": str(e)}) if args.json else f"Error: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        display(data, args.no_color)
    # 退出码 0 仅说明证书验证通过。自动化调用应逐项检查 JSON。
    return 0 if data["checks"][LABELS[0]]["level"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
