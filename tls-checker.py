#!/usr/bin/env python3
"""Single-site TLS and HTTPS diagnostics. Python 3.9+, OpenSSL 1.1.1+."""
import argparse
from dataclasses import dataclass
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

VERSION = "1.1.0"
LABELS = ["Certificate valid", "TLS 1.3 support", "X25519 support",
          "TLS 1.3 + X25519", "Negotiated group",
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
    try:
        proc = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return Probe(error="timeout")
    except OSError:
        return Probe(error="local_openssl")
    return parse_probe(proc.stdout.decode("ascii", "replace"), proc.returncode)


# error 为空时才允许使用本次握手作为能力证据。失败日志中也可能出现版本号。
@dataclass(frozen=True)
class Probe:
    version: str = ""
    group: str = ""
    log: str = ""
    error: str = ""


ERRORS = {
    "timeout": "Connection timed out",
    "network": "Network connection failed",
    "local_openssl": "Local OpenSSL unavailable or option/group disabled",
    "protocol_version": "Peer rejected protocol version",
    "handshake": "TLS handshake rejected (cause uncertain)",
    "transport": "Connection closed during TLS exchange",
    "openssl_error": "OpenSSL exited with an error",
    "unrecognized": "Unrecognized OpenSSL handshake summary",
    "unexpected_version": "Unexpected protocol in constrained handshake",
    "group_unknown": "Requested group not confirmed",
}


def parse_probe(log, code):
    """识别明确的对端告警、本地错误和传输异常，不把一般失败解释成不支持。"""
    patterns = [
        ("local_openssl", r"unknown option|unrecognized option|unknown group|error setting|"
                          r"cannot be set|no protocols available|no ciphers available|"
                          r"ssl_conf_cmd.*failed|unsupported protocol"),
        ("protocol_version", r"alert protocol version|alert number 70\b"),
        ("timeout", r"timed out|connect:errno=(?:110|10060)\b"),
        ("network", r"connection refused|network is unreachable|connect:errno=[1-9]|"
                    r"bio_connect:|no route to host|connection reset"),
        ("handshake", r"alert handshake failure|alert number 40\b|no shared cipher|"
                      r"no suitable key share|alert illegal parameter|alert internal error"),
        ("transport", r"unexpected eof|read:errno=[1-9]|write:errno=[1-9]"),
    ]
    for reason, pattern in patterns:
        if re.search(pattern, log, re.I):
            return Probe(error=reason)
    if code:
        return Probe(error="openssl_error")
    version = re.search(r"^(?:New, |Reused, |\s*Protocol(?: version)?\s*:\s*)"
                        r"(TLSv1(?:\.[0-3])?)\b", log, re.M)
    if not version or re.search(r"Cipher (?:is |: *)\(?(?:NONE|0000)\b", log):
        return Probe(error="unrecognized")
    # OpenSSL 版本之间的字段名不同。整组提取后精确比较，避免将混合组算作 X25519。
    group = re.search(r"^(?:(?:Server|Peer) Temp Key|Negotiated TLS1\.3 group|"
                      r"Negotiated group):\s*(?:ECDH,\s*)?([a-zA-Z0-9_.+-]+)", log, re.M)
    return Probe(version[1], group[1] if group else "", log)


def capabilities(first, retry):
    """组合必须出自一条成功的 TLS 1.3 连接，绝不拼接两次握手。

    默认握手未协商 TLS 1.3 时先单独验证版本。若 TLS 1.3 可用或尚不确定，
    仅在缺少同次握手证据时强制指定组合。最后按需在旧版本下复核独立 X25519。
    """
    def has_x(probe):
        return not probe.error and probe.group.upper() == "X25519"

    def forced(flag, version, x=False):
        options = [flag]
        if x:
            options.extend(["-groups", "X25519"])
        result = retry(*options)
        if result.error:
            return result
        if result.version != version:
            return Probe(error="unexpected_version")
        if x and not has_x(result):
            return Probe(error="group_unknown")
        return result

    def outcome(probe, strict_version=False):
        if not probe.error:
            return "ok", "Supported"
        if strict_version and probe.error == "protocol_version":
            return "bad", "Not supported (peer rejected TLS 1.3)"
        if probe.error == "handshake":
            return "warn", "Not confirmed: " + ERRORS[probe.error]
        return "unknown", ERRORS[probe.error]

    tls = first if first.version == "TLSv1.3" else forced("-tls1_3", "TLSv1.3")
    combo = tls
    if tls.error != "protocol_version" and not has_x(tls):
        combo = forced("-tls1_3", "TLSv1.3", True)
        if not combo.error:
            tls = combo

    # 即使组合握手失败，也不能据此排除低版本 TLS 中支持 X25519 的可能。
    if has_x(first) or has_x(combo):
        x = ("ok", "Supported")
    else:
        older = forced("-tls1_2", "TLSv1.2", True)
        if has_x(older):
            x = ("ok", "Supported (TLS 1.2)")
        else:
            # 两次均有明确拒绝时沿用旧版 warn。若有任何一次是环境或网络异常，
            # 给出 unknown，避免将客户端错误归因于远端。
            refused = {"handshake", "protocol_version"}
            level = "warn" if {combo.error, older.error} <= refused else "unknown"
            x = (level, f"Not confirmed (TLS 1.3: {ERRORS[combo.error]}, "
                        f"TLS 1.2: {ERRORS[older.error]})")
    group = ("ok", first.group) if first.group else ("unknown", "Not reported")
    # 若版本检查已成功，但仅指定曲线后收到版本告警，证据矛盾，应保留疑问。
    return [outcome(tls, True), x, outcome(combo, tls.error == "protocol_version"), group]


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
    """协调各次连接，将检查结果按固定顺序映射到终端与 JSON 共用的字段。"""
    name, port = endpoint(args.target)
    exe = openssl()
    # 仅解析一次并固定首个地址，避免多个连接因 DNS 轮询而切换节点。
    records = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
    address = records[0][4][0]
    # OpenSSL 要求 IPv6 地址带方括号。Python 的 socket 接收裸地址。
    dest = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"

    def probe(*flags):
        return handshake(exe, name, dest, args.timeout, *flags)

    first = probe()
    if first.error:
        raise ValueError(f"{dest} [{first.error}] {ERRORS[first.error]}")
    details = capabilities(first, probe)
    log = first.log
    h2 = ("ok", "Supported") if re.search(r"ALPN protocol: h2\b", log) else ("warn", "Not negotiated")
    cert, providers = web(name, port, address, args.timeout, args.cafile)
    rows = [cert, *details, stapling(log), h2] + providers
    return dict(target=f"{name}:{port}", ip=address, protocol=first.version,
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
    p.add_argument("--version", action="version", version="%(prog)s " + VERSION)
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
