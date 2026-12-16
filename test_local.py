"""离线检查 CLI、TLS 协商和输出解析，仅在回环地址启动短时测试服务。"""
import json
import os
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

# 连字符文件名不能直接 import，run_path 可加载函数且不会运行 main。
SCRIPT = Path(__file__).resolve().with_name("tls-checker.py")
APP = runpy.run_path(str(SCRIPT))


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        # 模拟一个供应商特征，不依赖外部网站或真实 CDN。
        self.send_response(200)
        self.send_header("CF-Ray", "test")
        self.end_headers()


class Server(HTTPServer):
    # 与被测程序使用相同的 localhost 地址族，兼容 IPv6 优先的机器。
    address_family = socket.getaddrinfo("localhost", 443, type=socket.SOCK_STREAM)[0][0]


@contextmanager
def local_site(cert, key, modern):
    """分配随机端口，确保任何断言失败后也能停止服务。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["h2", "http/1.1"] if modern else ["http/1.1"])
    if not modern:
        # 旧配置主动限制协议与曲线，用来验证客户端不会误报 X25519。
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ecdh_curve("prime256v1")
    with Server(("localhost", 0), Handler) as http:
        http.socket = ctx.wrap_socket(http.socket, server_side=True)
        worker = threading.Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"localhost:{http.server_port}"
        finally:
            http.shutdown()
            worker.join()


class CheckerTests(unittest.TestCase):
    def test_input(self):
        parse = APP["endpoint"]
        self.assertEqual(parse("LOCALHOST"), ("localhost", 443))
        self.assertEqual(parse("localhost:8443"), ("localhost", 8443))
        for bad in ("", "https://localhost", "localhost:65536", "x:0", "a/b"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse(bad)

    def test_cdn(self):
        signals = ("cf-ray", "x-amz-cf-id", "x-fastly-request-id")
        for index, key in enumerate(signals):
            rows = APP["cdns"]([(key, "test")])
            self.assertEqual([i for i, row in enumerate(rows) if row[0] == "warn"], [index])

    def test_ocsp(self):
        # 这些是 s_client 的文本样本，不涉及 OCSP 签名验证。
        parse = APP["stapling"]
        for status, level in [("good", "ok"), ("revoked", "bad"), ("unknown", "warn")]:
            log = "OCSP Response Status: successful (0x0)\nCert Status: " + status
            self.assertEqual(parse(log)[0], level)
        self.assertEqual(parse("OCSP response: no response sent")[0], "warn")
        self.assertEqual(parse("")[0], "unknown")

    def cli(self, target, code, *options):
        """以子进程检查真实退出码和 JSON 输出通道。"""
        result = subprocess.run(
            [sys.executable, str(SCRIPT), target, "--json", *options],
            capture_output=True, text=True, timeout=35,
        )
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stderr if code == 2 else result.stdout)

    def test_cli_error(self):
        self.assertIn("error", self.cli("localhost:0", 2))

    def test_https(self):
        # 临时证书只在带 --cafile 的测试中受信任，不写系统信任库。
        with tempfile.TemporaryDirectory() as tmp:
            cert = str(Path(tmp) / "cert.pem")
            key = str(Path(tmp) / "key.pem")
            env = os.environ.copy()
            conf = APP["GIT"] / "usr/ssl/openssl.cnf"
            if os.name == "nt" and conf.exists():
                env["OPENSSL_CONF"] = str(conf)
            subprocess.run([
                APP["openssl"](), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-keyout", key, "-out", cert, "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost",
            ], check=True, env=env, stderr=subprocess.PIPE)
            for modern in (True, False):
                with self.subTest(modern=modern), local_site(cert, key, modern) as target:
                    trusted = self.cli(target, 0, "--cafile", cert)
                    self.assertEqual(trusted["protocol"], "TLSv1.3" if modern else "TLSv1.2")
                    expected = ["ok", "ok", "ok"] if modern else ["bad", "warn", "warn"]
                    # 协议、曲线、ALPN 取决于配置。两组都不装订 OCSP。
                    tls, curve, alpn = expected
                    self.assertEqual(
                        [item["level"] for item in trusted["checks"].values()],
                        ["ok", tls, curve, "warn", alpn, "warn", "unknown", "unknown"],
                    )
                    untrusted = self.cli(target, 1)["checks"]
                    self.assertEqual(untrusted["Certificate valid"]["level"], "bad")
                    self.assertEqual(untrusted["Cloudflare CDN"]["level"], "unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
