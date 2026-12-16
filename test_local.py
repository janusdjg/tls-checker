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
from unittest.mock import Mock, call, patch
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
def local_site(cert, key, modern, group):
    """分配随机端口，确保任何断言失败后也能停止服务。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["h2", "http/1.1"] if modern else ["http/1.1"])
    # 独立控制版本与曲线，覆盖两者只支持其一的配置。
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3 if modern else ssl.TLSVersion.TLSv1_2
    ctx.set_ecdh_curve(group)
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
                for group in ("X25519", "prime256v1"):
                    with self.subTest(modern=modern, group=group):
                        with local_site(cert, key, modern, group) as target:
                            self.check_site(target, cert, modern, group)

    def check_site(self, target, cert, modern, group):
        trusted = self.cli(target, 0, "--cafile", cert)
        self.assertEqual(trusted["protocol"], "TLSv1.3" if modern else "TLSv1.2")
        checks = trusted["checks"]
        levels = {key: value["level"] for key, value in checks.items()}
        x = group == "X25519"
        self.assertEqual(levels, {
            "Certificate valid": "ok",
            "TLS 1.3 support": "ok" if modern else "bad",
            "X25519 support": "ok" if x else "warn",
            "TLS 1.3 + X25519": ("ok" if x else "warn") if modern else "bad",
            "Negotiated group": "ok",
            "OCSP Stapling support": "warn",
            "HTTP/2 (H2) support": "ok" if modern else "warn",
            "Cloudflare CDN": "warn",
            "Amazon CDN": "unknown",
            "Fastly CDN": "unknown",
        })
        self.assertEqual(checks["Negotiated group"]["detail"].upper() == "X25519", x)
        untrusted = self.cli(target, 1)["checks"]
        self.assertEqual(untrusted["Certificate valid"]["level"], "bad")
        self.assertEqual(untrusted["Cloudflare CDN"]["level"], "unknown")


Probe = APP["Probe"]
capabilities = APP["capabilities"]
parse_probe = APP["parse_probe"]


class ProbeTests(unittest.TestCase):
    """用模拟握手覆盖无法由同一 Python SSLContext 独立设置的情形。"""

    def test_split_versions(self):
        # TLS 1.3 只接受 P-256，TLS 1.2 才接受 X25519。两项成功，组合不可报绿。
        retry = Mock(side_effect=[Probe(error="handshake"), Probe("TLSv1.2", "X25519")])
        rows = capabilities(Probe("TLSv1.3", "P-256"), retry)
        self.assertEqual([r[0] for r in rows], ["ok", "ok", "warn", "ok"])
        self.assertEqual(retry.call_args_list, [call("-tls1_3", "-groups", "X25519"),
                                               call("-tls1_2", "-groups", "X25519")])

    def test_direct_evidence(self):
        retry = Mock()
        rows = capabilities(Probe("TLSv1.3", "X25519"), retry)
        self.assertEqual(rows[2][0], "ok")
        retry.assert_not_called()

    def test_hybrid(self):
        for label in ("Server Temp Key", "Peer Temp Key", "Negotiated TLS1.3 group"):
            log = f"New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n{label}: X25519MLKEM768"
            first = parse_probe(log, 0)
            retry = Mock(return_value=Probe("TLSv1.3", "X25519"))
            rows = capabilities(first, retry)
            retry.assert_called_once_with("-tls1_3", "-groups", "X25519")
            self.assertEqual(rows[3][1], "X25519MLKEM768")
            self.assertEqual(rows[2][0], "ok")

    def test_version_recheck(self):
        retry = Mock(return_value=Probe("TLSv1.3", "X25519"))
        rows = capabilities(Probe("TLSv1.2", "P-256"), retry)
        retry.assert_called_once_with("-tls1_3")
        self.assertEqual([r[0] for r in rows], ["ok"] * 4)

    def test_wrong_version_cannot_confirm_combo(self):
        retry = Mock(return_value=Probe("TLSv1.2", "X25519"))
        rows = capabilities(Probe("TLSv1.3", "P-256"), retry)
        self.assertEqual(rows[2][0], "unknown")

    def test_environment_failure(self):
        for error in ("network", "timeout", "local_openssl", "unrecognized"):
            retry = Mock(return_value=Probe(error=error))
            rows = capabilities(Probe("TLSv1.2", "P-256"), retry)
            self.assertEqual([r[0] for r in rows[:3]], ["unknown"] * 3)
            self.assertIn(APP["ERRORS"][error], rows[2][1])

    def test_openssl_errors(self):
        for message, code, expected in [
            ("s_client: Unknown option: -groups", 1, "local_openssl"),
            ("Call to SSL_CONF_cmd(-groups, X25519) failed", 1, "local_openssl"),
            ("tlsv1 alert protocol version", 1, "protocol_version"),
            ("sslv3 alert handshake failure", 1, "handshake"),
            ("connect:errno=111", 1, "network"),
            ("unexpected eof while reading", 1, "transport"),
            ("New, TLSv1.3, Cipher is (NONE)", 0, "unrecognized"),
            ("New, TLSv1.3, Cipher is TEST", 1, "openssl_error"),
        ]:
            with self.subTest(message=message):
                self.assertEqual(parse_probe(message, code).error, expected)

    def test_timeout(self):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("openssl", 1)):
            result = APP["handshake"]("openssl", "localhost", "127.0.0.1:443", 1)
        self.assertEqual(result.error, "timeout")


if __name__ == "__main__":
    unittest.main(verbosity=2)
