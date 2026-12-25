"""Expanded local multi-service mock attack-surface lab verifying all 14 v2.0-lean capabilities.

Binds strictly to 127.0.0.1 ephemeral ports.
"""

from __future__ import annotations

import datetime
import gzip
import http.server
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

_SHARED_BIZ_FAVICON = b"\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00\x20\x00BIZICON-UNIQUE-BYTES-012345"
_NGINX_404 = (
    "<html><head><title>404 Not Found</title></head>"
    "<body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center></body></html>"
)
_SPRING_404 = "<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping</p></body></html>"
_APISIX_404 = '{"error_msg":"404 Route Not Found"}'
_WAF_403 = "<html><head><title>Access Denied by WAF</title></head><body>blocked</body></html>"
_PROXY_403 = "<html><head><title>403 Forbidden</title></head><body><center>openresty</center></body></html>"
_APP_403 = '{"code":403,"msg":"无权限访问"}'
_CUSTOM_ERR = '{"code":40401,"msg":"resource absent","traceId":"tr-12345","org":"acme"}'
_NACOS_HTML = "<html><head><title>Nacos</title></head><body>Nacos Console</body></html>"
_OLD_LEGACY_HTML = (
    "<html><head><title>Legacy ERP</title></head><body>"
    "<p>Copyright 2016-2019 Acme</p><script src='/js/jquery-1.12.4.min.js'></script></body></html>"
)

_SPA_HTML = (
    '<html><head><title>Portal App</title></head><body><div id="app"></div>'
    '<script src="/static/app.js"></script><script src="/static/vendor.js"></script>'
    '<link rel="stylesheet" href="/static/main.css">'
    '<micro-app name="billing" url="https://billing-sub.example.internal"></micro-app>'
    "</body></html>"
)
_DUP_BIZ_HTML = (
    '<html><head><title>Portal Clone</title></head><body><div id="app"></div>'
    '<script src="/static/app.js"></script><script src="/static/vendor.js"></script>'
    '<link rel="stylesheet" href="/static/main.css"></body></html>'
)
_APP_JS = """
const baseURL = "/api";
const VUE_APP_TEST_API = "https://test-api.example.internal";
const VITE_API_SECRET = "super-secret-value-should-redact";
const cfg = {
  testApi: "https://test-api.example.internal",
  sdk: "https://analytics.vendor-outside.org/sdk.js",
  iss: "https://sso.example.internal"
};
const whiteList = ["/api/public/config", "/api/auth/login"];
const errorCodes = {
  40301: "仅管理员可执行导出操作"
};
localStorage.setItem("token", "x");
const headers = { "Authorization": "Bearer placeholder" };
const authState = { isAdmin: false, roleName: "member" };
const routes = [
  { path: "/orders/export", name: "orderExport" },
  { path: "/admin/users/batch", name: "adminBatch" }
];
registerMicroApps([{ name: "ops", entry: "https://ops-sub.example.internal" }]);
function load() {
  axios.post("/v1/orders/create");
  axios.get("/v1/orders/12345?page=1&secret=shouldDrop");
  fetch("/api/v3/orders/list", { method: "GET" });
  fetch("/api/v1/users/profile");
  fetch("/api/v1/users/settings");
  fetch("/api/v1/reports/export");
  fetch("/api/auth/refresh", { method: "POST" });
  fetch("/api/public/config");
  fetch("/admin/users/manage");
  import("/static/chunk-billing.js");
}
// axios: "0.21.1"
// callbackUrl=redirect_uri
// 批量导出 excel report-sql webhook
// stack hint: com.acme.billing.OrderController
//# sourceMappingURL=app.js.map
"""
_CHUNK_JS = 'fetch("/api/v2/invoices/summary");'
_SOURCEMAP_JSON = json.dumps(
    {
        "version": 3,
        "sources": ["src/api/order.js", "src/views/admin/Users.vue", "src/utils/request.js"],
        "mappings": "",
    }
)
_OPENAPI_DOC = json.dumps(
    {
        "openapi": "3.0.1",
        "info": {"title": "Orders API", "version": "1.0"},
        "paths": {
            "/api/v1/orders/{id}": {"get": {"parameters": [{"name": "includeItems", "in": "query"}]}},
            "/api/v1/orders": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": {"properties": {"sku": {}, "qty": {}}}}
                        }
                    }
                }
            },
        },
    }
)
_GZIP_BOMB = gzip.compress(b"A" * (6 * 1024 * 1024))


def _make_handler(role: str, extra_headers: dict[str, str] | None = None) -> type[http.server.BaseHTTPRequestHandler]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(
            self,
            code: int,
            body: bytes | str,
            ct: str = "text/html; charset=utf-8",
            hdrs: dict[str, str] | None = None,
        ) -> None:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response_only(code)
            self.send_header("Date", self.date_time_string())
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(raw)))
            merged = {**(extra_headers or {}), **(hdrs or {})}
            if "Server" not in merged:
                self.send_header("Server", "mock-lab/1.0")
            for k, v in merged.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            host = (self.headers.get("Host") or "").split(":", 1)[0].lower()

            if role == "nginx_bare":
                self._send(404, _NGINX_404, hdrs={"Server": "nginx/1.24.0"})
            elif role == "spring_404":
                self._send(404, _SPRING_404, hdrs={"Allow": "GET, POST"})
            elif role == "apisix_404":
                self._send(404, _APISIX_404, ct="application/json", hdrs={"Server": "APISIX/3.8.0", "X-Gateway-Version": "acme-gw-2.1", "Vary": "X-Canary, Accept-Encoding"})
            elif role == "custom_err":
                self._send(404, _CUSTOM_ERR, ct="application/json", hdrs={"Server": "spring-custom", "X-Gateway-Version": "acme-gw-2.1"})
            elif role == "waf_403":
                # Identical 403 even on random Host -> triggers hard_lock_all
                self._send(403, _WAF_403)
            elif role == "proxy_403":
                self._send(403, _PROXY_403, hdrs={"Server": "openresty/1.21.4"})
            elif role == "app_403":
                self._send(403, _APP_403, ct="application/json")
            elif role == "upstream_502":
                self._send(502, "<html><h1>502 Bad Gateway</h1></html>", hdrs={"Server": "nginx/1.24.0"})
            elif role == "console_nacos":
                self._send(200, _NACOS_HTML)
            elif role == "legacy_erp":
                self._send(
                    200, _OLD_LEGACY_HTML,
                    hdrs={"Server": "Apache-Coyote/1.1", "X-Powered-By": "PHP/5.6.40", "Last-Modified": "Mon, 01 Jan 2020 00:00:00 GMT"},
                )
            elif role == "sso_login":
                if path == "/":
                    self._send(302, "", hdrs={"Location": "https://sso.example.internal/login?client_id=portal&redirect_uri=https://app.example.internal/cb"})
                else:
                    self._send(404, "not found", ct="text/plain")
            elif role == "spa_app":
                if path == "/favicon.ico":
                    self._send(200, _SHARED_BIZ_FAVICON, ct="image/x-icon")
                elif path == "/static/app.js":
                    self._send(200, _APP_JS, ct="application/javascript")
                elif path == "/static/app.js.map":
                    self._send(200, _SOURCEMAP_JSON, ct="application/json")
                elif path == "/static/vendor.js":
                    self._send(200, "// vendor", ct="application/javascript")
                elif path == "/static/chunk-billing.js":
                    self._send(200, _CHUNK_JS, ct="application/javascript")
                elif path == "/v3/api-docs":
                    self._send(200, _OPENAPI_DOC, ct="application/json")
                elif path in ("/api/v1/orders/list", "/api/v3/orders/list"):
                    self._send(200, '{"items":[]}', ct="application/json")
                else:
                    self._send(200, _SPA_HTML)
            elif role == "dup_biz":
                if path == "/favicon.ico":
                    self._send(200, _SHARED_BIZ_FAVICON, ct="image/x-icon")
                elif path == "/":
                    self._send(200, _DUP_BIZ_HTML)
                else:
                    self._send(404, "<html><p>missing</p><span data-req='req-1'>123e4567-e89b-12d3-a456-426614174000</span></html>")
            elif role == "redirect_ssrf":
                self._send(302, "", hdrs={"Location": "http://169.254.169.254/latest/meta-data/"})
            elif role == "gzip_bomb":
                self._send(200, _GZIP_BOMB, ct="text/html; charset=utf-8", hdrs={"Content-Encoding": "gzip"})
            elif role == "wildcard_router":
                if host == "real-vhost.wc.example.internal":
                    self._send(200, "<html><title>Real VHost</title><body><h1>Active App</h1></body></html>")
                else:
                    self._send(200, "<html><title>Wildcard Default</title><body><p>noise</p></body></html>")
            elif role == "tls_san":
                self._send(200, "<html><title>TLS Entry</title><body>ok</body></html>")
            else:
                self._send(404, "missing", ct="text/plain")

    return _Handler


def _generate_self_signed_cert(cert_path: Path, key_path: Path, sans: list[str], org: str = "Acme Corp", email: str = "ops@acme.example") -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "tls-entry.example.internal"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        ]
    )
    alt_names: list[x509.GeneralName] = [x509.DNSName(s) for s in sans]
    alt_names.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class _TcpBannerServer:
    """Accepts TCP handshake and emits an SSH-style banner without HTTP."""

    def __init__(self, banner: bytes = b"SSH-2.0-OpenSSH_9.6\r\n") -> None:
        self._banner = banner
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
                try:
                    conn.sendall(self._banner)
                except OSError:
                    pass
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def shutdown(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()


class MockSurfaceLab:
    """Context manager running all mock services on ephemeral 127.0.0.1 ports."""

    def __init__(self) -> None:
        self._servers: list[http.server.ThreadingHTTPServer] = []
        self._threads: list[threading.Thread] = []
        self._tcp_only = _TcpBannerServer()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="ag_lab_")
        self.urls: dict[str, str] = {}
        self.ports: dict[str, int] = {}

    def _start_http(self, name: str, role: str, *, tls_sans: list[str] | None = None, org: str = "Acme Corp") -> None:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(role))
        port = int(srv.server_address[1])
        scheme = "http"
        if tls_sans is not None:
            cert_p = Path(self._tmpdir.name) / f"{name}.crt"
            key_p = Path(self._tmpdir.name) / f"{name}.key"
            _generate_self_signed_cert(cert_p, key_p, tls_sans, org=org)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            scheme = "https"
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self._servers.append(srv)
        self._threads.append(t)
        self.ports[name] = port
        self.urls[name] = f"{scheme}://127.0.0.1:{port}"

    def start(self) -> MockSurfaceLab:
        for name, role in (
            ("nginx_1", "nginx_bare"),
            ("nginx_2", "nginx_bare"),
            ("spring_404", "spring_404"),
            ("apisix_404", "apisix_404"),
            ("custom_err", "custom_err"),
            ("waf_403", "waf_403"),
            ("proxy_403", "proxy_403"),
            ("app_403", "app_403"),
            ("upstream_502", "upstream_502"),
            ("console_nacos", "console_nacos"),
            ("legacy_erp", "legacy_erp"),
            ("sso_login", "sso_login"),
            ("spa_app", "spa_app"),
            ("dup_biz_1", "dup_biz"),
            ("dup_biz_2", "dup_biz"),
            ("redirect_ssrf", "redirect_ssrf"),
            ("gzip_bomb", "gzip_bomb"),
            ("wildcard_router", "wildcard_router"),
        ):
            self._start_http(name, role)
        self._start_http("tls_san", "tls_san", tls_sans=["san-in.example.internal", "external-partner.other.org"], org="Acme Security Lab")
        self._start_http("tls_san_2", "tls_san", tls_sans=["san-two.example.internal"], org="Acme Security Lab")
        self._tcp_only.start()
        self.ports["tcp_only"] = self._tcp_only.port
        self.urls["tcp_only"] = f"http://127.0.0.1:{self._tcp_only.port}"
        return self

    def stop(self) -> None:
        self._tcp_only.shutdown()
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        for t in self._threads:
            t.join(timeout=2)
        self._tmpdir.cleanup()

    def __enter__(self) -> MockSurfaceLab:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()
