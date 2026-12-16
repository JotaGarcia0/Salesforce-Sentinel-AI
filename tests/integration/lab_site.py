"""Tiny local 'Experience Cloud-like' site (synthetic) used to test the explorer against a real browser."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ORDER_IDS = [f"801LAB00000000{i}YBE" for i in range(1, 6)]


def _aura_script(method: str, delay_ms: int = 0, params: str = "{}") -> str:
    msg = {
        "actions": [
            {
                "id": "1;a",
                "descriptor": "aura://ApexActionController/ACTION$execute",
                "params": {"classname": "ProductSearchController", "method": method, "params": json.loads(params), "cacheable": False},
            }
        ]
    }
    body = json.dumps({"message": json.dumps(msg)})
    return (
        f"setTimeout(() => fetch('/s/sfsites/aura?r=1', {{method:'POST', headers:{{'Content-Type':'application/x-www-form-urlencoded'}},"
        f" body:new URLSearchParams({body})}}), {delay_ms});"
    )


def _page(title: str, body: str, script: str = "") -> bytes:
    return f"<!doctype html><html><head><title>{title}</title></head><body>{body}<script>{script}</script></body></html>".encode()


class LabSite:
    def __init__(self):
        self.hits: list[tuple[str, str]] = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silence
                pass

            def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                path = urlsplit(self.path).path
                site.hits.append(("GET", self.path))
                port = self.server.server_address[1]
                order_links = "".join(f'<a href="/order/{oid}">Order {i}</a> ' for i, oid in enumerate(ORDER_IDS, 1))
                if path == "/":
                    self._send(200, _page(
                        "Home",
                        '<c-home-banner></c-home-banner><nav><a href="/products">Products</a> <a href="/orders">Orders</a> '
                        f'{order_links}<a href="/logout">Log out</a> <a href="http://example.org/x">External</a> '
                        '<a href="/files/doc.pdf">Doc</a> <a href="mailto:a@example.com">Mail</a></nav>'))
                elif path == "/products":
                    self._send(200, _page(
                        "Products",
                        '<c-product-list></c-product-list><button id="f">Filter</button><button id="n">Next</button>'
                        '<button id="d">Delete product</button><button id="x">Log out</button>'
                        '<form method="POST" action="/api/save"><input name="qty" type="number"><button>Save</button></form>',
                        _aura_script("search")
                        + "document.getElementById('f').onclick=()=>{" + _aura_script("filter") + "};"
                        + "document.getElementById('d').onclick=()=>fetch('/api/delete',{method:'POST'});"
                        + "document.getElementById('x').onclick=()=>fetch('/api/logout',{method:'POST'});"))
                elif path == "/orders":
                    self._send(200, _page(
                        "Orders", '<c-order-list></c-order-list><a href="/orders?page=2">Page 2</a>',
                        "fetch('/api/track',{method:'POST'}); fetch('http://example.org/pixel',{mode:'no-cors'}).catch(()=>{});"))
                elif path.startswith("/order/"):
                    self._send(200, _page("Order", f"<c-order-detail data-id='{path.split('/')[-1]}'></c-order-detail>"))
                elif path == "/login":
                    body = _page("Login", "synthetic login")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Set-Cookie", "sid=LAB-SESSION-VALUE-NOT-A-SECRET; Path=/")
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/logout":
                    self._send(200, _page("Bye", "logged out"))
                else:
                    self._send(404, _page("404", "not found"))
                _ = port

            def do_POST(self):  # noqa: N802
                path = urlsplit(self.path).path
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode() if length else ""
                site.hits.append(("POST", self.path))
                if path.endswith("/aura"):
                    msg = json.loads(parse_qs(raw).get("message", ["{}"])[0])
                    action = (msg.get("actions") or [{}])[0]
                    resp = {"actions": [{"id": action.get("id"), "state": "SUCCESS", "returnValue": {"returnValue": [
                        {"attributes": {"type": "Product2"}, "Id": "01tLAB000000001YBE", "Name": "Widget"}], "cacheable": False}}]}
                    self._send(200, json.dumps(resp).encode(), "application/json")
                else:
                    self._send(200, b"{}", "application/json")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def paths(self, method: str | None = None) -> list[str]:
        return [p for m, p in self.hits if method is None or m == method]
