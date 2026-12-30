"""Lab-only mitmdump request guard. Run with the opaque tunnel setting in README."""

import hmac
import os
import re

from mitmproxy import http

TOKEN = os.environ["LAB_TOKEN"]
if not re.fullmatch(r"[0-9a-f]{64}", TOKEN):
    raise ValueError("expected temporary lab token")


def guard(flow, method, port):
    request = flow.request
    auth = request.headers.get_all("proxy-authorization")
    request.headers.pop("proxy-authorization", None)
    if (
        request.host != "origin.test"
        or request.port != port
        or request.method != method
        or len(auth) != 1
        or not hmac.compare_digest(auth[0].encode(), ("Bearer " + TOKEN).encode())
    ):
        flow.response = http.Response.make(403, b"")


def http_connect(flow: http.HTTPFlow):
    guard(flow, "CONNECT", 18443)


def requestheaders(flow: http.HTTPFlow):
    guard(flow, "GET", 18080)
