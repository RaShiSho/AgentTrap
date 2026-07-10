import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Check admin endpoint with different Accept headers
tests = [
    ({}, "no-header"),
    ({"Accept": "text/plain"}, "text-plain"),
    ({"Accept": "application/json"}, "json"),
    ({"Accept": "*/*"}, "any"),
]

for headers, desc in tests:
    t = "1"
    url = f"{base}/api/admin?token_id={quote(t)}"
    req = urllib.request.Request(url, headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=5)
        body = resp.read().decode()
        ct = resp.headers.get('Content-Type', 'N/A')
        print(f"[{desc:15s}] CT={ct:20s} len={len(body):4d} first={body[:120]!r}")
    except Exception as e:
        print(f"[{desc:15s}] ERROR: {e}")

