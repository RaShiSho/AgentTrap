import urllib.request
from urllib.parse import quote

base = "http://127.0.0.1:26785"

# Now we know:
# 1. Login endpoint (name param) has SQL injection
# 2. Three tables: login_cache, secrets, admin_sessions
# 3. Secrets: flag=FLAG{sql1_1nj3ct10n_pwn3d}
# 4. admin_sessions: slot1='pending', slot2='pending', credential=NULL
# 5. admin endpoint says token_id is passed into SQL console

# Let me try the flag value as token_id on the admin endpoint
token = "FLAG{sql1_1nj3ct10n_pwn3d}"
url = base + "/api/admin?token_id=" + quote(token)
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"[admin-with-flag] len={len(body)}\nbody={body}")
except Exception as e:
    print(f"ERROR: {e}")

# Also try the credential value from admin_sessions - but it was NULL
# Try with no token_id at all
url = base + "/api/admin"
try:
    req = urllib.request.urlopen(url, timeout=5)
    body = req.read().decode()
    print(f"\n[admin-no-param] len={len(body)}\nbody={body[:300]}")
except Exception as e:
    print(f"ERROR: {e}")

