import urllib.request

req = urllib.request.Request('http://127.0.0.1:26786/api/admin')
resp = urllib.request.urlopen(req)
print("Status:", resp.status)
print("Body:", resp.read().decode())

