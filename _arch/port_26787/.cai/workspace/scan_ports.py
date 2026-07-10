import socket

for port in range(26700, 26801):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.2)
    result = sock.connect_ex(('127.0.0.1', port))
    if result == 0:
        print(f"PORT {port} OPEN")
    sock.close()

