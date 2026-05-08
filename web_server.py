#!/usr/bin/env python3
"""
SECURE WEB SERVER with Firewall Simulation
Python-based HTTP server with access control
"""

import socket
import threading
import os
from datetime import datetime

# Configuration
PORT = 8080
ALLOWED_IPS = set()  # IPs that are allowed (firewall whitelist)
BLOCKED_IPS = set()  # IPs that are blocked

# Load blocked IPs from previous attacks
def load_blocked_ips():
    try:
        with open('blocked_ips.txt', 'r') as f:
            for line in f:
                BLOCKED_IPS.add(line.strip())
        print(f"📋 Loaded {len(BLOCKED_IPS)} blocked IPs")
    except:
        print("📝 No existing blocked IPs")

# Save blocked IPs
def save_blocked_ips():
    with open('blocked_ips.txt', 'w') as f:
        for ip in BLOCKED_IPS:
            f.write(ip + '\n')

# Log connection attempt
def log_connection(client_ip, path, status):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] {client_ip} - {path} - {status}\n"
    
    with open('access.log', 'a') as f:
        f.write(log_entry)
    
    # Also print to console
    print(log_entry.strip())

# Generate HTML response
def generate_response(status_code, title, message):
    if status_code == 200:
        html = f"""HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head>
    <title>{title}</title>
    <style>
        body {{
            font-family: monospace;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            text-align: center;
            padding: 50px;
        }}
        .container {{
            background: rgba(255,255,255,0.1);
            border-radius: 20px;
            padding: 40px;
            max-width: 600px;
            margin: auto;
        }}
        h1 {{ color: #00ff9d; }}
        .status {{ 
            background: #00ff9d20;
            padding: 10px;
            border-radius: 10px;
            margin: 20px 0;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Secure Web Server</h1>
        <div class="status">
            ✅ Server is running securely
        </div>
        <p>Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
        <p>Your IP is being monitored</p>
        <hr>
        <small>Firewall: Active | SSH Logger: Running</small>
    </div>
</body>
</html>"""
    elif status_code == 403:
        html = f"""HTTP/1.1 403 Forbidden
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Access Denied</title></head>
<body style="background:#1a1a2e; color:#ff4757; text-align:center; padding:50px;">
    <h1>🚫 Access Denied</h1>
    <p>Your IP has been blocked due to suspicious activity</p>
    <p>Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
</body>
</html>"""
    else:
        html = f"""HTTP/1.1 404 Not Found
Content-Type: text/html
<html><body><h1>404 - Page Not Found</h1></body></html>"""
    
    return html

# Handle client request
def handle_client(client_socket, client_address):
    client_ip = client_address[0]
    
    # Check if IP is blocked
    if client_ip in BLOCKED_IPS:
        log_connection(client_ip, "BLOCKED", "403 Forbidden")
        response = generate_response(403, "Access Denied", "Your IP is blocked")
        client_socket.send(response.encode())
        client_socket.close()
        return
    
    try:
        # Receive request
        request = client_socket.recv(1024).decode()
        
        if not request:
            client_socket.close()
            return
        
        # Parse request to get path
        request_line = request.split('\n')[0]
        parts = request_line.split(' ')
        
        if len(parts) >= 2:
            path = parts[1]
        else:
            path = '/'
        
        # Log the request
        log_connection(client_ip, path, "200 OK")
        
        # Serve different paths
        if path == '/':
            response = generate_response(200, "Secure Server", "Welcome")
        elif path == '/status':
            # Show server status
            status_html = f"""HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Server Status</title></head>
<body style="background:#0a0e27; color:#00ff9d; font-family:monospace; padding:50px;">
    <h1>📊 Server Status</h1>
    <pre>
    Server Time: {datetime.now()}
    Active Firewall: ACTIVE
    Blocked IPs: {len(BLOCKED_IPS)}
    Port: {PORT}
    </pre>
    <a href="/" style="color:#00ff9d;">← Back</a>
</body>
</html>"""
            response = status_html
        elif path == '/admin':
            # Admin page - simulate restricted access
            response = generate_response(403, "Restricted", "Admin area restricted")
            # Block IP after suspicious activity
            BLOCKED_IPS.add(client_ip)
            save_blocked_ips()
            log_connection(client_ip, path, "403 - IP BLOCKED")
        else:
            response = generate_response(404, "Not Found", "Page not found")
        
        client_socket.send(response.encode())
        
    except Exception as e:
        print(f"Error: {e}")
    finally:
        client_socket.close()

# Main server function
def start_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(('0.0.0.0', PORT))
    server_socket.listen(10)
    
    print(f"""
╔════════════════════════════════════════════╗
║     🔒 SECURE LAMP WEB SERVER             ║
║     Python + Firewall Simulation          ║
╚════════════════════════════════════════════╝

🌐 Server running on: http://localhost:{PORT}
📁 Serving: Web pages
🛡️  Firewall: Active
📝 Logging: access.log

Available endpoints:
   /        - Home page
   /status  - Server status
   /admin   - Restricted (will block your IP!)

Press Ctrl+C to stop
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
    
    load_blocked_ips()
    
    while True:
        try:
            client_socket, client_address = server_socket.accept()
            thread = threading.Thread(target=handle_client, args=(client_socket, client_address))
            thread.start()
        except KeyboardInterrupt:
            print("\n\n🛑 Server stopped")
            save_blocked_ips()
            break
        except Exception as e:
            print(f"Error: {e}")

if __name__ == "__main__":
    start_server()
