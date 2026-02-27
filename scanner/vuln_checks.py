import socket
import ssl
import requests
from typing import List, Dict, Optional

def check_ftp_anonymous(ip: str, port: int = 21) -> Optional[Dict]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((ip, port))
        banner = sock.recv(1024).decode('utf-8', errors='ignore')
        sock.send(b"USER anonymous\r\n")
        response = sock.recv(1024).decode('utf-8', errors='ignore')
        sock.send(b"PASS anonymous@\r\n")
        response = sock.recv(1024).decode('utf-8', errors='ignore')
        sock.close()
        if '230' in response:
            return {
                'vulnerability': 'Anonymous FTP Login',
                'severity': 'HIGH',
                'description': 'FTP server allows anonymous access',
                'recommendation': 'Disable anonymous FTP access'
            }
    except:
        pass
    return None

def check_http_headers(ip: str, port: int = 80, use_https: bool = False) -> List[Dict]:
    vulnerabilities = []
    protocol = "https" if use_https else "http"
    url = f"{protocol}://{ip}:{port}"
    try:
        response = requests.get(url, timeout=5, verify=False, allow_redirects=True)
        headers = response.headers
        security_headers = {
            'X-Frame-Options': 'Clickjacking protection missing',
            'X-Content-Type-Options': 'MIME-sniffing protection missing',
            'Strict-Transport-Security': 'HSTS not enforced',
            'Content-Security-Policy': 'CSP not implemented',
            'X-XSS-Protection': 'XSS protection header missing',
        }
        for header, description in security_headers.items():
            if header not in headers:
                vulnerabilities.append({
                    'vulnerability': f'Missing {header}',
                    'severity': 'MEDIUM',
                    'description': description,
                    'recommendation': f'Add {header} header to responses'
                })
        if 'Server' in headers:
            server_info = headers['Server']
            if any(keyword in server_info.lower() for keyword in ['apache', 'nginx', 'iis', 'tomcat']):
                vulnerabilities.append({
                    'vulnerability': 'Server Banner Disclosure',
                    'severity': 'LOW',
                    'description': f'Server version disclosed: {server_info}',
                    'recommendation': 'Hide server version information'
                })
    except requests.exceptions.RequestException:
        pass
    return vulnerabilities

def check_ssl_configuration(ip: str, port: int = 443) -> List[Dict]:
    vulnerabilities = []
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                ssl_version = ssock.version()
                if ssl_version in ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']:
                    vulnerabilities.append({
                        'vulnerability': f'Weak SSL/TLS Version: {ssl_version}',
                        'severity': 'HIGH',
                        'description': f'Server supports outdated {ssl_version}',
                        'recommendation': 'Disable SSLv2, SSLv3, TLSv1.0, TLSv1.1. Use TLSv1.2 or TLSv1.3'
                    })
                cert = ssock.getpeercert()
                if cert:
                    not_after = cert.get('notAfter')
                    if not_after:
                        import datetime as dt
                        expiry = dt.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                        days_until_expiry = (expiry - dt.datetime.now()).days
                        if days_until_expiry < 0:
                            vulnerabilities.append({
                                'vulnerability': 'Expired SSL Certificate',
                                'severity': 'CRITICAL',
                                'description': f'Certificate expired {abs(days_until_expiry)} days ago',
                                'recommendation': 'Renew SSL certificate immediately'
                            })
                        elif days_until_expiry < 30:
                            vulnerabilities.append({
                                'vulnerability': 'SSL Certificate Expiring Soon',
                                'severity': 'MEDIUM',
                                'description': f'Certificate expires in {days_until_expiry} days',
                                'recommendation': 'Renew SSL certificate before expiration'
                            })
    except ssl.SSLError as e:
        vulnerabilities.append({
            'vulnerability': 'SSL/TLS Configuration Error',
            'severity': 'HIGH',
            'description': f'SSL handshake failed: {str(e)}',
            'recommendation': 'Review SSL/TLS configuration'
        })
    except:
        pass
    return vulnerabilities

def check_service_vulnerabilities(ip: str, open_ports: List[Dict]) -> List[Dict]:
    print(f"Performing vulnerability checks...")
    all_vulnerabilities = []
    for port_info in open_ports:
        port = port_info['port']
        service = port_info['service']
        print(f"Checking port {port} ({service})...")
        if port == 23:
            all_vulnerabilities.append({
                'port': port, 'service': service, 'vulnerability': 'Telnet Service Running',
                'severity': 'CRITICAL', 'description': 'Telnet transmits data in plaintext, including credentials',
                'recommendation': 'Disable Telnet and use SSH instead'
            })
        elif port == 21:
            vuln = check_ftp_anonymous(ip, port)
            if vuln:
                vuln['port'] = port
                vuln['service'] = service
                all_vulnerabilities.append(vuln)
            else:
                all_vulnerabilities.append({
                    'port': port, 'service': service, 'vulnerability': 'FTP Service Running',
                    'severity': 'MEDIUM', 'description': 'FTP transmits data in plaintext',
                    'recommendation': 'Use SFTP or FTPS instead of FTP'
                })
        elif port == 80:
            vulns = check_http_headers(ip, port, use_https=False)
            for vuln in vulns:
                vuln['port'] = port
                vuln['service'] = service
                all_vulnerabilities.append(vuln)
        elif port == 443:
            vulns = check_ssl_configuration(ip, port)
            for vuln in vulns:
                vuln['port'] = port
                vuln['service'] = service
                all_vulnerabilities.append(vuln)
            vulns = check_http_headers(ip, port, use_https=True)
            for vuln in vulns:
                vuln['port'] = port
                vuln['service'] = service
                all_vulnerabilities.append(vuln)
        elif port == 3389:
            all_vulnerabilities.append({
                'port': port, 'service': service, 'vulnerability': 'RDP Exposed to Internet',
                'severity': 'HIGH', 'description': 'RDP is commonly targeted for brute force attacks',
                'recommendation': 'Restrict RDP access to VPN or specific IPs'
            })
        elif port == 445:
            all_vulnerabilities.append({
                'port': port, 'service': service, 'vulnerability': 'SMB Exposed to Internet',
                'severity': 'HIGH', 'description': 'SMB is vulnerable to ransomware and exploits (e.g., EternalBlue)',
                'recommendation': 'Block SMB at firewall, never expose to internet'
            })
        elif port == 6379:
            all_vulnerabilities.append({
                'port': port, 'service': service, 'vulnerability': 'Redis Database Exposed',
                'severity': 'CRITICAL', 'description': 'Redis often has no authentication by default',
                'recommendation': 'Enable authentication, bind to localhost only'
            })
        elif port == 27017:
            all_vulnerabilities.append({
                'port': port, 'service': service, 'vulnerability': 'MongoDB Database Exposed',
                'severity': 'CRITICAL', 'description': 'MongoDB may be accessible without authentication',
                'recommendation': 'Enable authentication, restrict network access'
            })
        elif port in [3306, 5432, 1433]:
            db_name = {3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'MSSQL'}[port]
            all_vulnerabilities.append({
                'port': port, 'service': service, 'vulnerability': f'{db_name} Database Exposed',
                'severity': 'HIGH', 'description': f'{db_name} should not be directly accessible from the internet',
                'recommendation': 'Restrict database access to application servers only'
            })
    print(f"Vulnerability scan complete: {len(all_vulnerabilities)} issues found")
    return all_vulnerabilities
