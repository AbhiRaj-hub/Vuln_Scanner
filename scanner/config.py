COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}

VULNERABILITY_CHECKS = {
    'anonymous_ftp': {'port': 21, 'description': 'Anonymous FTP login enabled', 'severity': 'HIGH'},
    'telnet_enabled': {'port': 23, 'description': 'Telnet service (unencrypted) is running', 'severity': 'CRITICAL'},
    'open_smb': {'port': 445, 'description': 'SMB service exposed to internet', 'severity': 'HIGH'},
    'open_rdp': {'port': 3389, 'description': 'RDP exposed to internet (brute force risk)', 'severity': 'HIGH'},
    'default_http': {'port': 80, 'description': 'HTTP service without encryption', 'severity': 'MEDIUM'},
    'weak_ssl': {'port': 443, 'description': 'Weak SSL/TLS configuration', 'severity': 'HIGH'},
    'open_redis': {'port': 6379, 'description': 'Redis exposed without authentication', 'severity': 'CRITICAL'},
    'open_mongodb': {'port': 27017, 'description': 'MongoDB exposed without authentication', 'severity': 'CRITICAL'},
    'open_mysql': {'port': 3306, 'description': 'MySQL database exposed to internet', 'severity': 'HIGH'},
}
