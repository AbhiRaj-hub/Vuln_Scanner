import socket
from typing import List, Dict, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
from .config import COMMON_PORTS

def scan_port(ip: str, port: int, timeout: float = 1.0) -> Tuple[int, bool, str]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        is_open = (result == 0)
        service = COMMON_PORTS.get(port, "Unknown")
        return port, is_open, service
    except socket.error:
        return port, False, "Unknown"
    except Exception:
        return port, False, "Unknown"

def scan_ports(ip: str, ports: List[int], max_threads: int = 50) -> List[Dict]:
    print(f"Scanning {len(ports)} ports on {ip}...")
    print(f"Using {max_threads} threads for faster scanning")
    open_ports = []
    scanned = 0
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_port = {executor.submit(scan_port, ip, port): port for port in ports}
        for future in as_completed(future_to_port):
            port, is_open, service = future.result()
            scanned += 1
            if is_open:
                print(f"Port {port:5d} OPEN [{service}]")
                open_ports.append({'port': port, 'service': service, 'state': 'OPEN'})
            if scanned % 100 == 0:
                print(f"Progress: {scanned}/{len(ports)} ports scanned...")
    print(f"Scan complete: {len(open_ports)} open ports found")
    return open_ports

def parse_port_range(port_spec: str) -> List[int]:
    ports = []
    for part in port_spec.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-')
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))
