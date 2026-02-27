import socket
import ipaddress
from typing import Optional

def resolve_domain(target: str) -> Optional[str]:
    print(f"Resolving: {target}")
    try:
        ipaddress.ip_address(target)
        print(f"Valid IP address: {target}")
        return target
    except ValueError:
        pass
    try:
        ip_address = socket.gethostbyname(target)
        print(f"Resolved to: {ip_address}")
        return ip_address
    except socket.gaierror:
        print(f"Failed to resolve domain: {target}")
        return None
    except Exception as e:
        print(f"Error during resolution: {e}")
        return None
