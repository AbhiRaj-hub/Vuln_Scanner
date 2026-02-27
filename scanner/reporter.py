import csv
from datetime import datetime
from typing import List, Dict

def print_results(target: str, ip: str, open_ports: List[Dict], vulnerabilities: List[Dict]):
    print("\n" + "=" * 80)
    print("VULNERABILITY SCAN REPORT")
    print("=" * 80)
    print(f"Target : {target}")
    print(f"IP Address : {ip}")
    print(f"Scan Time : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Open Ports : {len(open_ports)}")
    print(f"Vulnerabilities: {len(vulnerabilities)}")
    print("\n" + "-" * 80)
    print("OPEN PORTS")
    print("-" * 80)
    if open_ports:
        for port_info in open_ports:
            print(f"Port {port_info['port']:5d} - {port_info['service']}")
    else:
        print("No open ports found")
    if vulnerabilities:
        print("\n" + "-" * 80)
        print("VULNERABILITIES DETECTED")
        print("-" * 80)
        severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        for severity in severity_order:
            severity_vulns = [v for v in vulnerabilities if v['severity'] == severity]
            if severity_vulns:
                print(f"\n{severity} ({len(severity_vulns)} issues)")
                for i, vuln in enumerate(severity_vulns, 1):
                    print(f"[{i}] {vuln['vulnerability']}")
                    print(f"Port: {vuln['port']} ({vuln['service']})")
                    print(f"Description: {vuln['description']}")
                    print(f"Recommendation: {vuln['recommendation']}")
                    print()
    else:
        print("\nNo vulnerabilities detected!")
    print("=" * 80 + "\n")

def export_to_csv(filename: str, target: str, ip: str, open_ports: List[Dict], vulnerabilities: List[Dict]):
    print(f"Exporting results to: {filename}")
    try:
        with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(['Vulnerability Scan Report'])
            writer.writerow(['Target', target])
            writer.writerow(['IP Address', ip])
            writer.writerow(['Scan Time', datetime.now().strftime('%Y-%m-%d %H:%M:%S')])
            writer.writerow(['Open Ports', len(open_ports)])
            writer.writerow(['Vulnerabilities', len(vulnerabilities)])
            writer.writerow([])
            writer.writerow(['OPEN PORTS'])
            writer.writerow(['Port', 'Service', 'State'])
            for port_info in open_ports:
                writer.writerow([port_info['port'], port_info['service'], port_info['state']])
            writer.writerow([])
            writer.writerow(['VULNERABILITIES'])
            writer.writerow(['Severity', 'Port', 'Service', 'Vulnerability', 'Description', 'Recommendation'])
            for vuln in vulnerabilities:
                writer.writerow([vuln['severity'], vuln['port'], vuln['service'], vuln['vulnerability'], vuln['description'], vuln['recommendation']])
        print(f"Results exported successfully!")
    except Exception as e:
        print(f"Error exporting to CSV: {e}")
