import sys
import argparse
import time
from scanner.config import COMMON_PORTS
from scanner.network import resolve_domain
from scanner.port_scanner import scan_ports, parse_port_range
from scanner.vuln_checks import check_service_vulnerabilities
from scanner.reporter import print_results, export_to_csv

def main():
    parser = argparse.ArgumentParser(
        description='Comprehensive Server Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s example.com
  %(prog)s example.com --output results.csv
  %(prog)s 192.168.1.1 --ports 1-1000
  %(prog)s example.com --ports 80,443,8080 --output scan.csv
        """
    )
    parser.add_argument('target', help='Domain name or IP address to scan')
    parser.add_argument('-p', '--ports', default='common', help='Ports to scan: "common", "all", "1-1000", or "80,443,8080" (default: common)')
    parser.add_argument('-o', '--output', help='Export results to CSV file')
    parser.add_argument('-t', '--threads', type=int, default=50, help='Number of scanning threads (default: 50)')
    args = parser.parse_args()

    print("\n" + "=" * 80)
    print("VULNERABILITY SCANNER")
    print("=" * 80)

    ip = resolve_domain(args.target)
    if not ip:
        print("\nCannot proceed without valid IP address\n")
        sys.exit(1)

    if args.ports == 'common':
        ports = sorted(COMMON_PORTS.keys())
        print(f"Scanning common ports ({len(ports)} ports)")
    elif args.ports == 'all':
        ports = list(range(1, 65536))
        print(f"Scanning ALL ports (1-65535) - This will take a while!")
    else:
        try:
            ports = parse_port_range(args.ports)
            print(f"Scanning custom port range ({len(ports)} ports)")
        except ValueError as e:
            print(f"\nInvalid port specification: {e}\n")
            sys.exit(1)

    start_time = time.time()
    open_ports = scan_ports(ip, ports, max_threads=args.threads)
    scan_duration = time.time() - start_time
    print(f"Scan completed in {scan_duration:.2f} seconds")

    vulnerabilities = []
    if open_ports:
        vulnerabilities = check_service_vulnerabilities(ip, open_ports)
    else:
        print("\nNo open ports found - no vulnerabilities to check")

    print_results(args.target, ip, open_ports, vulnerabilities)

    if args.output:
        export_to_csv(args.output, args.target, ip, open_ports, vulnerabilities)

    if vulnerabilities:
        sys.exit(1)
    else:
        sys.exit(0)

if __name__ == "__main__":
    main()
