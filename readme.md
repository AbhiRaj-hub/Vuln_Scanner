# Vulnerability Scanner - Modular Edition

A professional, modular vulnerability scanner that performs domain resolution, port scanning, and security checks on servers.

## 🎯 Features

### Core Functionality
- ✅ **Domain Resolution** - Resolves domain names to IP addresses
- ✅ **Port Scanning** - Multi-threaded port scanning for speed
- ✅ **Vulnerability Checks** - Detects 15+ security issues
- ✅ **CSV Export** - Exports results to CSV format
- ✅ **Modular Design** - Clean separation of concerns

### Detected Vulnerabilities

| Category | Checks |
|----------|--------|
| **Risky Services** | Telnet, FTP, SMB, RDP, Redis, MongoDB |
| **HTTP Security** | Missing headers (CSP, HSTS, X-Frame-Options, etc.) |
| **SSL/TLS** | Weak protocols (SSLv2/v3, TLSv1.0/1.1), expired certificates |
| **Authentication** | Anonymous FTP access |
| **Information Disclosure** | Server version banners |
| **Database Exposure** | MySQL, PostgreSQL, MSSQL, MongoDB, Redis |

## 🚀 Installation

### Prerequisites
```bash
# Python 3.7 or higher required
python3 --version

# Install dependencies
pip install requests
```

### Quick Start
```bash
# Clone or download the project
cd vuln_scanner_modular

# Run a scan
python main.py example.com
```

## 📖 Usage

### Basic Scan
```bash
# Scan common ports on a domain
python main.py example.com
```

### Scan with Options
```bash
# Scan with CSV export
python main.py example.com --output results.csv

# Scan custom port range
python main.py 192.168.1.1 --ports 1-1000

# Scan specific ports
python main.py example.com --ports 80,443,8080,3306

# Use more threads for faster scanning
python main.py example.com --threads 100
```

### Advanced Usage
```bash
# Scan all ports (1-65535) - takes a long time!
python main.py example.com --ports all --threads 200

# Scan and export to CSV
python main.py example.com --ports common --output scan_results.csv
```

## 📋 Command-Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `target` | Domain name or IP address to scan | Required |
| `-p, --ports` | Port specification: "common", "all", "1-1000", "80,443" | common |
| `-o, --output` | Export results to CSV file | None |
| `-t, --threads` | Number of scanning threads | 50 |
| `--no-vuln-check` | Skip vulnerability checks (port scan only) | False |

## 🏗️ Architecture

### Module Breakdown

#### 1. `config.py` - Configuration Module
Contains all constants, port definitions, and vulnerability patterns:
- `COMMON_PORTS` - Service name mappings
- `VULNERABLE_SERVICES` - Known risky services
- `SECURITY_HEADERS` - HTTP header checks
- `SEVERITY_LEVELS` - Vulnerability severity definitions

#### 2. `resolver.py` - Domain Resolution Module
Handles DNS resolution:
- `resolve()` - Main resolution method
- `reverse_lookup()` - IP to hostname
- `get_all_ips()` - Get all IPs for load-balanced domains
- Result caching for performance

#### 3. `scanner.py` - Port Scanning Module
Multi-threaded port scanner:
- `scan()` - Main scanning method
- `_scan_single_port()` - Individual port check
- `get_banner()` - Service banner grabbing
- Uses ThreadPoolExecutor for concurrency

#### 4. `vuln_checker.py` - Vulnerability Detection Module
Security analysis engine:
- `check_all()` - Run all checks
- `_check_ftp_anonymous()` - FTP anonymous login
- `_check_http_security()` - HTTP header analysis
- `_check_ssl_configuration()` - SSL/TLS checks
- `_check_risky_service()` - Inherently dangerous services

#### 5. `reporter.py` - Reporting Module
Output generation:
- `print_console_report()` - Formatted terminal output
- `export_to_csv()` - CSV file export
- `export_to_json()` - JSON file export (bonus)
- `print_summary()` - Quick summary

#### 6. `main.py` - Entry Point
Orchestrates all modules:
1. Parse command-line arguments
2. Resolve domain → IP
3. Scan ports
4. Check vulnerabilities
5. Generate reports
6. Exit with appropriate code

## 🎨 Example Output

```
════════════════════════════════════════════════════════════════════════════════
   🛡️  VULNERABILITY SCANNER - Modular Edition
════════════════════════════════════════════════════════════════════════════════

🔍 Resolving: example.com
✓ Resolved to: 93.184.216.34

📡 Scanning common ports (25 ports)

🔎 Scanning 25 ports on 93.184.216.34...
⚙️  Using 50 threads for faster scanning

✓ Port    80 OPEN  [HTTP]
✓ Port   443 OPEN  [HTTPS]

✓ Scan complete: 2 open ports found
⏱️  Scan completed in 1.23 seconds

🔐 Performing vulnerability checks...

  Checking port 80 (HTTP)...
  Checking port 443 (HTTPS)...

✓ Vulnerability scan complete: 5 issues found

────────────────────────────────────────────────────────────────────────────────
   🛡️  VULNERABILITY SCAN REPORT
────────────────────────────────────────────────────────────────────────────────

   Target       : example.com
   IP Address   : 93.184.216.34
   Scan Time    : 2025-02-26 14:30:45
   Open Ports   : 2
   Vulnerabilities: 5

────────────────────────────────────────────────────────────────────────────────
   📋 OPEN PORTS
────────────────────────────────────────────────────────────────────────────────
   Port    80 - HTTP
   Port   443 - HTTPS

────────────────────────────────────────────────────────────────────────────────
   🚨 VULNERABILITIES DETECTED
────────────────────────────────────────────────────────────────────────────────

   🟡 MEDIUM (5 issues)

   [1] Missing X-Frame-Options
       Port: 80 (HTTP)
       Description: Clickjacking protection missing
       Recommendation: Add X-Frame-Options: DENY or SAMEORIGIN

   [2] Missing Content-Security-Policy
       Port: 80 (HTTP)
       Description: CSP not implemented
       Recommendation: Implement Content-Security-Policy header

   ...

════════════════════════════════════════════════════════════════════════════════

💾 Exporting results to: results.csv
✓ Results exported successfully!
✅ Exiting with code 0: No vulnerabilities detected
```

## 🔧 Customization

### Adding New Vulnerability Checks

Edit `modules/vuln_checker.py`:
```python
def _check_my_custom_vuln(self, ip: str, port: int, service: str) -> Optional[Dict]:
    """Check for custom vulnerability"""
    # Your check logic here
    if vulnerability_detected:
        return {
            'port': port,
            'service': service,
            'vulnerability': 'Custom Vulnerability',
            'severity': 'HIGH',
            'description': 'Description of the issue',
            'recommendation': 'How to fix it'
        }
    return None
```

### Adding New Port Definitions

Edit `modules/config.py`:
```python
COMMON_PORTS = {
    # Add your custom ports
    8888: "Custom Service",
    9999: "Another Service",
}
```

### Changing Scan Behavior

Edit `modules/config.py`:
```python
SCAN_CONFIG = {
    'timeout': 2.0,           # Increase timeout
    'max_threads': 100,       # More threads = faster scan
    'progress_interval': 50,  # Show progress more frequently
}
```

## 🧪 Testing

### Test Individual Modules

```python
# Test domain resolver
from modules.resolver import DomainResolver
resolver = DomainResolver()
ip = resolver.resolve("example.com")
print(f"Resolved to: {ip}")

# Test port scanner
from modules.scanner import PortScanner
scanner = PortScanner(max_threads=10)
results = scanner.scan("127.0.0.1", [80, 443, 8080])
print(f"Open ports: {results}")

# Test vulnerability checker
from modules.vuln_checker import VulnerabilityChecker
checker = VulnerabilityChecker()
vulns = checker.check_all("example.com", [{'port': 80, 'service': 'HTTP'}])
print(f"Vulnerabilities: {len(vulns)}")
```

## 🚨 Error Handling

The scanner handles:
- ✅ Invalid domain names
- ✅ Network timeouts
- ✅ Connection refused
- ✅ SSL/TLS errors
- ✅ HTTP request failures
- ✅ File I/O errors

All errors are logged to console with descriptive messages.

## 🔒 Security & Ethics

**⚠️ Important Legal Notice:**

This tool is for **authorized security testing only**. Unauthorized scanning of networks and systems is illegal in most jurisdictions.

**Legal Use Cases:**
- ✅ Scanning your own infrastructure
- ✅ Penetration testing with written authorization
- ✅ Bug bounty programs with explicit scope
- ✅ Security audits for clients (with contracts)

**Illegal Use Cases:**
- ❌ Scanning systems without permission
- ❌ Automated scanning of random targets
- ❌ Using scan results for unauthorized access

**Always:**
1. Get written permission before scanning
2. Respect rate limits and ToS
3. Document your authorization
4. Report findings responsibly

## 📊 Performance

| Scenario | Speed |
|----------|-------|
| Common ports (25 ports) | ~1-3 seconds |
| 1-1000 ports | ~20-40 seconds |
| All ports (1-65535) | ~20-40 minutes |

Performance depends on:
- Network latency
- Number of threads
- Target responsiveness
- Firewall rules

## 🐛 Troubleshooting

### "Module not found" errors
```bash
# Make sure you're in the correct directory
cd vuln_scanner_modular

# Python needs to find the modules
python main.py example.com
# NOT: python vuln_scanner_modular/main.py
```

### Slow scanning
```bash
# Increase thread count
python main.py example.com --threads 200

# Or scan fewer ports
python main.py example.com --ports 80,443
```

### CSV export fails
```bash
# Check write permissions
ls -la .

# Specify full path
python main.py example.com --output /tmp/results.csv
```

## 📝 License

Educational/Research use. Use responsibly and legally.

## 🤝 Contributing

To add features:
1. Create a new module in `modules/`
2. Import and use in `main.py`
3. Update this README
4. Test thoroughly

## 📞 Support

For issues or questions:
1. Check this README
2. Review module docstrings
3. Test with `--no-vuln-check` to isolate issues
