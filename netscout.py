
import socket
import subprocess
from datetime import datetime
from pathlib import Path


REPORT_DIR = Path("reports")

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    135: "Microsoft RPC",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    8080: "HTTP Alternate"
}


def check_host(host):
    """Resolve a hostname or IP address."""
    try:
        ip_address = socket.gethostbyname(host)
        print(f"\n[+] Target: {host}")
        print(f"[+] IP Address: {ip_address}")
        return ip_address

    except socket.gaierror:
        print("\n[-] Could not resolve that host.")
        return None


def check_reachability(ip_address):
    """Check whether the host responds to ping."""
    print("\n[*] Checking host reachability...")

    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "1000", ip_address],
            capture_output=True,
            text=True,
            timeout=3
        )

        if result.returncode == 0:
            print("[+] Host is reachable!")
            return True

        print("[-] No ping response received.")
        return False

    except (subprocess.TimeoutExpired, OSError):
        print("[-] Ping could not be completed.")
        return False


def identify_service(port):
    """Return the likely service associated with a port."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]

    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "Unknown service"


def scan_ports(ip_address):
    """Scan selected TCP ports on an authorised host."""
    print("\n[*] Starting TCP port scan...")
    print("-" * 55)

    open_ports = []

    for port in COMMON_PORTS:
        try:
            with socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            ) as sock:

                sock.settimeout(0.5)
                result = sock.connect_ex((ip_address, port))

                if result == 0:
                    service = identify_service(port)

                    print(
                        f"[OPEN] Port {port:<5} | {service}"
                    )

                    open_ports.append({
                        "port": port,
                        "service": service
                    })

        except OSError:
            print(f"[-] Could not test port {port}")

    print("-" * 55)
    print(f"[+] Open ports found: {len(open_ports)}")

    return open_ports


def save_report(host, ip_address, reachable, open_ports):
    """Save scan findings to a timestamped text report."""
    REPORT_DIR.mkdir(exist_ok=True)

    scan_time = datetime.now()
    filename = scan_time.strftime("netscout_%Y%m%d_%H%M%S.txt")
    report_path = REPORT_DIR / filename

    report = [
        "NETSCOUT NETWORK RECONNAISSANCE REPORT",
        "=" * 45,
        f"Target: {host}",
        f"IP Address: {ip_address}",
        f"Scan Date: {scan_time}",
        f"Host Reachable: {'Yes' if reachable else 'No ping response'}",
        "",
        "OPEN TCP PORTS",
        "-" * 45
    ]

    if open_ports:
        for item in open_ports:
            report.append(
                f"Port {item['port']} - {item['service']}"
            )
    else:
        report.append("No open ports found in selected port list.")

    report.extend([
        "",
        f"Total Open Ports: {len(open_ports)}",
        "",
        "Note: Open ports do not automatically indicate vulnerabilities.",
        "This report is for authorised defensive security testing."
    ])

    report_path.write_text("\n".join(report), encoding="utf-8")

    print(f"\n[+] Report saved: {report_path}")


def main():
    print("=" * 50)
    print("          NETSCOUT - NETWORK TOOL")
    print("=" * 50)

    target = input(
        "\nEnter an authorised hostname or IP: "
    ).strip()

    if not target:
        print("[-] Please enter a target.")
        return

    ip_address = check_host(target)

    if ip_address:
        reachable = check_reachability(ip_address)
        open_ports = scan_ports(ip_address)

        save_report(
            target,
            ip_address,
            reachable,
            open_ports
        )

        print("\n[+] NetScout scan completed.")


if __name__ == "__main__":
    main()
