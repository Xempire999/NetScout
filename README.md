# NetScout — Python Network Reconnaissance Tool

NetScout is a lightweight Python-based network reconnaissance tool developed as a cybersecurity learning project. It performs basic host resolution, reachability checks and TCP port scanning on authorised systems.

## Features

- **Host Resolution:** Resolves a hostname or IP address using Python's socket library.
- **Reachability Testing:** Checks whether a host responds to ICMP ping requests.
- **TCP Port Scanning:** Checks a predefined list of common TCP ports.
- **Service Identification:** Maps open port numbers to commonly associated service names.
- **Report Generation:** Automatically saves scan results as timestamped text reports.

## Technologies Used

- Python 3
- Socket programming
- Subprocess module
- TCP/IP networking
- File handling

## Project Structure

```text
NetScout/
├── netscout.py
├── README.md
├── .gitignore
└── reports/
```

## Installation

1. Install Python 3.
2. Clone this repository:

```bash
git clone https://github.com/YOUR_USERNAME/NetScout.git
```

3. Enter the project directory:

```bash
cd NetScout
```

## Usage

Run the program:

```bash
py netscout.py
```

Enter a hostname or IP address belonging to a system you own or are authorised to assess.

For a local test, use:

```text
127.0.0.1
```

NetScout will check reachability, scan its selected TCP ports and generate a text report inside the `reports` directory.

## Learning Objectives

This project demonstrates practical learning in:

- Python programming and modular functions.
- Network communication using TCP sockets.
- Host resolution and reachability checks.
- Basic network reconnaissance.
- Exception handling and file operations.

## Limitations

- Scans a predefined list of TCP ports rather than all 65,535 ports.
- Service names are inferred from port numbers; the tool does not perform banner-based service fingerprinting.
- Ping responses may be blocked by firewalls.
- An open port does not automatically indicate a security vulnerability.

## Responsible Use

NetScout is intended for educational and defensive security purposes. Only scan systems you own or have explicit permission to assess.

## Author

Cybersecurity learner focused on Python, Linux, networking and defensive security.
