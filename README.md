# NetPulse

NetPulse is a lightweight, low-level network sniffer built with Python using raw sockets. It captures Ethernet frames and manually parses IPv4, TCP, and UDP headers without relying on external libraries.

## Features
- **Raw Socket Implementation:** Directly interacts with the Network Interface Card.
- **Header Parsing:** Manual byte-to-protocol conversion for Ethernet, IP, TCP, and UDP.
- **Real-Time Analysis:** Displays source/destination IPs and ports instantly.

## Requirements
- Python
- Linux OS (Required for `AF_PACKET` support)

## Usage
Raw sockets require root privileges to access the network stack. Run the script with `sudo`:

```bash
git clone https://github.com/Veicna/NetPulse.git
sudo python3 main.py
