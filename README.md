Overview of the Code
The code consists of three main classes and a driver script:

1. UserAgent: Handles user interrupts (e.g., Ctrl+C) and provides a simple console interface.
2. PacketQueue: Manages a queue for storing captured packets using a deque.
3. PacketAgent: Processes packets and saves them to raw files and CSV files based on protocol (TCP/IP, ARP, UDP, IPv6, ICMP).
4. NetMonAgent: Monitors the network for anomalies, specifically ARP spoofing, by analyzing the ARP CSV file.
5. Main Script: Orchestrates packet sniffing, processing, and monitoring using threads and asyncio.

The system captures packets using Scapy's sniff function, stores them in a queue, processes them to extract relevant fields, and saves them to CSV files. It also monitors for ARP spoofing by analyzing the ARP CSV file.
