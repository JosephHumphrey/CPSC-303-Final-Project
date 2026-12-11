README
# ARP Spoofing Detector

A Python-based program designed to detect characteristics indicative of potential ARP spoofing in previously captured and live network traffic.

## Requirements
- Python 3
- Scapy
- Linux (developed and tested on Ubuntu)

## Usage
To use this program, open the project folder in a terminal.

### Scan Previously Saved PCAP Files
python3 arp_detector.py [PCAP file name]


Examples using the included packet capture files:
python3 arp_detector.py normal_arp.pcap
python3 arp_detector.py spoofed_arp.pcap

### Start Live Monitoring
sudo python3 arp_detector.py


### Send a Spoofed Packet
From a different virtual machine, run:
sudo python3 arp_test.py


## Configuration
The network interface specified in `arp_detector.py` and the IP and MAC addresses specified in `arp_test.py` may need to be modified to match your network environment.