from scapy.all import *
import sys

known_hosts = {}
arp_count = 0
warnings = 0

def analyze(packet):
	global arp_count, warnings
	
	if ARP not in packet:
		return
	
	arp_count += 1
	ip = packet[ARP].psrc
	mac = packet[ARP].hwsrc
	
	if ip == "0.0.0.0":
		return
	
	if ip not in known_hosts:
		known_hosts[ip] = mac
		print(f"[NEW HOST] {ip} -> {mac}")
		
	elif known_hosts[ip] != mac:
		warnings += 2
		print(f"\n[WARNING] Possible ARP spoofing")
		print(f"IP:		{ip}")
		print(f"Expected MAC: {known_hosts[ip]}")
		print(f"Observed MAC: {mac}\n")
		
	else:
		print(f"[NORMAL] {ip} -> {mac}")

if len(sys.argv) > 1:
	print("Analyzing capture: ", sys.argv[1])
	packets = rdpcap(sys.argv[1])
	
	for packet in packets:
		analyze(packet)

else:
	print("\n===============================")
	print("Monitoring live arp traffic...")
	print("Press Ctrl+C to stop <3 \n")
	
	sniff(iface="enp0s3", filter="arp", prn=analyze, store=False)

print("\n--- Analysis Complete ---")
print(f"ARP packets: {arp_count}")
print(f"Known hosts: {len(known_hosts)}")
print(f"Warnings:    {warnings}")
print(f"\nGoodbye!")
print("===============================")
