from scapy.all import *
import sys

known_hosts = {}
pending_requests = {}
arp_count = 0
warnings = 0

def analyze(packet):
	global arp_count, warnings
	
	if ARP not in packet:
		return
	
	arp_count += 1
	ip = packet[ARP].psrc
	mac = packet[ARP].hwsrc
	
	if Ether in packet:
		if packet[Ether].src.lower() != mac.lower():
			warnings += 1
			print("\n[WARNING] Ethernet/ARP MAC mismatch")
			print(f"Sender IP: 	{ip}")
			print(f"Ethernet MAC:	{packet[Ether].src}")
			print(f"ARP MAC: 	{mac} \n")
	
	arp = packet[ARP]
	if arp.op == 1:
		key = (arp.psrc, arp.pdst)
		pending_requests[key] = float(packet.time)
	
	elif arp.op == 2:
		key = (arp.pdst, arp.psrc)
		request_time = pending_requests.pop(key, None)
		if request_time is None:
			warnings += 1
			print("\n[WARNING] Unsolicited ARP reply")
			print(f"Sender IP:	{arp.psrc}")
			print(f"Target IP:	{arp.pdst} \n")
	
	if ip == "0.0.0.0":
		return
	
	if ip not in known_hosts:
		known_hosts[ip] = mac
		print(f"[NEW HOST] {ip} -> {mac}")
		
	elif known_hosts[ip] != mac:
		warnings += 1
		print(f"\n[WARNING] Possible ARP spoofing")
		print(f"IP:		{ip}")
		print(f"Expected MAC: {known_hosts[ip]}")
		print(f"Observed MAC: {mac}\n")
		
	else:
		print(f"[NORMAL] {ip} -> {mac}")

print("\n===============================")

if len(sys.argv) > 1:
	print("Analyzing capture: ", sys.argv[1])
	packets = rdpcap(sys.argv[1])
	
	for packet in packets:
		analyze(packet)

else:
	print("Monitoring live arp traffic...")
	print("Press Ctrl+C to stop <3 \n")
	
	sniff(iface="enp0s3", filter="arp", prn=analyze, store=False)

print("\n--- Analysis Complete ---")
print(f"ARP packets: {arp_count}")
print(f"Known hosts: {len(known_hosts)}")
print(f"Warnings:    {warnings}")
print(f"\nGoodbye!")
print("=============================== \n")




