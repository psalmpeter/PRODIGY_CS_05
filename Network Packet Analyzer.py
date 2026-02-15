from scapy.all import sniff, IP, TCP, UDP, Raw

def process_packet(packet):
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        
        # Determine protocol name
        protocol_name = "Other"
        if packet.haslayer(TCP): protocol_name = "TCP"
        elif packet.haslayer(UDP): protocol_name = "UDP"
        
        print(f"\n[+] New Packet: {src_ip} -> {dst_ip} | Protocol: {protocol_name}")

        # Check for Payload data (Raw layer)
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            print(f"    Payload: {payload[:50]}...") # Show first 50 chars

# Start sniffing (filter for IP packets only)
print("Starting Packet Sniffer... (Press Ctrl+C to stop)")
sniff(filter="ip", prn=process_packet, store=False)