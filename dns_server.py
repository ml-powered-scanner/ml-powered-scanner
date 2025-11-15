import base64
from scapy.all import sniff, DNS, DNSQR

def decode_dns_tunnel(packet):
    if DNS in packet and packet[DNS].qr == 0 and DNSQR in packet:
        qname = packet[DNSQR].qname.decode().strip('.')

        try:
            # Get the first part (the encoded data)
            encoded_data = qname.split('.')[0]

            # Base64 requires padding to decode correctly
            padding = '=' * (4 - len(encoded_data) % 4)
            decoded_msg = base64.b64decode(encoded_data + padding).decode('utf-8')

            print(f"[*] DNS Tunnel Data Received: {decoded_msg}")
        except Exception as e:
            pass

print("[*] Starting DNS Tunnel Server Listener (Ctrl+C to stop)...")
# Sniff for DNS packets (UDP port 53)
sniff(filter="udp and port 53", prn=decode_dns_tunnel, store=0)