from collections import defaultdict
from scapy.all import sniff, TCP, IP, ARP
from analysis.threat_detection import PortScanDetector, ARPSpoofDetector, DDoSDetector, AnomalyDetector
from analysis.threat_intel import check_ip_abuseipdb
from analysis.logger import log_threat

# Initialize detectors
scan_tracker = defaultdict(set)  # Track ports scanned per src IP
detector = PortScanDetector()
arp_detector = ARPSpoofDetector()
ddos_detector = DDoSDetector()
anomaly_detector = AnomalyDetector()

def packet_callback(packet):
    malicious = False
    packet_size = len(packet)

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto

        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            dst_port = tcp_layer.dport

            # Detect TCP SYN scan pattern
            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                if tcp_layer.flags == 'S':  # SYN only
                    scan_tracker[src_ip].add(tcp_layer.dport)
                    if len(scan_tracker[src_ip]) > 10:  # Threshold for ports scanned
                        print(f"Port scan detected from {src_ip} on ports {scan_tracker[src_ip]}")
                        log_threat(src_ip, 'Port Scan', 'Medium')


            # Use detector class for port scans if applicable
            if detector.detect(src_ip, dst_port):
                print(f"ALERT: Port scan detected from {src_ip}")
                log_threat(src_ip, 'Port Scan', 'Medium')

        # Check threat intel for source IP
        malicious, score = check_ip_abuseipdb(src_ip)
        if malicious:
            print(f"ALERT: IP {src_ip} flagged by AbuseIPDB with score {score}")
            log_threat(src_ip, 'Threat Intel: AbuseIPDB', 'High')

        # DDoS detection based on packet flow
        if ddos_detector.detect():
            print("ALERT: Possible DDoS detected (packet flood)")
            log_threat("N/A", "DDoS Flood", "High")

        # Detect anomalies by packet size
        if anomaly_detector.detect(packet_size):
            print(f"ALERT: Anomalous packet detected (size {packet_size}) from {src_ip}")
            log_threat(src_ip, "Packet Anomaly", "Medium")

    elif packet.haslayer(ARP):
        if arp_detector.detect(packet[ARP]):
            src_ip = packet[ARP].psrc
            print(f"ALERT: ARP spoofing detected for IP {src_ip}")
            log_threat(src_ip, 'ARP Spoofing', 'High')

    else:
        # Log non-IP/non-ARP packets for diagnostic purpose
        print(f"Non-IP/Non-ARP packet: {packet.summary()}")

    # Always print summary of the packet captured
    print(packet.summary())


def start_capture(interface=None):
    print("Starting packet capture on interface:", interface)
    sniff(prn=packet_callback, iface=interface, store=False)

    print("Packet capture stopped.")
