import time
from collections import defaultdict

class PortScanDetector:
    def __init__(self, port_threshold=10, time_window=10):
        self.port_threshold = port_threshold
        self.time_window = time_window
        self.scan_data = defaultdict(lambda: {"ports": set(), "start_time": time.time()})

    def detect(self, src_ip, dst_port):
        current_time = time.time()
        data = self.scan_data[src_ip]

        # Reset if time window expired
        if current_time - data["start_time"] > self.time_window:
            data["ports"] = set()
            data["start_time"] = current_time

        data["ports"].add(dst_port)

        if len(data["ports"]) >= self.port_threshold:
            # Detected port scan
            data["ports"] = set()  # Reset after detection to avoid repeated alerts
            data["start_time"] = current_time
            return True
        return False
class ARPSpoofDetector:
    def __init__(self):
        self.ip_mac_map = {}

    def detect(self, arp_packet):
        src_ip = arp_packet.psrc
        src_mac = arp_packet.hwsrc

        if src_ip in self.ip_mac_map:
            if self.ip_mac_map[src_ip] != src_mac:
                # Possible ARP spoofing detected
                self.ip_mac_map[src_ip] = src_mac
                return True
        else:
            self.ip_mac_map[src_ip] = src_mac
        return False
import time

class DDoSDetector:
    def __init__(self, packet_threshold=100, time_window=5):
        self.packet_threshold = packet_threshold
        self.time_window = time_window
        self.packet_times = []

    def detect(self):
        current_time = time.time()
        self.packet_times.append(current_time)

        # Remove timestamps older than time_window
        self.packet_times = [t for t in self.packet_times if current_time - t <= self.time_window]

        if len(self.packet_times) > self.packet_threshold:
            # Detected potential DDoS flood
            self.packet_times = []  # reset after detection
            return True
        return False
import time
import statistics

class AnomalyDetector:
    def __init__(self):
        self.packet_sizes = []
        self.packet_times = []
        self.last_packet_time = None
        self.time_window = 60  # seconds

    def detect(self, packet_size):
        current_time = time.time()
        if self.last_packet_time is None:
            self.last_packet_time = current_time

        inter_arrival = current_time - self.last_packet_time
        self.last_packet_time = current_time

        self.packet_sizes.append(packet_size)
        self.packet_times.append(inter_arrival)

        # Keep data only for the last time window
        self.cleanup_data(current_time)

        # Detect large packet anomalies (e.g., > 3 std dev above mean)
        if len(self.packet_sizes) > 10:
            mean_size = statistics.mean(self.packet_sizes)
            stdev_size = statistics.stdev(self.packet_sizes)
            if packet_size > mean_size + 3 * stdev_size:
                return True

        # Detect inter-arrival time anomalies (too fast or irregular)
        if len(self.packet_times) > 10:
            mean_time = statistics.mean(self.packet_times)
            stdev_time = statistics.stdev(self.packet_times)
            if inter_arrival < mean_time - 3 * stdev_time:  # too fast
                return True

        return False

    def cleanup_data(self, current_time):
        # Optional: Implement to remove old data beyond time_window if needed
        pass
