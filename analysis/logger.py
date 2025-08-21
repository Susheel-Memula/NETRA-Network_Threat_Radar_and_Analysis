import csv
import os
from datetime import datetime

LOG_FILE = os.path.join(os.path.dirname(__file__), '..', 'data', 'threat_log.csv')

def log_threat(src_ip, threat_type, severity):
    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, 'a', newline='') as csvfile:
        fieldnames = ['timestamp', 'src_ip', 'threat_type', 'severity']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

        if not file_exists:
            writer.writeheader()

        writer.writerow({
            'timestamp': datetime.now().isoformat(),
            'src_ip': src_ip,
            'threat_type': threat_type,
            'severity': severity
        })
