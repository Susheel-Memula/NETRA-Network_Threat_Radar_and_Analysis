import requests
import os 
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY')
ABUSEIPDB_URL = 'https://api.abuseipdb.com/api/v2/check'

def check_ip_abuseipdb(ip):
    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_API_KEY,
    }
    params = {
        'ipAddress': ip,
        'maxAgeInDays': 90
    }
    if not ABUSEIPDB_API_KEY:
        print("Warning: AbuseIPDB API key not set. Threat intel check will not function.")
    response = requests.get(ABUSEIPDB_URL, headers=headers, params=params)
    if response.status_code == 200:
        data = response.json()['data']
        if data['abuseConfidenceScore'] > 50:
            return True, data['abuseConfidenceScore']
    return False, 0
