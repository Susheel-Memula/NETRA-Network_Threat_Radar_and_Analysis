from flask import Flask, render_template
import csv
import os

app = Flask(__name__)

LOG_FILE = os.path.join(os.path.dirname(__file__), '..', 'data', 'threat_log.csv')

def read_threat_logs():
    threats = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                threats.append(row)
    return threats

@app.route('/')
def index():
    threats = read_threat_logs()
    return render_template('index.html', threats=threats)

def run_flask_app():
    app.run(debug=True, port=5000)
