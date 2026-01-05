import os
import json
import time
import subprocess
import uuid
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Konfigurasi
NUCLEI_BINARY = "./nuclei"
TEMPLATES_DIR = "./nuclei-templates/"
OUTPUT_DIR = "output"
ACCESS_KEY = os.environ.get("ACCESS_KEY", "admin123")  # Default jika env tidak diset

# Pastikan folder output ada
if not os.path.exists(OUTPUT_DIR):
    os.makedirs(OUTPUT_DIR)

def ensure_executable():
    """Memastikan binary nuclei memiliki izin eksekusi (chmod +x)"""
    if os.path.exists(NUCLEI_BINARY):
        st = os.stat(NUCLEI_BINARY)
        os.chmod(NUCLEI_BINARY, st.st_mode | 0o111)

@app.route('/')
def root():
    if 'logged_in' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        key = request.form.get('access_key')
        if key == ACCESS_KEY:
            session['logged_in'] = True
            return redirect(url_for('dashboard'))
        else:
            error = "Access Key Invalid!"
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    if 'logged_in' not in session:
        return redirect(url_for('login'))
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    if 'logged_in' not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.json
    target = data.get('target')

    if not target:
        return jsonify({"error": "Target URL is required"}), 400

    # Siapkan nama file output
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{timestamp}_{uuid.uuid4().hex[:8]}.txt"
    output_path = os.path.join(OUTPUT_DIR, filename)

    # Pastikan binary bisa dieksekusi
    ensure_executable()

    # Perintah Nuclei
    # Kita tambahkan flag -json agar outputnya mudah diparsing oleh backend
    # Meskipun output file .txt, isinya akan JSON Lines
    cmd = [
        NUCLEI_BINARY,
        "-u", target,
        "-severity", "low,medium,high,critical",
        "-t", TEMPLATES_DIR,
        "-json", 
        "-o", output_path
    ]

    try:
        # Jalankan subprocess dengan timeout 180 detik
        process = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        
        # Proses Hasil Scan
        summary = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "unknown": 0
        }
        
        findings = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
            "info": [],
            "unknown": []
        }

        raw_output_lines = []

        if os.path.exists(output_path):
            with open(output_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line: continue
                    raw_output_lines.append(line)
                    try:
                        # Parse JSON Line dari Nuclei
                        item = json.loads(line)
                        severity = item.get('info', {}).get('severity', 'unknown').lower()
                        
                        # Struktur data untuk frontend
                        finding_data = {
                            "template_id": item.get("template-id"),
                            "name": item.get("info", {}).get("name"),
                            "severity": severity,
                            "matched_at": item.get("matched-at"),
                            "description": item.get("info", {}).get("description", ""),
                            "timestamp": item.get("timestamp")
                        }

                        if severity in summary:
                            summary[severity] += 1
                            findings[severity].append(finding_data)
                        else:
                            summary['unknown'] += 1
                            findings['unknown'].append(finding_data)

                    except json.JSONDecodeError:
                        continue
        
        # Gabungkan raw output kembali menjadi string untuk ditampilkan jika perlu
        full_raw_output = "\n".join(raw_output_lines) if raw_output_lines else "No vulnerabilities found or scan failed silently."

        result = {
            "status": "success",
            "target": target,
            "summary": summary,
            "findings": findings,
            "raw_output": full_raw_output
        }
        
        return jsonify(result)

    except subprocess.TimeoutExpired:
        return jsonify({"error": "Scan timed out (180s limit exceeded)."}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=8080)