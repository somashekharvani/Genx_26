from flask import Flask, request, jsonify, redirect, render_template, send_file
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity, get_jwt
)
import sqlite3
import bcrypt
import datetime
import hashlib
import os

# ---------------- SAMPLE PATIENT DATA ----------------

patients_demo = [
    {
        "id": 1,
        "name": "Ramesh Kumar",
        "age": 45,
        "condition": "Diabetes Type II",
        "department": "Endocrinology"
    },
    {
        "id": 2,
        "name": "Anita Sharma",
        "age": 32,
        "condition": "Hypertension",
        "department": "Cardiology"
    },
    {
        "id": 3,
        "name": "Rahul Verma",
        "age": 29,
        "condition": "Asthma",
        "department": "Pulmonology"
    },
    {
        "id": 4,
        "name": "Priya Nair",
        "age": 51,
        "condition": "Arthritis",
        "department": "Orthopedics"
    },
    {
        "id": 5,
        "name": "Sanjay Reddy",
        "age": 60,
        "condition": "Cardiac Arrhythmia",
        "department": "Cardiology"
    }
]

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = "ultimate-zero-trust-healthcare-256-bit-secure-key"
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = datetime.timedelta(minutes=30)

jwt = JWTManager(app)
DATABASE = "database.db"
vip_requests = {}

# ==============================
# DATABASE INIT
# ==============================

def init_db():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password BLOB,
        role TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS patients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        diagnosis TEXT,
        category TEXT,
        data_hash TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        action TEXT,
        risk_score INTEGER,
        timestamp TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS download_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    patient_id INTEGER,
    timestamp TEXT
    )
    """)


    cursor.execute("""
CREATE TABLE IF NOT EXISTS vip_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    status TEXT,
    requested_at TEXT,
    approved_by TEXT,
    decision_time TEXT
)
""")



    conn.commit()
    conn.close()

init_db()

# ==============================
# DEFAULT USERS
# ==============================

def create_default_users():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    users = [
        ("admin", "admin123", "admin"),
        ("doctor", "doctor123", "doctor"),
        ("nurse1", "nurse123", "nurse")
    ]

    for username, password, role in users:
        cursor.execute("SELECT * FROM users WHERE username=?", (username,))
        if not cursor.fetchone():
            hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
            cursor.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, hashed, role)
            )

    conn.commit()
    conn.close()

create_default_users()

# ==============================
# RISK ENGINE
# ==============================

def calculate_risk(failed=False, vip=False, suspicious=False):
    risk = 0
    if failed:
        risk += 30
    if vip:
        risk += 40
    if suspicious:
        risk += 50

    hour = datetime.datetime.now().hour
    if hour > 22 or hour < 6:
        risk += 20

    return risk

# ==============================
# AUDIT LOG
# ==============================

def log_action(username, action, risk_score):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO audit_logs (username, action, risk_score, timestamp) VALUES (?, ?, ?, ?)",
        (username, action, risk_score, str(datetime.datetime.now()))
    )
    conn.commit()
    conn.close()

# ==============================
# LOGIN
# ==============================

@app.route("/login", methods=["POST"])
def login():

    data = request.get_json()
    username = data["username"]
    password = data["password"]

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT password, role FROM users WHERE username=?", (username,))
    user = cursor.fetchone()
    conn.close()

    if user and bcrypt.checkpw(password.encode("utf-8"), user[0]):

        role = user[1]

        ip = request.remote_addr
        device = request.headers.get("User-Agent")
        host = request.host

        log_action(username, f"LOGIN | IP:{ip} | Device:{device} | Host:{host}", 0)

        token = create_access_token(
            identity=username,
            additional_claims={"role": role}
        )

        return jsonify({"access_token": token})

    return jsonify({"message":"Invalid Credentials"}),401

# ==============================
# BIOMETRIC
# ==============================

@app.route("/verify-biometric", methods=["POST"])
@jwt_required()
def verify_biometric():
    user = get_jwt_identity()
    role = get_jwt().get("role")

    new_token = create_access_token(
        identity=user,
        additional_claims={"role": role, "mfa_verified": True}
    )

    log_action(user, "Biometric Verified", 0)
    return jsonify({"new_token": new_token})

# ==============================
# DASHBOARD
# ==============================

@app.route("/dashboard", methods=["GET"])
@jwt_required()
def dashboard():
    user = get_jwt_identity()
    claims = get_jwt()

    if not claims.get("mfa_verified"):
        return jsonify({"message": "Biometric required"}), 403

    risk = calculate_risk()
    threat_level = "HIGH" if risk > 60 else "MEDIUM" if risk > 30 else "LOW"

    log_action(user, "Accessed Dashboard", risk)

    return jsonify({
        "user": user,
        "role": claims.get("role"),
        "risk_score": risk,
        "threat_level": threat_level
    })

# =====================================================
# VIP GOVERNANCE SYSTEM (CLEAN FINAL VERSION)
# =====================================================

# ---------- REQUEST VIP ----------
@app.route("/request-vip", methods=["POST"])
@jwt_required()
def request_vip():

    user = get_jwt_identity()
    claims = get_jwt()

    if claims.get("role") != "doctor":
        return jsonify({"message": "Only doctor can request VIP"}), 403

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO vip_approvals (username, status, requested_at)
    VALUES (?, ?, ?)
    """, (user, "PENDING", str(datetime.datetime.now())))

    conn.commit()
    conn.close()

    log_action(user, "Requested VIP Access", 30)

    return jsonify({"message": "VIP request sent to admin"})

    


# ---------- GET VIP REQUESTS ----------
@app.route("/vip-requests", methods=["GET"])
@jwt_required()
def get_vip_requests():

    claims = get_jwt()

    if claims.get("role") != "admin":
        return jsonify({"requests": []})

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    SELECT id, username, status, requested_at
    FROM vip_approvals
    ORDER BY id DESC
    """)

    requests = cursor.fetchall()
    conn.close()

    return jsonify({"requests": requests})


# ---------- APPROVE VIP ----------
@app.route("/approve-vip/<int:req_id>", methods=["POST"])
@jwt_required()
def approve_vip(req_id):

    admin = get_jwt_identity()
    claims = get_jwt()

    if claims.get("role") != "admin":
        return jsonify({"message": "Admin only"}), 403

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    UPDATE vip_approvals
    SET status='APPROVED',
        approved_by=?,
        decision_time=?
    WHERE id=?
    """, (admin, str(datetime.datetime.now()), req_id))

    conn.commit()
    conn.close()

    return jsonify({"message": "VIP Approved"})


# ---------- REJECT VIP ----------
@app.route("/reject-vip/<int:req_id>", methods=["POST"])
@jwt_required()
def reject_vip(req_id):

    admin = get_jwt_identity()
    claims = get_jwt()

    if claims.get("role") != "admin":
        return jsonify({"message": "Admin only"}), 403

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    UPDATE vip_approvals
    SET status='REJECTED',
        approved_by=?,
        decision_time=?
    WHERE id=?
    """, (admin, str(datetime.datetime.now()), req_id))

    conn.commit()
    conn.close()

    return jsonify({"message": "VIP Rejected"})


# ---------- VIP DATA ACCESS ----------
@app.route("/vip-data", methods=["GET"])
@jwt_required()
def vip_data():

    user = get_jwt_identity()
    claims = get_jwt()

    if not claims.get("mfa_verified"):
        return jsonify({"message": "Biometric required"}), 403

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    SELECT status FROM vip_approvals
    WHERE username=?
    ORDER BY id DESC LIMIT 1
    """, (user,))

    record = cursor.fetchone()
    conn.close()

    if not record or record[0] != "APPROVED":
        return jsonify({"message": "Admin approval required"}), 403

    log_action(user, "Accessed VIP Data", 40)

    return jsonify({
        "vip_patient": "Highly Confidential VIP Record",
        "access_status": "Approved by Supervisor"
    })



# ==============================
# DOWNLOAD TRACKING
# ==============================

def track_download(user, patient_id):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    now = datetime.datetime.now()
    one_minute_ago = now - datetime.timedelta(minutes=1)

    cursor.execute(
        "INSERT INTO download_logs (username, patient_id, timestamp) VALUES (?, ?, ?)",
        (user, patient_id, str(now))
    )

    cursor.execute(
        "SELECT COUNT(*) FROM download_logs WHERE username=? AND timestamp>=?",
        (user, str(one_minute_ago))
    )

    count = cursor.fetchone()[0]

    conn.commit()
    conn.close()
    return count

# ==============================
# PATIENT DOWNLOAD
# ==============================

@app.route("/download-patient/<int:id>", methods=["GET"])
@jwt_required()
def download_patient(id):

    user = get_jwt_identity()
    claims = get_jwt()

    if not claims.get("mfa_verified"):
        return jsonify({"message": "Biometric verification required"}), 403

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    now = datetime.datetime.now()
    one_minute_ago = now - datetime.timedelta(minutes=1)

    # Insert current download
    cursor.execute("""
    INSERT INTO download_logs (username, patient_id, timestamp)
    VALUES (?, ?, ?)
    """, (user, id, str(now)))

    # Count downloads in last 1 minute
    cursor.execute("""
    SELECT COUNT(*) FROM download_logs
    WHERE username=? AND timestamp>=?
    """, (user, str(one_minute_ago)))

    count = cursor.fetchone()[0]

    conn.commit()

    # 🚨 DATA EXFILTRATION DETECTED
    
    if count >= 10:
        risk = calculate_risk(suspicious=True)
        log_action(user, "⚠ DATA EXFILTRATION DETECTED", risk)

        conn.close()

    return redirect("/lock-ui")

    return jsonify({
            "message": "⚠ Data Exfiltration Detected",
            "status": "Session Locked",
            "risk_score": risk,
            "downloads_last_minute": count
    }), 403

    # Normal download
    cursor.execute("SELECT * FROM patients WHERE id=?", (id,))
    patient = cursor.fetchone()
    conn.close()

    if not patient:
        return jsonify({"message": "Patient Not Found"}), 404

    watermark = {
        "downloaded_by": user,
        "timestamp": now.isoformat(),
        "trace_id": f"{user}_{id}_{int(now.timestamp())}"
    }

    log_action(user, f"Downloaded Patient {id}", 20)

    return jsonify({
        "patient_data": {
            "name": patient[1],
            "diagnosis": patient[2],
            "category": patient[3]
        },
        "watermark": watermark,
        "downloads_last_minute": count
    })

# ==============================
# LOCK SCREEN
# ==============================

@app.route("/lock-ui")
def lock_ui():
    return render_template("lock.html")

# ==============================
# UI ROUTES
# ==============================

@app.route("/")
def home():
    return render_template("login.html")

@app.route("/dashboard-ui")
def dashboard_ui():
    return render_template("dashboard.html")

@app.route("/upload-ui")
def upload_ui():
    return render_template("upload.html")    

@app.route("/vip-ui")
def vip_ui():
    return render_template("vip.html")

@app.route("/download-ui")
def download_ui():
    return render_template("download.html")

@app.route("/audit-ui")
def audit_ui():
    return render_template("audit.html")

@app.route("/admin-vip-ui")
def admin_vip_ui():
    return render_template("admin_vip.html")

@app.route("/patients-ui")
def patients_ui():
    return render_template("patients.html")

# ==============================
# WATERMARKED DEMO PDF DOWNLOAD
# ==============================

from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfbase import pdfmetrics
from reportlab.lib.units import inch
from reportlab.platypus import Image
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.platypus import Frame
from reportlab.platypus import PageTemplate

@app.route("/download-demo-pdf", methods=["GET"])
@jwt_required()
def download_demo_pdf():

    user = get_jwt_identity()
    claims = get_jwt()
    role = claims.get("role")

    ip = request.remote_addr
    host = request.host
    now = datetime.datetime.now()

    filename = f"secure_report_{user}.pdf"
    filepath = os.path.join("uploads", filename)

    doc = SimpleDocTemplate(filepath, pagesize=A4)
    elements = []

    style = ParagraphStyle(
        name='Normal',
        fontSize=12,
        textColor=colors.black
    )

    elements.append(Paragraph("<b>Zero Trust Healthcare Secure Report</b>", style))
    elements.append(Spacer(1, 0.3 * inch))

    elements.append(Paragraph(f"Generated By: {user}", style))
    elements.append(Paragraph(f"Role: {role}", style))
    elements.append(Paragraph(f"Date & Time: {now}", style))
    elements.append(Paragraph(f"IP Address: {ip}", style))
    elements.append(Paragraph(f"Network: {host}", style))
    elements.append(Spacer(1, 0.5 * inch))

    elements.append(Paragraph("This document is monitored and watermarked.", style))

    def add_watermark(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 50)
        canvas.setFillColorRGB(0.9, 0.9, 0.9)
        canvas.drawCentredString(300, 400, "CONFIDENTIAL")
        canvas.restoreState()

    doc.build(elements, onFirstPage=add_watermark)

    log_action(user, "Downloaded Secure Demo PDF", 20)

    return send_file(filepath, as_attachment=True)


# ==============================
# SIMULATE CYBER ATTACK
# ==============================

@app.route("/simulate-attack", methods=["POST"])
@jwt_required()
def simulate_attack():

    user = get_jwt_identity()

    risk = calculate_risk(failed=True, vip=True, suspicious=True)

    log_action(user, "Simulated Cyber Attack", risk)

    return jsonify({
        "message": "⚠ Cyber Attack Simulation Triggered",
        "risk_score": risk,
        "threat_level": "HIGH"
    })


# ==============================
# PATIENT PDF UPLOAD SYSTEM
# ==============================

PDF_FOLDER = "patient_pdfs"

if not os.path.exists(PDF_FOLDER):
    os.makedirs(PDF_FOLDER)


@app.route("/upload-patient-pdf", methods=["POST"])
@jwt_required()
def upload_patient_pdf():

    user = get_jwt_identity()
    claims = get_jwt()

    if claims.get("role") not in ["doctor", "nurse"]:
        return jsonify({"message": "Only doctor or nurse can upload"}), 403

    if "file" not in request.files:
        return jsonify({"message": "No file selected"}), 400

    file = request.files["file"]

    if not file.filename.endswith(".pdf"):
        return jsonify({"message": "Only PDF allowed"}), 400

    filename = f"{user}_{int(datetime.datetime.now().timestamp())}.pdf"
    filepath = os.path.join(PDF_FOLDER, filename)

    file.save(filepath)

    log_action(user, f"Uploaded Patient PDF: {filename}", 10)

    return jsonify({"message": "PDF uploaded securely", "file": filename})

@app.route("/list-patient-pdfs", methods=["GET"])
@jwt_required()
def list_patient_pdfs():

    files = os.listdir(PDF_FOLDER)
    return jsonify({"files": files})


@app.route("/download-patient-pdf/<filename>")
@jwt_required()
def download_patient_pdf(filename):

    user = get_jwt_identity()
    claims = get_jwt()

    if not claims.get("mfa_verified"):
        return jsonify({"message": "Biometric verification required"}), 403

# Require fresh biometric for download
    if not claims.get("download_verified"):
        return jsonify({"message": "Re-authentication required"}), 401

    filepath = os.path.join(PDF_FOLDER, filename)

    if not os.path.exists(filepath):
        return jsonify({"message": "File not found"}), 404

    log_action(user, f"Downloaded Patient PDF: {filename}", 20)

    return send_file(filepath, as_attachment=True)



@app.route("/audit_logs", methods=["GET"])
@jwt_required()
def audit_logs():

    claims = get_jwt()

    if claims.get("role") != "admin":
        return jsonify({"message":"Admin only"}),403

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC")
    logs = cursor.fetchall()
    conn.close()

    return jsonify({"logs":logs})

@app.route("/verify-download-biometric", methods=["POST"])
@jwt_required()
def verify_download_biometric():

    user = get_jwt_identity()
    claims = get_jwt()

    # Create new token with download_verified
    new_token = create_access_token(
        identity=user,
        additional_claims={
            "role": claims.get("role"),
            "mfa_verified": True,
            "download_verified": True
        }
    )

    log_action(user, "Download Biometric Verified", 5)

    return jsonify({"new_token": new_token})

@app.route("/patients", methods=["GET"])
@jwt_required()
def get_patients():

    current_user = get_jwt_identity()

    return jsonify({
        "patients": patients_demo
    })


# ==============================

if __name__ == "__main__":
    app.run(host="0.0.0.0",port=5000,
    debug=True)


