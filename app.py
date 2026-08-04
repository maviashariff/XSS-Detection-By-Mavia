from flask import Flask, render_template, request, redirect, session, flash
from detector.validator import detect_xss
from detector.sanitizer import sanitize_input
from datetime import datetime
import sqlite3
import os
import urllib.parse
from detector.ml_model import ml_detect
import re

app = Flask(__name__)
app.secret_key = "supersecretkey"
USERNAME = "mavia"
PASSWORD = "mavia123"

# -----------------------------
# Database Initialization
# -----------------------------
def init_db():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

# -----------------------------
# Home Route
# -----------------------------
@app.route("/")
def home():
    return render_template("index.html")

# -----------------------------
# Submit Route (Stored XSS Protected)
# -----------------------------
@app.route("/submit", methods=["POST"])
def submit():
    user_input = request.form.get("user_input", "")
    decoded_input = urllib.parse.unquote(user_input)

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    if detect_xss(user_input) or ml_detect(user_input):
        log_attack(user_input)
        clean_data = sanitize_input(decoded_input)
        if clean_data.strip() != "":
            cursor.execute("INSERT INTO comments (content) VALUES (?)", (clean_data,))
            conn.commit()
        conn.close()
        flash("⚠ Malicious input detected and sanitized before saving.", "warning")
    else:
        cursor.execute("INSERT INTO comments (content) VALUES (?)", (decoded_input,))
        conn.commit()
        conn.close()
        flash("✓ Comment submitted successfully.", "success")

    return redirect("/comments")

# -----------------------------
# Comments Route
# -----------------------------
@app.route("/comments")
def comments():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, content FROM comments")
    all_comments = cursor.fetchall()
    conn.close()
    return render_template("comments.html", comments=all_comments)

# -----------------------------
# Delete Single Comment (Admin Only)
# -----------------------------
@app.route("/admin/delete-comment/<int:comment_id>", methods=["POST"])
def delete_comment(comment_id):
    if not session.get("admin"):
        return redirect("/login")
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    conn.commit()
    conn.close()
    flash("✓ Comment deleted successfully.", "success")
    return redirect("/comments")

# -----------------------------
# Clear All Comments (Admin Only)
# -----------------------------
@app.route("/admin/clear-comments", methods=["POST"])
def clear_comments():
    if not session.get("admin"):
        return redirect("/login")
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("DELETE FROM comments")
    conn.commit()
    conn.close()
    flash("✓ All comments cleared.", "success")
    return redirect("/admin")

# -----------------------------
# Clear Attack Logs (Admin Only)
# -----------------------------
@app.route("/admin/clear-logs", methods=["POST"])
def clear_logs():
    if not session.get("admin"):
        return redirect("/login")
    log_path = "logs/attack_logs.txt"
    if os.path.exists(log_path):
        open(log_path, "w").close()
    flash("✓ Attack logs cleared.", "success")
    return redirect("/admin")

# -----------------------------
# Login Route
# -----------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        if username == USERNAME and password == PASSWORD:
            session["admin"] = True
            flash("✓ Logged in successfully. Welcome, Admin.", "success")
            return redirect("/admin")
        else:
            flash("✗ Invalid credentials. Access denied.", "error")
            return render_template("login.html")
    return render_template("login.html")

# -----------------------------
# Admin Route
# -----------------------------
@app.route("/admin")
def admin():
    if not session.get("admin"):
        return redirect("/login")

    try:
        with open("logs/attack_logs.txt", "r") as f:
            logs = f.readlines()
    except FileNotFoundError:
        logs = []

    total_attacks = len(logs)

    script_count = len([l for l in logs if "<script>" in l.lower()])
    img_count    = len([l for l in logs if "<img" in l.lower()])
    js_count     = len([l for l in logs if "javascript:" in l.lower()])
    other_count  = total_attacks - (script_count + img_count + js_count)

    # Last 5 attacks for timeline (most recent first)
    recent_attacks = list(reversed(logs[-5:])) if logs else []

    return render_template(
        "admin.html",
        logs=logs,
        total=total_attacks,
        script_count=script_count,
        img_count=img_count,
        js_count=js_count,
        other_count=other_count,
        recent_attacks=recent_attacks
    )

# -----------------------------
# Logout Route
# -----------------------------
@app.route("/logout")
def logout():
    session.pop("admin", None)
    flash("✓ Logged out successfully.", "success")
    return redirect("/login")

# -----------------------------
# Attack Logging
# -----------------------------
def log_attack(payload):
    os.makedirs("logs", exist_ok=True)
    with open("logs/attack_logs.txt", "a") as f:
        f.write(f"{datetime.now()} - BLOCKED INPUT: {payload}\n")

# -----------------------------
# Run App
# -----------------------------
if __name__ == "__main__":
    app.run(debug=True)