from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session, Response
import os
import secrets
import time
import sqlite3
import io
import csv
from werkzeug.security import generate_password_hash, check_password_hash
from email_service import send_real_otp, send_inquiry_confirmation

app = Flask(__name__)

# --- Configuration (secrets come from environment variables, never from code) ---
_secret = os.environ.get("SECRET_KEY")
if not _secret:
    # Random key per start: safe, but everyone is logged out on each restart
    # and sessions will not be shared between several workers. Set SECRET_KEY.
    print("WARNING: SECRET_KEY is not set. Using a temporary random key.")
    _secret = secrets.token_hex(32)
app.secret_key = _secret

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Render sets RENDER=true and serves over HTTPS; plain http://localhost still works.
    SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER")),
)

DB_NAME = os.environ.get("DB_PATH", "database.db")

OTP_VALID_SECONDS = 300
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_SECONDS = 60
MIN_PASSWORD_LENGTH = 8
otp_store = {}


def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                email TEXT,
                phone TEXT,
                message TEXT,
                password TEXT,
                status TEXT DEFAULT 'Pending',
                is_admin INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("PRAGMA table_info(users)")
        columns = [col[1] for col in cursor.fetchall()]
        if 'status' not in columns:
            cursor.execute("ALTER TABLE users ADD COLUMN status TEXT DEFAULT 'Pending'")
        if 'password' not in columns:
            cursor.execute("ALTER TABLE users ADD COLUMN password TEXT")
        if 'phone' not in columns:
            cursor.execute("ALTER TABLE users ADD COLUMN phone TEXT")
        if 'is_admin' not in columns:
            cursor.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER DEFAULT 0")

        # First admin is created from environment variables, only if it does not exist yet.
        admin_email = os.environ.get("ADMIN_EMAIL", "").strip()
        admin_password = os.environ.get("ADMIN_PASSWORD", "")
        admin_phone = os.environ.get("ADMIN_PHONE", "").strip() or None
        if admin_email and admin_password:
            cursor.execute("SELECT id FROM users WHERE email = ? AND is_admin = 1", (admin_email,))
            if not cursor.fetchone():
                cursor.execute(
                    "INSERT INTO users (name, email, phone, message, password, status, is_admin) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("Administrator", admin_email, admin_phone, "System Admin",
                     generate_password_hash(admin_password), 'Resolved', 1)
                )
        else:
            cursor.execute("SELECT COUNT(*) FROM users WHERE is_admin = 1")
            if cursor.fetchone()[0] == 0:
                print("WARNING: no admin account. Set ADMIN_EMAIL and ADMIN_PASSWORD to create one.")
        conn.commit()


init_db()


def find_account(identifier):
    """Return (id, email) of a real account (a user that has a password), or None.

    Inquiry-form entries have no password, so they are never accounts. This also
    stops someone from hijacking the lookup by submitting the form with another
    person's phone number or email.
    """
    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, email FROM users "
            "WHERE (email = ? OR phone = ?) AND password IS NOT NULL AND password != '' "
            "ORDER BY id LIMIT 1",
            (identifier, identifier)
        )
        return cursor.fetchone()


def mask_email(email):
    name, _, domain = (email or "").partition("@")
    if not domain:
        return "your registered email"
    return f"{name[:1]}{'*' * max(len(name) - 1, 1)}@{domain}"


def csv_safe(value):
    """Stop spreadsheet formula injection when the CSV is opened in Excel."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


# --- User Portal & Admin Dashboard ---
@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        phone = request.form.get('phone')
        message = request.form.get('message')

        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (name, email, phone, message, status) VALUES (?, ?, ?, ?, 'Pending')",
                (name, email, phone, message)
            )
            conn.commit()

        send_inquiry_confirmation(email, name)
        flash("Your message has been submitted successfully!", "success")
        return redirect(url_for('index'))

    records = []
    stats = {'total': 0, 'pending': 0, 'resolved': 0}

    if session.get('is_admin'):
        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT id, name, email, phone, message, status, created_at FROM users WHERE is_admin = 0 ORDER BY id DESC")
            records = [dict(row) for row in cursor.fetchall()]

            cursor.execute("SELECT COUNT(*) FROM users WHERE is_admin = 0")
            stats['total'] = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM users WHERE status = 'Pending' AND is_admin = 0")
            stats['pending'] = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM users WHERE status = 'Resolved' AND is_admin = 0")
            stats['resolved'] = cursor.fetchone()[0]

    return render_template('index.html', records=records, stats=stats)


# --- Toggle Status (Pending / Resolved) ---
@app.route('/toggle-status/<int:user_id>', methods=['POST'])
def toggle_status(user_id):
    if not session.get('is_admin'):
        return jsonify({'status': 'unauthorized'}), 401

    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        if row:
            current_status = row[0]
            new_status = 'Resolved' if current_status == 'Pending' else 'Pending'
            cursor.execute("UPDATE users SET status = ? WHERE id = ?", (new_status, user_id))
            conn.commit()
            return jsonify({'status': 'success', 'new_status': new_status})
    return jsonify({'status': 'not_found'}), 404


# --- Admin Login ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        password = request.form.get('password', '')

        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, name, password, is_admin FROM users "
                "WHERE (email = ? OR phone = ?) AND password IS NOT NULL AND password != '' "
                "ORDER BY id LIMIT 1",
                (identifier, identifier)
            )
            user = cursor.fetchone()

        if user:
            u_id, u_name, u_password_hash, u_is_admin = user
            if check_password_hash(u_password_hash, password):
                session.clear()
                session['user_id'] = u_id
                session['user_name'] = u_name
                session['is_admin'] = bool(u_is_admin)
                flash("Logged in successfully!", "success")
                return redirect(url_for('index'))

        flash("Invalid email/phone or password.", "danger")

    return render_template('login.html')


# --- Send Real Email OTP ---
@app.route('/send-otp', methods=['POST'])
def send_otp():
    data = request.get_json(silent=True) or {}
    identifier = (data.get('identifier') or '').strip()

    if not identifier:
        return jsonify({'error': 'Please provide email or phone number'}), 400

    generic_ok = {'message': 'If an account exists for this Email / Phone, an OTP has been sent to its registered email.'}

    user = find_account(identifier)
    if not user:
        # Same answer as for a real account, so nobody can probe which accounts exist.
        return jsonify(generic_ok), 200

    existing = otp_store.get(identifier)
    if existing and time.time() - existing['sent_at'] < OTP_RESEND_SECONDS:
        return jsonify({'error': 'Please wait a minute before requesting another OTP.'}), 429

    _, target_email = user
    success, otp = send_real_otp(target_email)

    if not success:
        return jsonify({'error': 'Failed to send OTP email. Please try again later.'}), 500

    now = time.time()
    otp_store[identifier] = {
        'otp': str(otp),
        'sent_at': now,
        'expires_at': now + OTP_VALID_SECONDS,
        'attempts': 0,
    }

    return jsonify({'message': f'OTP sent to {mask_email(target_email)}'}), 200


# --- Reset Password ---
@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        entered_otp = request.form.get('otp', '').strip()
        new_password = request.form.get('new_password') or ''
        confirm_password = request.form.get('confirm_password') or ''

        if new_password != confirm_password:
            flash('Passwords do not match!', 'danger')
            return render_template('reset_password.html')

        if len(new_password) < MIN_PASSWORD_LENGTH:
            flash(f'Password must be at least {MIN_PASSWORD_LENGTH} characters.', 'danger')
            return render_template('reset_password.html')

        stored = otp_store.get(identifier)
        if not stored:
            flash('Please request an OTP first.', 'danger')
            return render_template('reset_password.html')

        if time.time() > stored['expires_at']:
            otp_store.pop(identifier, None)
            flash('OTP has expired. Please request a new one.', 'danger')
            return render_template('reset_password.html')

        if stored['attempts'] >= OTP_MAX_ATTEMPTS:
            otp_store.pop(identifier, None)
            flash('Too many wrong attempts. Please request a new OTP.', 'danger')
            return render_template('reset_password.html')

        if not secrets.compare_digest(stored['otp'], entered_otp):
            stored['attempts'] += 1
            flash('Invalid OTP entered.', 'danger')
            return render_template('reset_password.html')

        account = find_account(identifier)
        if not account:
            otp_store.pop(identifier, None)
            flash('Invalid OTP entered.', 'danger')
            return render_template('reset_password.html')

        hashed_pw = generate_password_hash(new_password)
        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE users SET password = ? WHERE id = ?", (hashed_pw, account[0]))
            conn.commit()

        otp_store.pop(identifier, None)
        flash('Password successfully reset! Please login now.', 'success')
        return redirect(url_for('login'))

    return render_template('reset_password.html')


# --- Edit Record (Admin Only) ---
@app.route('/edit/<int:user_id>', methods=['GET', 'POST'])
def edit_record(user_id):
    if not session.get('is_admin'):
        flash("Unauthorized access. Please log in first.", "danger")
        return redirect(url_for('login'))

    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        cursor = conn.cursor()
        if request.method == 'POST':
            name = request.form.get('name')
            email = request.form.get('email')
            phone = request.form.get('phone')
            message = request.form.get('message')

            cursor.execute(
                "UPDATE users SET name = ?, email = ?, phone = ?, message = ? WHERE id = ?",
                (name, email, phone, message, user_id)
            )
            conn.commit()
            flash(f"Record #{user_id} updated successfully!", "success")
            return redirect(url_for('index'))

        cursor.execute("SELECT id, name, email, phone, message FROM users WHERE id = ?", (user_id,))
        record = cursor.fetchone()

    if not record:
        flash("Record not found.", "danger")
        return redirect(url_for('index'))

    return render_template('edit.html', record=record)


# --- Delete Record (Admin Only, POST only) ---
@app.route('/delete/<int:user_id>', methods=['POST'])
def delete_record(user_id):
    if not session.get('is_admin'):
        flash("Unauthorized access. Please log in first.", "danger")
        return redirect(url_for('login'))

    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        cursor = conn.cursor()
        # Never delete admin accounts through this route.
        cursor.execute("DELETE FROM users WHERE id = ? AND is_admin = 0", (user_id,))
        conn.commit()

    flash(f"Record #{user_id} deleted successfully!", "success")
    return redirect(url_for('index'))


# --- Logout ---
@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for('index'))


# --- Export CSV (Admin Only) ---
@app.route('/export')
def export_csv():
    if not session.get('is_admin'):
        flash("Unauthorized access.", "danger")
        return redirect(url_for('login'))

    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, name, email, phone, message, status, created_at FROM users WHERE is_admin = 0 ORDER BY id DESC")
        records = cursor.fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Name', 'Email', 'Phone', 'Message', 'Status', 'Timestamp'])
    for row in records:
        writer.writerow([csv_safe(v) for v in row])

    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=portal_records.csv'}
    )


if __name__ == '__main__':
    # Debug mode only when explicitly enabled for local work: FLASK_DEBUG=1
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
