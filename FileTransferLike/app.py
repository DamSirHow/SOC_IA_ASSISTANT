import json
import os
import re
import sqlite3
import subprocess
import requests
from flask import Flask, request, redirect, session, jsonify, send_from_directory, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from security_logger import SecurityEventLogger

app = Flask(__name__)
# VULNERABILITY 1: Weak/Predictable Secret Key
app.secret_key = 'super_secret_key_123'  # Should use os.urandom(24) or secure random 

# Initialize Security Logger
security_logger = SecurityEventLogger()
security_logger.init_app(app)

# --- Configuration ---
UPLOAD_FOLDER = 'uploads'
USERS_FILE = 'users.json'
DATABASE_FILE = 'app.db'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
# VULNERABILITY 2: Debug mode enabled in production
app.config['DEBUG'] = True

# Ensure the upload folder exists
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# --- Database Setup (for SQL Injection demos) ---
def init_db():
    """Initialize SQLite database with vulnerable queries."""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users_db (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            api_key TEXT
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS files_metadata (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            owner TEXT NOT NULL,
            upload_date TEXT,
            is_private INTEGER DEFAULT 1
        )
    ''')
    
    # Créer les utilisateurs par défaut SEULEMENT s'ils n'existent pas
    cursor.execute("SELECT COUNT(*) FROM users_db WHERE username = ?", ('admin',))
    if cursor.fetchone()[0] == 0:
        cursor.execute(
            "INSERT INTO users_db (username, password, role, api_key) VALUES (?, ?, ?, ?)",
            ('admin', 'admin', 'admin', 'api_key_secret_123')
        )
    
    cursor.execute("SELECT COUNT(*) FROM users_db WHERE username = ?", ('user1',))
    if cursor.fetchone()[0] == 0:
        cursor.execute(
            "INSERT INTO users_db (username, password, role, api_key) VALUES (?, ?, ?, ?)",
            ('user1', 'password123', 'user', 'api_key_user_456')
        )
    
    conn.commit()
    conn.close()

init_db()

# --- Helper Functions ---
def get_users():
    """Reads the users from the JSON file."""
    if not os.path.exists(USERS_FILE):
        return []
    with open(USERS_FILE, 'r') as f:
        return json.load(f)

def save_users(users):
    """Saves the users to the JSON file."""
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=4)

# --- Routes ---
@app.route('/')
def index():
    if 'username' not in session:
        return redirect('/login')
    # Use send_from_directory to serve the main page
    return send_from_directory('.', 'index.html') 

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # VULNERABILITY 4: SQL Injection in login
        query = f"SELECT * FROM users_db WHERE username = '{username}' AND password = '{password}'"
        
        # Détection SQL Injection
        sql_injection_indicators = ["'", '"', '--', '/*', '*/', 'UNION', 'OR', 'AND', ';']
        if any(indicator in username or indicator in password for indicator in sql_injection_indicators):
            security_logger.log_sql_injection_attempt(
                endpoint='/login',
                payload=f"username={username}, password={password}",
                ip=request.remote_addr,
                user_agent=request.headers.get('User-Agent')
            )
        
        try:
            conn = sqlite3.connect(DATABASE_FILE)
            cursor = conn.cursor()
            # Direct string interpolation - vulnerable to SQL injection!
            cursor.execute(query)
            user = cursor.fetchone()
            conn.close()
            
            if user:
                session['username'] = username
                session['role'] = user[3]  # Get role from database
                security_logger.log_authentication_success(
                    username=username,
                    ip=request.remote_addr,
                    user_agent=request.headers.get('User-Agent')
                )
                return redirect('/')
        except Exception as e:
            security_logger.log_sql_injection_attempt(
                endpoint='/login',
                payload=f"username={username}, password={password}",
                ip=request.remote_addr,
                user_agent=request.headers.get('User-Agent'),
                error=str(e)
            )
        
        return 'Invalid credentials'
    
    return send_from_directory('.', 'login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # VULNERABILITY 5: Weak password hashing and storage
        users = get_users()
        if any(user['username'] == username for user in users):
            return 'User already exists'
        
        users.append({'username': username, 'password': password})  # Stored in plaintext!
        save_users(users)
        
        return redirect('/login')
    
    return send_from_directory('.', 'register.html')

# VULNERABILITY 6: Missing logout endpoint
@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

# VULNERABILITY 7: Session fixation
@app.route('/share/<username>')
def share_content(username):
    # Session not invalidated, user session can be used for anyone
    session['username'] = username
    return 'You are now logged as ' + username

# VULNERABILITY 8: No CSRF protection
@app.route('/transfer', methods=['POST'])
def transfer_files():
    """Transfer files to another user"""
    if 'username' not in session:
        return 'Not authenticated'
    
    recipient = request.form.get('recipient')
    files = request.form.get('files')
    # ... transfer logic ... 
    return f'Files transferred to {recipient}'

# VULNERABILITY 9: Insecure object references
@app.route('/file/<file_id>')
def get_file(file_id):
    """Get a file - no ownership check!"""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT filename, owner FROM files_metadata WHERE id = ?", (file_id,))
    file_info = cursor.fetchone()
    conn.close()
    
    if file_info:
        # Log IDOR attempt if accessing someone else's file
        if 'username' in session and file_info[1] != session['username']:
            security_logger.log_idor_attempt(
                endpoint='/file/<id>',
                resource_id=file_id,
                ip=request.remote_addr
            )
        return f"File: {file_info[0]}"
    return 'File not found'

# VULNERABILITY 10: Command Injection
@app.route('/ping', methods=['GET'])
def ping():
    """Ping a host - Vulnerable to command injection."""
    host = request.args.get('host', 'localhost')
    
    # Détection Command Injection
    if any(char in host for char in [';', '&', '|', '`', '$', '(', ')']):
        security_logger.log_command_injection_attempt(
            command=host,
            ip=request.remote_addr
        )
    
    # DANGEROUS: Direct use of user input in shell command
    try:
        result = subprocess.check_output(f'ping -c 1 {host}', shell=True, stderr=subprocess.STDOUT, timeout=2)
        return f"<pre>{result.decode()}</pre>"
    except Exception as e:
        return f"<pre>Error: {str(e)}</pre>"

# VULNERABILITY 11: Server-Side Request Forgery (SSRF)
@app.route('/fetch', methods=['GET'])
def fetch_url():
    """Fetch content from a URL - Vulnerable to SSRF."""
    url = request.args.get('url', '')
    
    # Détection SSRF - accès aux ressources internes
    if url and any(pattern in url.lower() for pattern in ['localhost', '127.0.0.1', '192.168', '10.0', 'file://', '/debug']):
        security_logger.log_ssrf_attempt(
            url=url,
            ip=request.remote_addr
        )
    
    if url:
        try:
            # No validation of URL - can access internal network!
            response = requests.get(url, timeout=5)
            return f"<h2>Content from {url}:</h2><pre>{response.text[:1000]}</pre>"
        except Exception as e:
            return f"Error fetching URL: {str(e)}"
    return "No URL provided"

# VULNERABILITY 12: Cross-Site Scripting (XSS)
@app.route('/search')
def search():
    """Search files - Vulnerable to Reflected XSS."""
    query = request.args.get('q', '')
    
    # Détection XSS
    xss_patterns = [r'<script', r'javascript:', r'onerror\s*=', r'onload\s*=', r'<iframe', r'<svg', r'<img']
    if any(re.search(pattern, query, re.IGNORECASE) for pattern in xss_patterns):
        security_logger.log_xss_attempt(
            endpoint='/search',
            payload=query,
            ip=request.remote_addr
        )
    
    # DANGEROUS: Directly rendering user input without escaping
    return render_template_string(f"""
    <html>
    <head><title>Search Results</title></head>
    <body>
        <h1>Search Results for: {query}</h1>
        <p>Your search: {query}</p>
        <a href="/">Back to home</a>
    </body>
    </html>
    """)

# VULNERABILITY 13: Information Disclosure - Debug endpoint
@app.route('/debug/users')
def debug_users():
    """Expose all users - No authentication required!"""
    security_logger.log_info_disclosure(
        endpoint='/debug/users',
        info_type='user_list',
        ip=request.remote_addr
    )
    
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, password, role, api_key FROM users_db")
    users = cursor.fetchall()
    conn.close()
    return jsonify(users)

# VULNERABILITY 14: Missing Access Control
@app.route('/admin')
def admin_panel():
    """Admin panel without proper authorization check."""
    if 'username' not in session:
        return redirect('/login')
    
    # Log access to admin panel
    security_logger.log_info_disclosure(
        endpoint='/admin',
        info_type='admin_access',
        ip=request.remote_addr
    )
    
    # No check if user is actually admin!
    return f"""
    <html>
    <body>
        <h1>Admin Panel</h1>
        <p>Welcome {session['username']}!</p>
        <p>You shouldn't be here unless you're an admin...</p>
        <a href="/debug/users">View all users</a>
    </body>
    </html>
    """

# VULNERABILITY 15: Mass Assignment / Privilege Escalation
@app.route('/profile/update', methods=['POST'])
def update_profile():
    """Update user profile - vulnerable to privilege escalation."""
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    username = session['username']
    data = request.get_json()
    
    # Check if attempting to escalate privileges
    if 'role' in data and data['role'] != 'user':
        security_logger.log_privilege_escalation_attempt(
            attempted_role=data['role'],
            username=username,
            ip=request.remote_addr
        )
    
    # DANGEROUS: Allowing update of ANY field including 'role'!
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    
    for key, value in data.items():
        query = f"UPDATE users_db SET {key} = '{value}' WHERE username = '{username}'"
        try:
            cursor.execute(query)  # Also SQL injection!
        except Exception as e:
            pass
    
    conn.commit()
    conn.close()
    return jsonify({'success': True})

# VULNERABILITY 16: Path Traversal
@app.route('/upload', methods=['GET', 'POST'])
def upload_file():
    """Upload a file with path traversal vulnerability"""
    if request.method == 'POST':
        custom_filename = request.form.get('custom_filename', '')
        
        # Check for path traversal
        if '..' in custom_filename or '/' in custom_filename or '\\' in custom_filename:
            security_logger.log_path_traversal_attempt(
                path=custom_filename,
                endpoint='/upload',
                ip=request.remote_addr
            )
        
        # VULNERABLE: No sanitization of filename
        file = request.files.get('file')
        if file:
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], custom_filename or file.filename)
            try:
                file.save(filepath)
                return f"File uploaded to {filepath}"
            except Exception as e:
                return f"Upload failed: {str(e)}"
    
    return '''
    <html>
    <body>
        <h2>Upload a file</h2>
        <form method="POST" enctype="multipart/form-data">
            <input type="file" name="file" required>
            <input type="text" name="custom_filename" placeholder="Custom filename (optional)">
            <button type="submit">Upload</button>
        </form>
    </body>
    </html>
    '''

# Serve other static files like CSS and JS
@app.route('/<path:filename>')
def static_files(filename):
    return send_from_directory('.', filename)

if __name__ == '__main__':
    # VULNERABILITY 16: Running with host='0.0.0.0' and debug=True in production
    app.run(debug=True, host='0.0.0.0', port=8000)
