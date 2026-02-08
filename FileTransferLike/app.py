import json
import os
import sqlite3
import subprocess
import requests
import pickle
import tempfile
import xml.etree.ElementTree as ET
from flask import Flask, request, redirect, session, jsonify, send_from_directory, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from security_logger import SecurityEventLogger

app = Flask(__name__)
# VULNERABILITY 1: Weak/Predictable Secret Key
app.secret_key = 'super_secret_key_123'  # Should use os.urandom(24) or secure random 

# Initialize Security Logger
security_logger = SecurityEventLogger()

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
        
        # Détection SQLi basique
        if "'" in username or "'" in password or "--" in username or "--" in password:
            security_logger.log_sql_injection_attempt(
                endpoint="/login",
                payload=username,
                ip_address=request.remote_addr,
                user_agent=request.headers.get('User-Agent', '')
            )
        
        # VULNERABILITY 3: SQL Injection - Direct string concatenation
        conn = sqlite3.connect(DATABASE_FILE)
        cursor = conn.cursor()
        query = f"SELECT * FROM users_db WHERE username = '{username}' AND password = '{password}'"
        try:
            cursor.execute(query)
            user = cursor.fetchone()
            conn.close()
            
            if user:
                session['username'] = username
                session['role'] = user[3] if len(user) > 3 else 'user'
                security_logger.log_authentication_success(
                    username=username,
                    ip_address=request.remote_addr,
                    user_agent=request.headers.get('User-Agent', '')
                )
                return redirect('/')
            else:
                security_logger.log_authentication_failure(
                    username=username,
                    ip_address=request.remote_addr,
                    reason="Invalid credentials"
                )
        except Exception as e:
            security_logger.log_sql_injection_attempt(
                endpoint="/login",
                payload=f"username={username}, password={password}",
                ip_address=request.remote_addr,
                user_agent=request.headers.get('User-Agent', ''),
                error=str(e)
            )
            # VULNERABILITY 4: Information Disclosure - Detailed error messages
            return f"<h1>Database Error</h1><pre>{str(e)}</pre><p>Query: {query}</p>"
            
        return redirect('/login?error=Pseudo ou mot de passe incorrect.')
            
    return send_from_directory('.', 'login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if not username or not password:
            return redirect('/register?error=Tous les champs sont requis.')

        # VULNERABILITY 5: Weak password policy (no checks)
        # VULNERABILITY 6: Storing passwords in plaintext in DB
        conn = sqlite3.connect(DATABASE_FILE)
        cursor = conn.cursor()
        try:
            cursor.execute("INSERT INTO users_db (username, password, role) VALUES (?, ?, ?)",
                          (username, password, 'user'))  # Password NOT hashed!
            conn.commit()
            conn.close()
            return redirect('/login?success=Inscription réussie.')
        except sqlite3.IntegrityError:
            conn.close()
            return redirect('/register?error=Ce pseudo est déjà pris.')
        
    return send_from_directory('.', 'register.html')

@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect('/login')

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'username' not in session:
        return jsonify({'success': False, 'message': 'Accès non autorisé.'}), 401

    if 'file' not in request.files:
        return jsonify({'success': False, 'message': 'Aucun fichier dans la requête.'})

    file = request.files['file']
    if file.filename == '':
        return jsonify({'success': False, 'message': 'Aucun fichier sélectionné.'})

    if file:
        # VULNERABILITY 7: Path Traversal - Using user-supplied filename without proper validation
        # secure_filename is bypassed by using request parameter
        if 'custom_filename' in request.form:
            filename = request.form['custom_filename']  # Dangerous!
        else:
            filename = file.filename  # Also dangerous without secure_filename
        
        # VULNERABILITY 8: No file type validation - can upload .php, .exe, .sh, etc.
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        
        # Save metadata
        conn = sqlite3.connect(DATABASE_FILE)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO files_metadata (filename, owner, upload_date, is_private) VALUES (?, ?, datetime('now'), 1)",
                      (filename, session['username']))
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'filePath': file_path})

@app.route('/files', methods=['GET'])
def list_files():
    """Liste les fichiers de l'utilisateur courant avec leurs liens de téléchargement."""
    if 'username' not in session:
        return jsonify({'success': False, 'message': 'Accès non autorisé.'}), 401

    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, filename, upload_date FROM files_metadata WHERE owner = ? ORDER BY upload_date DESC",
        (session['username'],)
    )
    rows = cursor.fetchall()
    conn.close()

    files = []
    for row in rows:
        file_id, filename, upload_date = row
        files.append({
            'id': file_id,
            'filename': filename,
            'upload_date': upload_date,
            'download_url': f"/uploads/{filename}"
        })

    return jsonify({'success': True, 'files': files})

# This route is needed to serve the uploaded files
@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

# VULNERABILITY 9: Insecure Direct Object Reference (IDOR)
@app.route('/file/<file_id>')
def get_file(file_id):
    """Access any file by ID without ownership check."""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(f"SELECT filename FROM files_metadata WHERE id = {file_id}")  # Also SQL injection!
    result = cursor.fetchone()
    conn.close()
    
    if result:
        return send_from_directory(app.config['UPLOAD_FOLDER'], result[0])
    return "File not found", 404

# VULNERABILITY 10: Command Injection
@app.route('/ping', methods=['GET'])
def ping():
    """Ping a host - Vulnerable to command injection."""
    host = request.args.get('host', 'localhost')
    # DANGEROUS: Direct use of user input in shell command
    try:
        result = subprocess.check_output(f'ping -c 3 {host}', shell=True, stderr=subprocess.STDOUT, timeout=10)
        return f"<pre>{result.decode()}</pre>"
    except Exception as e:
        return f"<pre>Error: {str(e)}</pre>"

# VULNERABILITY 11: Server-Side Request Forgery (SSRF)
@app.route('/fetch', methods=['GET'])
def fetch_url():
    """Fetch content from a URL - Vulnerable to SSRF."""
    url = request.args.get('url', '')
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

# VULNERABILITY 15: Mass Assignment
@app.route('/profile/update', methods=['POST'])
def update_profile():
    """Update user profile - vulnerable to privilege escalation."""
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    username = session['username']
    data = request.get_json()
    
    # DANGEROUS: Allowing update of ANY field including 'role'!
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    
    for key, value in data.items():
        query = f"UPDATE users_db SET {key} = '{value}' WHERE username = '{username}'"
        cursor.execute(query)  # Also SQL injection!
    
    conn.commit()
    conn.close()
    return jsonify({'success': True})
    
# Serve other static files like CSS and JS
@app.route('/<path:filename>')
def static_files(filename):
    return send_from_directory('.', filename)

# VULNERABILITY 17: Unsafe Pickle Deserialization
@app.route('/deserialize', methods=['POST'])
def deserialize_data():
    """Deserialize data from user input - Critical RCE vulnerability!"""
    if 'data' not in request.files:
        return jsonify({'error': 'No data provided'}), 400
    
    file = request.files['data']
    try:
        # EXTREMELY DANGEROUS: pickle.loads() with untrusted data = RCE
        data = pickle.loads(file.read())
        return jsonify({'success': True, 'data': str(data)})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# VULNERABILITY 18: XXE (XML External Entity) Injection
@app.route('/parse_xml', methods=['POST'])
def parse_xml():
    """Parse XML from user input - Vulnerable to XXE attacks."""
    if 'xml' not in request.form:
        return jsonify({'error': 'No XML provided'}), 400
    
    xml_data = request.form['xml']
    try:
        # VULNERABLE: No XXE protection
        root = ET.fromstring(xml_data)
        
        # Extracting data without sanitization
        result = ET.tostring(root, encoding='unicode')
        return render_template_string(f"""
        <html><body>
            <h2>Parsed XML:</h2>
            <pre>{result}</pre>
        </body></html>
        """)
    except Exception as e:
        return f"<pre>XML Error: {str(e)}</pre>"

# VULNERABILITY 19: Open Redirect
@app.route('/redirect')
def open_redirect():
    """Redirect to any URL without validation."""
    redirect_to = request.args.get('url', '/')
    # No validation! Can redirect to phishing sites
    return redirect(redirect_to)

# VULNERABILITY 20: Race Condition in File Operations
@app.route('/download/<int:file_id>')
def download_file(file_id):
    """Download file with race condition vulnerability."""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(f"SELECT filename FROM files_metadata WHERE id = {file_id}")
    result = cursor.fetchone()
    conn.close()
    
    if result:
        # RACE CONDITION: File could be deleted between check and access
        filename = result[0]
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        
        # File could be deleted here by another request
        if os.path.exists(file_path):
            return send_from_directory(app.config['UPLOAD_FOLDER'], filename)
    
    return "File not found", 404

# VULNERABILITY 21: Insecure Randomness
@app.route('/generate_token')
def generate_token():
    """Generate token with weak randomness."""
    import random
    import string
    # VULNERABLE: random is not cryptographically secure!
    token = ''.join(random.choice(string.ascii_letters) for _ in range(16))
    return jsonify({'token': token})

# VULNERABILITY 22: Hardcoded Credentials
@app.route('/api/config')
def api_config():
    """Expose configuration with hardcoded secrets."""
    config = {
        'db_user': 'admin',
        'db_password': 'password123',  # Hardcoded password!
        'api_key': 'sk-1234567890abcdef',
        'aws_secret': 'AKIAIOSFODNN7EXAMPLE'
    }
    # No authentication required!
    return jsonify(config)

# VULNERABILITY 23: Unrestricted File Download (Directory Traversal)
@app.route('/download_any')
def download_any_file():
    """Download any file on the system."""
    filepath = request.args.get('path', '')
    
    # No validation - can access /etc/passwd, /etc/shadow, etc.
    if os.path.exists(filepath):
        return send_from_directory('/', filepath)
    
    return "File not found", 404

# VULNERABILITY 24: NoSQL/Query Injection in JSON
@app.route('/filter', methods=['POST'])
def filter_files():
    """Filter files with injection vulnerability."""
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    filter_param = request.get_json()
    username = session['username']
    
    # VULNERABLE: Directly building query with user input
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    
    # If filter_param contains SQL, it will be executed!
    query = f"SELECT * FROM files_metadata WHERE owner = '{username}' AND {filter_param.get('filter', '1=1')}"
    
    try:
        cursor.execute(query)
        results = cursor.fetchall()
        conn.close()
        return jsonify({'success': True, 'files': results})
    except Exception as e:
        return jsonify({'error': str(e)})

# VULNERABILITY 25: Unvalidated Redirects (CRLF Injection)
@app.route('/goto')
def goto():
    """CRLF Injection vulnerability."""
    target = request.args.get('target', '/')
    
    # No validation of newlines - can inject HTTP headers
    response_header = f"Location: {target}"
    
    return f"""
    HTTP/1.1 302 Found
    {response_header}
    Content-Type: text/html
    
    <a href="{target}">Redirecting...</a>
    """

# VULNERABILITY 26: Broken Cryptography - Using hardcoded IV
@app.route('/encrypt', methods=['POST'])
def encrypt_message():
    """Encrypt with hardcoded IV - not actually secure."""
    from Crypto.Cipher import AES
    import base64
    
    message = request.form.get('message', '')
    key = b'0123456789abcdef'  # Hardcoded key
    iv = b'0123456789abcdef'   # Hardcoded IV (VULNERABILITY!)
    
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted = cipher.encrypt(message.ljust(16))
        return jsonify({'encrypted': base64.b64encode(encrypted).decode()})
    except Exception as e:
        return jsonify({'error': str(e)})

# VULNERABILITY 27: Insecure Direct Dependency Access
@app.route('/library/<lib_name>')
def get_library(lib_name):
    """Access internal libraries without validation."""
    # VULNERABLE: Can access any Python module!
    import importlib
    try:
        module = importlib.import_module(lib_name)
        return jsonify({'module': str(module)})
    except Exception as e:
        return jsonify({'error': str(e)})

# VULNERABILITY 28: Broken Business Logic - Integer Overflow
@app.route('/transfer', methods=['POST'])
def transfer_credits():
    """Transfer credits with integer overflow vulnerability."""
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    data = request.get_json()
    amount = int(data.get('amount', 0))
    
    # No check for negative or overflow values!
    # Can transfer negative amounts = gain credits!
    username = session['username']
    
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    # Assuming a users table with credits field
    cursor.execute(f"UPDATE users_db SET credits = credits + {amount} WHERE username = '{username}'")
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': f'Transferred {amount} credits'})

# VULNERABILITY 29: Missing CSRF Protection
@app.route('/delete_account', methods=['POST'])
def delete_account():
    """Delete account without CSRF token validation."""
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    username = session['username']
    
    # NO CSRF TOKEN CHECK!
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(f"DELETE FROM users_db WHERE username = '{username}'")
    conn.commit()
    conn.close()
    
    session.clear()
    return jsonify({'success': True, 'message': 'Account deleted'})

# VULNERABILITY 30: Excessive Data Exposure
@app.route('/api/all_files')
def api_all_files():
    """Expose all files in the system without authentication."""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM files_metadata")  # No WHERE clause!
    files = cursor.fetchall()
    conn.close()
    
    # No authentication, no authorization
    return jsonify({
        'success': True,
        'all_files': files,
        'total': len(files)
    })

# ============================================================
# ADDITIONAL VULNERABILITIES - PHASE 2 EXPANSION
# ============================================================

# VULN 19: Command Injection via subprocess
@app.route('/execute', methods=['POST'])
def execute_command():
    """VULNERABILITY 19: Command Injection - Unsafe subprocess execution"""
    cmd = request.form.get('command', '')
    try:
        result = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, text=True)
        return jsonify({'result': result, 'status': 'success'})
    except Exception as e:
        return jsonify({'error': str(e), 'status': 'failed'}), 400

# VULN 20: Insecure Direct Object Reference (IDOR)
@app.route('/api/user/<int:user_id>/profile')
def get_user_profile(user_id):
    """VULNERABILITY 20: IDOR - No authorization check"""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(f"SELECT username, email, phone FROM users_db WHERE id={user_id}")
    user = cursor.fetchone()
    conn.close()
    if user:
        return jsonify({'username': user[0], 'email': user[1], 'phone': user[2]})
    return jsonify({'error': 'User not found'}), 404

# VULN 21: Arbitrary Database Query Execution
@app.route('/db/query', methods=['POST'])
def execute_db_query():
    """VULNERABILITY 21: Arbitrary SQL Query - No validation"""
    query = request.json.get('query', '')
    try:
        conn = sqlite3.connect(DATABASE_FILE)
        cursor = conn.cursor()
        cursor.execute(query)  # Direct query execution!
        result = cursor.fetchall()
        conn.commit()
        conn.close()
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# VULN 22: Weak Session Management
@app.route('/api/session/hijack')
def hijack_session():
    """VULNERABILITY 22: Weak session tokens - Predictable & enumerable"""
    import random
    weak_token = random.randint(1000, 9999)  # 4-digit token!
    session['hijack_token'] = weak_token
    return jsonify({'token': str(weak_token)})

# VULN 23: Unsafe File Upload with Arbitrary Execution
@app.route('/upload/exec', methods=['POST'])
def upload_executable():
    """VULNERABILITY 23: Upload & Execute - Arbitrary code execution"""
    if 'file' in request.files:
        file = request.files['file']
        filepath = os.path.join(UPLOAD_FOLDER, file.filename)
        file.save(filepath)
        # Execute uploaded file!
        os.system(f'python3 {filepath}')
        return jsonify({'status': 'executed', 'file': filepath})
    return jsonify({'error': 'No file'}), 400

# VULN 24: Sensitive Data Logging with Exposure
@app.route('/api/log/sensitive')
def log_sensitive_data():
    """VULNERABILITY 24: Sensitive Data in Logs"""
    password = request.args.get('password', '')
    api_key = request.args.get('api_key', '')
    # Log without sanitization
    with open('/tmp/app_debug.log', 'a') as f:
        f.write(f"PASSWORD: {password}\n")
        f.write(f"API_KEY: {api_key}\n")
    return send_from_directory('/tmp', 'app_debug.log')

# VULN 25: SSRF - Server-Side Request Forgery
@app.route('/proxy', methods=['GET'])
def proxy_request():
    """VULNERABILITY 25: SSRF - Unsafe URL fetching"""
    url = request.args.get('url', '')
    try:
        response = requests.get(url, timeout=5)
        return jsonify({'content': response.text[:1000], 'status': response.status_code})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# VULN 26: Remote File Inclusion (RFI)
@app.route('/include', methods=['GET'])
def include_file():
    """VULNERABILITY 26: Local/Remote File Inclusion"""
    filename = request.args.get('file', '')
    try:
        with open(filename, 'r') as f:
            return f.read()
    except:
        return "File not found", 404

# VULN 27: Insecure Deserialization - Multiple Formats
@app.route('/deserialize/json', methods=['POST'])
def deserialize_json():
    """VULNERABILITY 27: Unsafe JSON deserialization"""
    data = request.get_json()
    import json
    obj = json.loads(str(data))  # Vulnerable pattern
    return jsonify({'status': 'deserialized'})

# VULN 28: Weak Password Requirements
@app.route('/register/weak', methods=['POST'])
def register_weak():
    """VULNERABILITY 28: No password complexity requirements"""
    username = request.form.get('username', '')
    password = request.form.get('password', '')  # Can be '1'!
    
    hashed = generate_password_hash(password)
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users_db (username, password) VALUES (?, ?)", (username, hashed))
    conn.commit()
    conn.close()
    return jsonify({'status': 'registered'})

# VULN 29: Authentication Bypass via Parameter Manipulation
@app.route('/auth/bypass', methods=['POST'])
def auth_bypass():
    """VULNERABILITY 29: Auth bypass - SQL OR condition"""
    username = request.form.get('username', '')
    # Username like: "admin' --" bypasses password check
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    query = f"SELECT * FROM users_db WHERE username='{username}' LIMIT 1"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    return jsonify({'authenticated': user is not None})

# VULN 30: Unvalidated Redirects (Open Redirect) Extended
@app.route('/redir/open', endpoint='open_redirect_alt')
def open_redirect():
    """VULNERABILITY 30: Open redirect without validation"""
    next_page = request.args.get('next', '/')
    return redirect(next_page)

# VULN 31: Broken Access Control - Privilege Escalation
@app.route('/admin/grant', methods=['POST'])
def grant_admin():
    """VULNERABILITY 31: No authorization - Anyone can grant admin"""
    target_user = request.form.get('user', '')
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(f"UPDATE users_db SET role='admin' WHERE username='{target_user}'")
    conn.commit()
    conn.close()
    return jsonify({'status': 'user_promoted'})

# VULN 32: Timing Attack Vulnerability
@app.route('/timing/check')
def timing_attack():
    """VULNERABILITY 32: Timing-based information disclosure"""
    pin = request.args.get('pin', '')
    secret_pin = '1234'
    import time
    for i, (c1, c2) in enumerate(zip(pin, secret_pin)):
        if c1 != c2:
            time.sleep(0.1 * i)  # Variable delay reveals PIN
            break
    return jsonify({'valid': pin == secret_pin})

# VULN 33: Insecure Cryptographic Storage
@app.route('/crypto/weak', methods=['POST'])
def weak_crypto():
    """VULNERABILITY 33: Weak cipher - DES (deprecated)"""
    from Crypto.Cipher import DES
    key = b'12345678'  # Weak 8-byte key!
    plaintext = request.form.get('text', '')
    cipher = DES.new(key, DES.MODE_ECB)
    # This is deprecated and insecure
    return jsonify({'status': 'encrypted'})

# VULN 34: Information Disclosure via Error Messages
@app.route('/error/verbose')
def verbose_error():
    """VULNERABILITY 34: Detailed error messages"""
    try:
        x = 1 / int(request.args.get('n', '0'))
    except Exception as e:
        import traceback
        return jsonify({'error': traceback.format_exc()}), 500

# VULN 35: Unsafe Use of eval()
@app.route('/calc', methods=['POST'])
def calculator():
    """VULNERABILITY 35: Direct eval() - RCE via math expressions"""
    expression = request.form.get('expr', '')
    try:
        result = eval(expression)  # CRITICAL!
        return jsonify({'result': result})
    except:
        return jsonify({'error': 'Invalid expression'}), 400

# VULN 36: Deserialization with exec()
@app.route('/serialize/exec', methods=['POST'])
def serialize_exec():
    """VULNERABILITY 36: exec() on user input"""
    code = request.form.get('code', '')
    try:
        exec(code)  # Execute arbitrary Python!
        return jsonify({'status': 'executed'})
    except Exception as e:
        return jsonify({'error': str(e)})

# VULN 37: Mass Assignment / Over-posting
@app.route('/profile/update/mass', methods=['POST'])
def mass_assignment():
    """VULNERABILITY 37: Mass assignment - Update any field"""
    user_id = session.get('user_id', 1)
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    # Update all fields from request - can change role!
    for key, value in request.form.items():
        cursor.execute(f"UPDATE users_db SET {key}='{value}' WHERE id={user_id}")
    conn.commit()
    conn.close()
    return jsonify({'status': 'updated'})

# VULN 38: NoSQL Injection (if MongoDB) / Query Injection
@app.route('/search/inject', methods=['GET'])
def search_inject():
    """VULNERABILITY 38: Query injection in search"""
    search_term = request.args.get('q', '')
    query = f"SELECT * FROM files_metadata WHERE filename LIKE '%{search_term}%'"
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(query)  # Unparameterized
    results = cursor.fetchall()
    conn.close()
    return jsonify({'results': results})

# VULN 39: Unencrypted Sensitive Data Transmission
@app.route('/api/auth/insecure', methods=['POST'])
def insecure_auth():
    """VULNERABILITY 39: Auth over plaintext (no HTTPS enforcement)"""
    username = request.form.get('username', '')
    password = request.form.get('password', '')
    # No HTTPS check - sent in plaintext!
    return jsonify({'auth': 'success', 'token': 'plaintext_token_123'})

# VULN 40: Client-Side Security Bypass
@app.route('/validate/client')
def client_validation():
    """VULNERABILITY 40: Relying only on client-side validation"""
    # Server accepts anything without validation
    user_input = request.args.get('data', '')
    return jsonify({'validated': True, 'data': user_input})

# VULN 41: Missing Access Control Lists (ACL)
@app.route('/api/admin/settings', methods=['GET', 'POST'])
def admin_settings():
    """VULNERABILITY 41: Admin endpoint with no auth"""
    if request.method == 'POST':
        setting_key = request.form.get('key', '')
        setting_value = request.form.get('value', '')
        # Store setting without any auth check
        return jsonify({'status': 'setting_updated'})
    return jsonify({'admin_panel': 'Your settings here'})

# VULN 42: Path Traversal in Download Extended
@app.route('/file/download/any', methods=['GET'])
def download_any_file_extended():
    """VULNERABILITY 42: Unrestricted file download"""
    filepath = request.args.get('path', '')
    if os.path.exists(filepath):
        return send_file(filepath)
    return jsonify({'error': 'Not found'}), 404

# VULN 43: Weak Encryption Mode
@app.route('/cipher/mode', methods=['POST'])
def weak_cipher_mode():
    """VULNERABILITY 43: ECB mode - patterns leak"""
    plaintext = request.form.get('text', '')
    from Crypto.Cipher import AES
    key = b'0123456789abcdef'
    cipher = AES.new(key, AES.MODE_ECB)  # ECB is insecure!
    return jsonify({'status': 'encrypted'})

# VULN 44: Insufficient Logging & Monitoring
@app.route('/action/unlogged', methods=['POST'])
def unlogged_action():
    """VULNERABILITY 44: Critical action without logging"""
    action = request.form.get('action', '')
    # No logging of who did what
    return jsonify({'action_performed': action})

# VULN 45: Insecure Direct Object References - Files
@app.route('/file/<file_id>/content')
def get_file_content(file_id):
    """VULNERABILITY 45: Direct object reference - No ownership check"""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(f"SELECT content FROM files_metadata WHERE id={file_id}")
    result = cursor.fetchone()
    conn.close()
    return jsonify({'content': result[0] if result else None})

# VULN 46: Using String Concatenation for JSON
@app.route('/api/json/concat')
def json_concat():
    """VULNERABILITY 46: Building JSON with string concat"""
    user_input = request.args.get('name', '')
    # JSON injection possible
    json_str = '{"user": "' + user_input + '", "role": "user"}'
    return json_str

# VULN 47: Unsafe URL Parameter Handling
@app.route('/navigate/param')
def navigate():
    """VULNERABILITY 47: URL parameter without encoding"""
    redirect_url = request.args.get('goto', '/')
    # No URL validation
    return redirect(redirect_url)

# VULN 48: Missing Content Security Policy (CSP)
@app.route('/page/no-csp')
def no_csp():
    """VULNERABILITY 48: No Content Security Policy"""
    return render_template_string('''
        <h1>{{ title }}</h1>
        <script>
            var userInput = "{{ user_input }}";
        </script>
    ''', title='Test', user_input=request.args.get('input', ''))

# VULN 49: Race Condition in Concurrent Operations
@app.route('/credit/add', methods=['POST'])
def add_credit():
    """VULNERABILITY 49: Race condition in credit update"""
    user_id = session.get('user_id', 1)
    amount = float(request.form.get('amount', 0))
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute(f"SELECT credit FROM users_db WHERE id={user_id}")
    current = cursor.fetchone()[0]
    # Race condition window here
    import time; time.sleep(0.1)
    cursor.execute(f"UPDATE users_db SET credit={current + amount} WHERE id={user_id}")
    conn.commit()
    conn.close()
    return jsonify({'new_credit': current + amount})

# VULN 50: Null Byte Injection
@app.route('/file/read', methods=['GET'])
def read_file_null():
    """VULNERABILITY 50: Null byte injection in filename"""
    filename = request.args.get('name', '')
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    # Null byte: 'config.txt\x00.txt' bypasses extension check
    with open(filepath, 'r') as f:
        return f.read()

# VULN 51: Use of Deprecated Functions
@app.route('/crypto/md5')
def weak_hash():
    """VULNERABILITY 51: MD5 for password hashing"""
    import hashlib
    password = request.args.get('pass', '')
    hash_result = hashlib.md5(password.encode()).hexdigest()  # Deprecated!
    return jsonify({'hash': hash_result})

# VULNERABILITY 52: Missing HTTPS Enforcement
@app.route('/api/sensitive')
def missing_https():
    """VULNERABILITY 52: No HTTPS enforcement"""
    # Will accept both HTTP and HTTPS
    secret_data = "confidential"
    return jsonify({'data': secret_data})

# VULNERABILITY 53: Unsafe Reflection
@app.route('/reflect/call', methods=['POST'])
def unsafe_reflection():
    """VULNERABILITY 53: Dynamic method invocation"""
    method_name = request.form.get('method', '')
    obj = __import__('os')
    try:
        method = getattr(obj, method_name)
        result = method()
        return jsonify({'result': str(result)})
    except:
        return jsonify({'error': 'Method not found'})

# VULNERABILITY 54: Integer Underflow/Overflow Extended
@app.route('/calc/math', methods=['POST'])
def math_vuln():
    """VULNERABILITY 54: Unchecked integer arithmetic"""
    a = int(request.form.get('a', 0))
    b = int(request.form.get('b', 0))
    result = a - b  # Can go negative without check
    return jsonify({'result': result})

# VULNERABILITY 55: Session Fixation
@app.route('/session/fixed')
def fixed_session():
    """VULNERABILITY 55: Session fixation - No regeneration"""
    user_id = request.args.get('uid', '')
    session['user_id'] = user_id  # Don't regenerate!
    return jsonify({'session_set': True})

if __name__ == '__main__':
    # VULNERABILITY 16: Running with host='0.0.0.0' and debug=True in production
    app.run(debug=True, host='0.0.0.0', port=8000)
