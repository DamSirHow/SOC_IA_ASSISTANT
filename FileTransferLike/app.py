import json
import os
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

if __name__ == '__main__':
    # VULNERABILITY 16: Running with host='0.0.0.0' and debug=True in production
    app.run(debug=True, host='0.0.0.0', port=8000)
