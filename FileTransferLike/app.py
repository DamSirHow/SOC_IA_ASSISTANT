import json
import os
from flask import Flask, request, redirect, session, jsonify, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
# It's important to set a secret key for session management
app.secret_key = os.urandom(24) 

# --- Configuration ---
UPLOAD_FOLDER = 'uploads'
USERS_FILE = 'users.json'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Ensure the upload folder exists
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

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
        
        users = get_users()
        user = next((u for u in users if u['username'] == username), None)
        
        if user and check_password_hash(user['password'], password):
            session['username'] = username
            return redirect('/')
        else:
            return redirect('/login?error=Pseudo ou mot de passe incorrect.')
            
    return send_from_directory('.', 'login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if not username or not password:
            return redirect('/register?error=Tous les champs sont requis.')

        users = get_users()
        if any(u['username'] == username for u in users):
            return redirect('/register?error=Ce pseudo est déjà pris.')
        
        hashed_password = generate_password_hash(password)
        users.append({'username': username, 'password': hashed_password})
        save_users(users)
        
        return redirect('/login?success=Inscription réussie.')
        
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
        # Use secure_filename to prevent security issues
        filename = secure_filename(file.filename)
        # For simplicity, we just save it. A real app should ensure unique names.
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        
        # The JS expects a path relative to the root
        file_path = os.path.join(UPLOAD_FOLDER, filename)
        
        return jsonify({'success': True, 'filePath': file_path})

# This route is needed to serve the uploaded files
@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)
    
# Serve other static files like CSS and JS
@app.route('/<path:filename>')
def static_files(filename):
    return send_from_directory('.', filename)

if __name__ == '__main__':
    # Using port 8000 as before
    app.run(debug=True, port=8000)
