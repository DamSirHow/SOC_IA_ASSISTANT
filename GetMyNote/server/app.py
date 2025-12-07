import json
import os
import uuid
from datetime import datetime
from flask import Flask, request, redirect, session, jsonify, send_from_directory, render_template, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.urandom(24)

# --- Configuration ---
UPLOAD_FOLDER = 'uploads'
USERS_FILE = 'users.json'
FILES_FILE = 'files.json'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Ensure the upload folder exists
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# --- Helper Functions ---
def get_users():
    """Reads the users from the JSON file."""
    if not os.path.exists(USERS_FILE):
        return []
    try:
        with open(USERS_FILE, 'r') as f:
            return json.load(f)
    except json.JSONDecodeError:
        return []

def save_users(users):
    """Saves the users to the JSON file."""
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=4)

def get_files():
    """Reads the list of uploaded files from JSON."""
    if not os.path.exists(FILES_FILE):
        return []
    try:
        with open(FILES_FILE, 'r') as f:
            return json.load(f)
    except json.JSONDecodeError:
        return []

def save_files(files):
    """Saves the list of uploaded files to JSON."""
    with open(FILES_FILE, 'w') as f:
        json.dump(files, f, indent=4)

def init_admin():
    """Ensures a default admin exists."""
    users = get_users()
    if not any(u.get('role') == 'admin' for u in users):
        admin_user = {
            'username': 'admin',
            'password': generate_password_hash('admin'),
            'role': 'admin',
            'approved': True
        }
        users.append(admin_user)
        save_users(users)
        print("Default admin created: admin/admin")

# Initialize admin on startup
init_admin()

# --- Routes ---
@app.route('/')
def index():
    if 'username' not in session:
        return redirect('/login')
    
    files = get_files()
    # Pass user info and file list to the template
    return render_template('index.html', username=session['username'], role=session.get('role'), files=files)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        users = get_users()
        # Find user
        user = next((u for u in users if u['username'] == username), None)
        
        if user and check_password_hash(user['password'], password):
            # Check approval
            if not user.get('approved', True): # Default True for backward compatibility
                return render_template('login.html', error="Votre compte est en attente de validation par un administrateur.")

            session['username'] = username
            session['role'] = user.get('role', 'student') # Default to student
            return redirect('/')
        else:
            return render_template('login.html', error="Pseudo ou mot de passe incorrect.")
            
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = request.form.get('role', 'student')
        
        if role not in ['student', 'teacher']:
            role = 'student' # Force valid role
        
        if not username or not password:
            return render_template('register.html', error="Tous les champs sont requis.")

        users = get_users()
        if any(u['username'] == username for u in users):
            return render_template('register.html', error="Ce pseudo est déjà pris.")
        
        hashed_password = generate_password_hash(password)
        
        # Logic: Students are auto-approved. Teachers need approval.
        approved = True if role == 'student' else False
        
        new_user = {
            'username': username, 
            'password': hashed_password,
            'role': role,
            'approved': approved
        }
        
        users.append(new_user)
        save_users(users)
        
        msg = "Inscription réussie."
        if not approved:
            msg += " Votre compte professeur est en attente de validation."
            
        return redirect(url_for('login', success=msg))
        
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'username' not in session:
        return jsonify({'success': False, 'message': 'Accès non autorisé.'}), 401
    
    # RBAC Check: Only teachers and admins can upload
    if session.get('role') not in ['teacher', 'admin']:
         return jsonify({'success': False, 'message': 'Permission refusée. Seuls les professeurs peuvent uploader.'}), 403

    if 'file' not in request.files:
        return jsonify({'success': False, 'message': 'Aucun fichier dans la requête.'})

    file = request.files['file']
    if file.filename == '':
        return jsonify({'success': False, 'message': 'Aucun fichier sélectionné.'})

    try:
        if file:
            original_filename = secure_filename(file.filename)
            if not original_filename:
                original_filename = "unnamed_file"

            ext = os.path.splitext(original_filename)[1]
            new_filename = str(uuid.uuid4()) + ext
            
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], new_filename))
            
            # Save metadata
            files = get_files()
            file_data = {
                'uuid_name': new_filename,
                'original_name': original_filename,
                'uploader': session['username'],
                'date': datetime.now().strftime("%d/%m/%Y %H:%M")
            }
            files.append(file_data)
            save_files(files)
            
            file_path = f"download/{new_filename}"
            return jsonify({'success': True, 'filePath': file_path})
    except Exception as e:
        print(f"Error during upload: {e}")
        return jsonify({'success': False, 'message': f"Erreur serveur: {str(e)}"})

@app.route('/download/<filename>')
def uploaded_file(filename):
    # Downloads are open to all logged in users (student, teacher, admin)
    if 'username' not in session:
        return redirect('/login')
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

# --- Admin Routes ---
@app.route('/admin')
def admin_panel():
    if session.get('role') != 'admin':
        return redirect('/')
    
    users = get_users()
    return render_template('admin.html', users=users)

@app.route('/admin/approve/<username>')
def approve_user(username):
    if session.get('role') != 'admin':
        return redirect('/')
        
    users = get_users()
    for u in users:
        if u['username'] == username:
            u['approved'] = True
            break
    save_users(users)
    return redirect('/admin')

@app.route('/admin/delete/<username>')
def delete_user(username):
    if session.get('role') != 'admin':
        return redirect('/')
    
    # Prevent deleting yourself
    if username == session['username']:
        return redirect('/admin')

    users = get_users()
    users = [u for u in users if u['username'] != username]
    save_users(users)
    return redirect('/admin')

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=8000)