import os
import requests  # To call C++ backend
import re
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# --- Configuration ---

UPLOAD_FOLDER = '../uploads'  # Save uploads in the root /uploads/ folder
ALLOWED_EXTENSIONS = {
    'txt', 'pdf', 'doc', 'docx', 'zip', 'rar',  # Docs
    'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', # Images
    'mp4', 'avi', 'mov', 'mkv', 'webm',         # Videos
    'mp3', 'wav', 'ogg', 'm4a', 'aac'          # Audio
}
MAX_CONTENT_LENGTH = 25 * 1024 * 1024  # 25 MB max file size

# C++ Backend API URL
API_URL = "http://localhost:8081"

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH
app.config['SECRET_KEY'] = 'a_very_secret_key_change_this' # Change this to a random string

# --- Helper Functions ---

def allowed_file(filename):
    """Check if the file extension is allowed"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# --- Student Routes ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Handle student registration by calling C++ API"""
    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        password = request.form['password']

        if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
            flash('Invalid email address.', 'danger')
            return redirect(url_for('register'))

        # Hash the password IN PYTHON
        password_hash = generate_password_hash(password, method='pbkdf2:sha256')

        api_data = {
            "name": name,
            "email": email,
            "password_hash": password_hash
        }

        try:
            response = requests.post(f"{API_URL}/api/register", json=api_data)
            
            if response.status_code == 201:
                flash('Registration successful! Please log in.', 'success')
                return redirect(url_for('login'))
            else:
                error = response.json().get("error", "Unknown error")
                flash(error, 'danger')
                return redirect(url_for('register'))

        except requests.exceptions.ConnectionError:
            flash('Backend server is not running.', 'danger')
            return redirect(url_for('register'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Handle both Student and Admin login by calling C++ API"""
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        role = request.form.get('role', 'student')

        api_data = {"email": email, "role": role}

        try:
            # Ask C++ backend for the user's data
            response = requests.post(f"{API_URL}/api/login", json=api_data)
            
            if response.status_code == 200:
                user_data = response.json()
                
                # --- NEW LOGIN CHECK ---
                # Check the password
                password_is_correct = False
                if role == 'admin':
                    # Admin password check (plain text)
                    password_is_correct = (user_data['password_hash'] == password)
                else:
                    # Student password check (hashed)
                    password_is_correct = check_password_hash(user_data['password_hash'], password)
                
                if password_is_correct:
                    # Password is correct! Start session.
                    session['logged_in'] = True
                    session['role'] = role
                    session['email'] = user_data['email']
                    session['name'] = user_data['name']
                    session['user_id'] = user_data['id'] 
                    
                    if role == 'admin':
                        return redirect(url_for('admin_dashboard'))
                    else:
                        return redirect(url_for('student_dashboard'))
                else:
                    # Wrong password
                    flash('Invalid credentials.', 'danger')
            else:
                # User not found (404) or other error
                flash('Invalid credentials.', 'danger')
                
        except requests.exceptions.ConnectionError:
            flash('Backend server is not running.', 'danger')
            
        return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/logout')
def logout():
    """Clear the session and log the user out"""
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/')
def student_dashboard():
    """Show the student their complaints"""
    if 'logged_in' not in session or session['role'] != 'student':
        return redirect(url_for('login'))

    try:
        # Call the C++ API to get complaints for this student
        params = {'email': session['email']}
        response = requests.get(f"{API_URL}/api/complaints", params=params)
        
        complaints = []
        if response.status_code == 200:
            complaints = response.json()
        else:
            flash('Could not fetch complaints from backend.', 'danger')
            
    except requests.exceptions.ConnectionError:
        flash('Backend server is not running.', 'danger')
        complaints = []

    return render_template('student_complaints.html', complaints=complaints)

@app.route('/add_complaint', methods=['POST'])
def add_complaint():
    """Handle new complaint submission"""
    if 'logged_in' not in session or session['role'] != 'student':
        return redirect(url_for('login'))

    if request.method == 'POST':
        title = request.form['title']
        description = request.form['description']
        category = request.form['category']
        file = request.files.get('proof')

        proof_path = ""
        if file and file.filename != '' and allowed_file(file.filename):
            # Sanitize filename and add timestamp
            filename = secure_filename(file.filename)
            timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
            filename = f"{timestamp}_{filename}"
            
            # Save the file
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(file_path)
            
            # Store relative path for the database
            proof_path = f"uploads/{filename}"
        elif file and file.filename != '':
            flash('File type not allowed.', 'warning')

        # Prepare data for C++ API
        complaint_data = {
            "email": session['email'], # C++ uses this to find the student_id
            "title": title,
            "description": description,
            "category": category,
            "proof_path": proof_path
        }

        try:
            # Send data to C++ backend
            response = requests.post(f"{API_URL}/api/complaints", json=complaint_data)
            
            if response.status_code == 201:
                flash('Complaint filed successfully!', 'success')
            else:
                error_msg = response.json().get("error", "Unknown backend error")
                flash(f'Error filing complaint: {error_msg}', 'danger')
        
        except requests.exceptions.ConnectionError:
            flash('Backend server is not running. Could not file complaint.', 'danger')
        
        return redirect(url_for('student_dashboard'))

    # 'GET' requests are handled by student_dashboard
    return redirect(url_for('student_dashboard'))


@app.route('/delete_complaint/<int:complaint_id>')
def delete_complaint(complaint_id):
    """Allow student to delete their own pending complaint"""
    if 'logged_in' not in session or session['role'] != 'student':
        return redirect(url_for('login'))

    try:
        # We must pass the student's email as a query param for security
        params = {'email': session['email']}
        response = requests.delete(f"{API_URL}/api/complaints/{complaint_id}", params=params)

        if response.status_code == 200:
            flash('Complaint deleted successfully.', 'success')
        else:
            flash(f'Error: {response.json().get("error")}', 'danger')
    
    except requests.exceptions.ConnectionError:
        flash('Backend server is not running.', 'danger')

    return redirect(url_for('student_dashboard'))


@app.route('/profile', methods=['GET', 'POST'])
def profile():
    """Allow student to view and update their profile by calling C++ API"""
    if 'logged_in' not in session or session['role'] != 'student':
        return redirect(url_for('login'))

    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        password = request.form.get('password') # Optional

        api_data = {
            "user_id": session['user_id'],
            "name": name,
            "email": email
        }

        if password:
            # Hash new password IN PYTHON
            api_data["password_hash"] = generate_password_hash(password, method='pbkdf2:sha256')

        try:
            response = requests.put(f"{API_URL}/api/profile", json=api_data)
            
            if response.status_code == 200:
                # Update session data
                session['name'] = name
                session['email'] = email
                flash('Profile updated successfully!', 'success')
            else:
                error = response.json().get("error", "Unknown error")
                flash(error, 'danger')
            
        except requests.exceptions.ConnectionError:
            flash('Backend server is not running.', 'danger')

        return redirect(url_for('profile'))

    # GET request: Show profile data from the session
    # We pass a dict to the template, not a database row
    student_data = {
        "name": session['name'],
        "email": session['email']
    }
    return render_template('student_profile.html', student=student_data)


# --- Admin Routes ---

@app.route('/admin')
def admin_dashboard():
    """Show admin dashboard with all complaints and analytics"""
    if 'logged_in' not in session or session['role'] != 'admin':
        return redirect(url_for('login'))

    # Get filters from URL (e.g., /admin?status=Pending)
    filters = {
        'status': request.args.get('status', ''),
        'category': request.args.get('category', ''),
        'search': request.args.get('search', '')  # <-- NEW: Get search query
    }

    complaints = []
    analytics = {}
    try:
        # 1. Get all complaints (pass all filters to C++)
        response_complaints = requests.get(f"{API_URL}/api/complaints", params=filters)
        if response_complaints.status_code == 200:
            complaints = response_complaints.json()
        else:
            flash('Could not fetch complaints list.', 'danger')

        # 2. Get analytics data
        response_analytics = requests.get(f"{API_URL}/api/analytics")
        if response_analytics.status_code == 200:
            analytics = response_analytics.json()
        else:
            flash('Could not fetch analytics.', 'danger')
            
    except requests.exceptions.ConnectionError:
        flash('Backend server is not running.', 'danger')

    return render_template(
        'admin_dashboard.html', 
        complaints=complaints, 
        analytics=analytics,
        filters=filters # Pass filters back to pre-select dropdowns
    )


@app.route('/update_complaint/<int:complaint_id>', methods=['POST'])
def update_complaint(complaint_id):
    """Handle admin updating status and remarks"""
    if 'logged_in' not in session or session['role'] != 'admin':
        return redirect(url_for('login'))

    status = request.form['status']
    remark = request.form['admin_remark']
    
    update_data = {
        "status": status,
        "admin_remark": remark
    }
    
    try:
        response = requests.put(f"{API_URL}/api/complaints/{complaint_id}", json=update_data)
        if response.status_code == 200:
            flash('Complaint updated.', 'success')
        else:
            flash('Error updating complaint.', 'danger')
            
    except requests.exceptions.ConnectionError:
        flash('Backend server is not running.', 'danger')

    # --- NEW: Redirect back to the same filter/search view ---
    # This preserves the admin's filters after an update
    redirect_url = url_for('admin_dashboard', 
                           status=request.args.get('status', ''),
                           category=request.args.get('category', ''),
                           search=request.args.get('search', ''))
    return redirect(redirect_url)

# --- File Serving Route ---

@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    """Serve uploaded files from the /uploads/ directory"""
    # This route is used to securely send the file to the user
    # Note: We use '../uploads' as the directory
    return send_from_directory(
        directory=os.path.join(app.root_path, app.config['UPLOAD_FOLDER']), 
        path=filename
    )


# --- Main ---

if __name__ == '__main__':
    # Create upload folder if it doesn't exist
    if not os.path.exists(UPLOAD_FOLDER):
        os.makedirs(UPLOAD_FOLDER)
    
    print("Flask Frontend server starting on http://localhost:5001")
    app.run(host='localhost', port=5001, debug=True)