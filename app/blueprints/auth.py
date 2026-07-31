from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from werkzeug.security import check_password_hash
from app.db import DBConnection

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/', methods=['GET'])
def index():
    if 'login_id' in session:
        return redirect(url_for(f"{session['role']}.dashboard"))
    return redirect(url_for('auth.login'))

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        
        db = DBConnection()
        query = "SELECT * FROM login WHERE user_name = %s"
        user = db.execute_query(query, (username,), fetchone=True)
        
        if user and check_password_hash(user['password'], password):
            if user['status'] == 'pending':
                flash('Your account is pending admin approval.', 'warning')
                return redirect(url_for('auth.login'))
            elif user['status'] == 'rejected':
                flash('Your account registration was rejected.', 'danger')
                return redirect(url_for('auth.login'))
                
            session['login_id'] = user['login_id']
            session['username'] = user['user_name']
            session['role'] = user['type']
            
            # Find specific ID based on role
            if user['type'] == 'police':
                station = db.execute_query("SELECT station_id FROM police_station WHERE login_id=%s", (user['login_id'],), fetchone=True)
                if station: session['entity_id'] = station['station_id']
            elif user['type'] == 'hospital':
                hospital = db.execute_query("SELECT hospital_id FROM hospital WHERE login_id=%s", (user['login_id'],), fetchone=True)
                if hospital: session['entity_id'] = hospital['hospital_id']
            elif user['type'] == 'doctor':
                doctor = db.execute_query("SELECT doctor_id FROM doctor WHERE login_id=%s", (user['login_id'],), fetchone=True)
                if doctor: session['entity_id'] = doctor['doctor_id']
            elif user['type'] == 'lab':
                lab = db.execute_query("SELECT lab_id FROM lab WHERE login_id=%s", (user['login_id'],), fetchone=True)
                if lab: session['entity_id'] = lab['lab_id']
            
            flash('Logged in successfully.', 'success')
            return redirect(url_for(f"{user['type']}.dashboard"))
        else:
            flash('Invalid username or password.', 'danger')
            
    return render_template('auth/login.html')

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        role = request.form.get('role')
        name = request.form.get('name')
        place = request.form.get('place')
        district = request.form.get('district')
        state = request.form.get('state')
        pin = request.form.get('pin')
        phone_no = request.form.get('phone_no')
        email_id = request.form.get('email_id')
        
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        
        from werkzeug.security import generate_password_hash
        hashed_pw = generate_password_hash(password)
        
        db = DBConnection()
        
        # Check if username exists
        existing = db.execute_query("SELECT login_id FROM login WHERE user_name = %s", (username,), fetchone=True)
        if existing:
            flash('Username already exists. Please choose another.', 'danger')
            return redirect(url_for('auth.register'))
            
        # 1. Create login entry as pending
        login_id = db.execute_query(
            "INSERT INTO login (user_name, password, type, status) VALUES (%s, %s, %s, 'pending')",
            (username, hashed_pw, role), commit=True
        )
        
        # 2. Create institution entry
        if role == 'police':
            db.execute_query("""
                INSERT INTO police_station (station_name, place, post, pin, district, state, phone_no, email_id, login_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (name, place, place, pin, district, state, phone_no, email_id, login_id), commit=True)
        elif role == 'hospital':
            db.execute_query("""
                INSERT INTO hospital (name, place, post, pin, district, state, phone_no, email_id, login_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (name, place, place, pin, district, state, phone_no, email_id, login_id), commit=True)
            
        flash('Registration successful! Please wait for Admin approval.', 'success')
        return redirect(url_for('auth.login'))
        
    return render_template('auth/register.html')

@auth_bp.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('auth.login'))
