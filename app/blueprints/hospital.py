# pyrefly: ignore [missing-import]
from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.utils import login_required
from app.db import DBConnection
from datetime import date

hospital_bp = Blueprint('hospital', __name__)

@hospital_bp.route('/dashboard')
@login_required(role='hospital')
def dashboard():
    db = DBConnection()
    hospital_id = session.get('entity_id')
    
    # Get requests from police to this hospital that are pending
    police_requests = db.execute_query("""
        SELECT fr.forensic_report_request_id, c.fir_no, c.crime_id, ps.station_name, fr.status
        FROM forensic_report_request fr
        JOIN crime c ON fr.crime_id = c.crime_id
        JOIN police_station ps ON fr.station_id = ps.station_id
        WHERE fr.hospital_id = %s AND fr.status = 'pending'
    """, (hospital_id,), fetchall=True) or []
    
    # Get completed reports by labs under this hospital that are pending doctor allocation
    # Since lab belongs to hospital, we check lab_id in hospital
    unallocated_reports = db.execute_query("""
        SELECT r.report_id, c.fir_no, l.name as lab_name, r.file_name, r.status
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        JOIN lab l ON r.lab_id = l.lab_id
        WHERE l.hospital_id = %s AND r.status = 'pending'
        AND r.report_id NOT IN (SELECT report_id FROM allocated_report)
    """, (hospital_id,), fetchall=True) or []
    
    return render_template('hospital/dashboard.html', police_requests=police_requests, unallocated_reports=unallocated_reports)

@hospital_bp.route('/allocate_lab/<int:request_id>/<int:crime_id>', methods=['GET', 'POST'])
@login_required(role='hospital')
def allocate_lab(request_id, crime_id):
    db = DBConnection()
    hospital_id = session.get('entity_id')
    
    if request.method == 'POST':
        lab_id = request.form.get('lab_id')
        
        # Insert into hosplaballocation
        db.execute_query("""
            INSERT INTO hosplaballocation (case_id, lab_id, status)
            VALUES (%s, %s, 'allocated')
        """, (crime_id, lab_id), commit=True)
        
        # Update forensic_report_request status
        db.execute_query("""
            UPDATE forensic_report_request SET status = 'allocated'
            WHERE forensic_report_request_id = %s
        """, (request_id,), commit=True)
        
        flash('Case allocated to lab successfully.', 'success')
        return redirect(url_for('hospital.dashboard'))
        
    labs = db.execute_query("SELECT * FROM lab WHERE hospital_id = %s", (hospital_id,), fetchall=True) or []
    crime = db.execute_query("SELECT fir_no FROM crime WHERE crime_id = %s", (crime_id,), fetchone=True)
    
    return render_template('hospital/allocate_lab.html', request_id=request_id, crime=crime, labs=labs)

@hospital_bp.route('/allocate_doctor/<int:report_id>', methods=['GET', 'POST'])
@login_required(role='hospital')
def allocate_doctor(report_id):
    db = DBConnection()
    hospital_id = session.get('entity_id')
    
    if request.method == 'POST':
        doctor_id = request.form.get('doctor_id')
        today = date.today().strftime('%Y-%m-%d')
        
        db.execute_query("""
            INSERT INTO allocated_report (doctor_id, report_id, allocated_date, status)
            VALUES (%s, %s, %s, 'pending')
        """, (doctor_id, report_id, today), commit=True)
        
        flash('Report allocated to doctor successfully.', 'success')
        return redirect(url_for('hospital.dashboard'))
        
    doctors = db.execute_query("SELECT * FROM doctor WHERE hospital_id = %s", (hospital_id,), fetchall=True) or []
    report = db.execute_query("""
        SELECT r.report_id, c.fir_no 
        FROM report r JOIN crime c ON r.crime_id = c.crime_id 
        WHERE r.report_id = %s
    """, (report_id,), fetchone=True)
    
    return render_template('hospital/allocate_doctor.html', report=report, doctors=doctors)

@hospital_bp.route('/manage_staff')
@login_required(role='hospital')
def manage_staff():
    db = DBConnection()
    hospital_id = session.get('entity_id')
    doctors = db.execute_query("SELECT * FROM doctor WHERE hospital_id = %s", (hospital_id,), fetchall=True) or []
    labs = db.execute_query("SELECT * FROM lab WHERE hospital_id = %s", (hospital_id,), fetchall=True) or []
    return render_template('hospital/manage_staff.html', doctors=doctors, labs=labs)

@hospital_bp.route('/add_doctor', methods=['POST'])
@login_required(role='hospital')
def add_doctor():
    db = DBConnection()
    hospital_id = session.get('entity_id')
    name = request.form.get('name')
    specialization = request.form.get('specialization')
    phone_no = request.form.get('phone_no')
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    
    existing = db.execute_query("SELECT login_id FROM login WHERE user_name=%s", (username,), fetchone=True)
    if existing:
        flash('Username already exists.', 'danger')
        return redirect(url_for('hospital.manage_staff'))
    
    generate_password_hash = None
    hashed_pw = generate_password_hash(password)
    login_id = db.execute_query(
        "INSERT INTO login (user_name, password, type, status) VALUES (%s, %s, 'doctor', 'approved')",
        (username, hashed_pw), commit=True
    )
    db.execute_query(
        "INSERT INTO doctor (name, specialization, phone_no, hospital_id, login_id) VALUES (%s, %s, %s, %s, %s)",
        (name, specialization, phone_no, hospital_id, login_id), commit=True
    )
    flash(f'Doctor "{name}" registered successfully.', 'success')
    return redirect(url_for('hospital.manage_staff'))

@hospital_bp.route('/add_lab', methods=['POST'])
@login_required(role='hospital')
def add_lab():
    db = DBConnection()
    hospital_id = session.get('entity_id')
    name = request.form.get('name')
    place = request.form.get('place')
    phone_no = request.form.get('phone_no')
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    
    existing = db.execute_query("SELECT login_id FROM login WHERE user_name=%s", (username,), fetchone=True)
    if existing:
        flash('Username already exists.', 'danger')
        return redirect(url_for('hospital.manage_staff'))
    
    generate_password_hash = None
    hashed_pw = generate_password_hash(password)
    login_id = db.execute_query(
        "INSERT INTO login (user_name, password, type, status) VALUES (%s, %s, 'lab', 'approved')",
        (username, hashed_pw), commit=True
    )
    db.execute_query(
        "INSERT INTO lab (name, place, phone_no, hospital_id, login_id) VALUES (%s, %s, %s, %s, %s)",
        (name, place, phone_no, hospital_id, login_id), commit=True
    )
    flash(f'Lab "{name}" registered successfully.', 'success')
    return redirect(url_for('hospital.manage_staff'))
