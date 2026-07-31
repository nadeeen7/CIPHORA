import os
import uuid
from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from werkzeug.utils import secure_filename
from app.utils import login_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
from app.config import Config

lab_bp = Blueprint('lab', __name__)

ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@lab_bp.route('/dashboard')
@login_required(role='lab')
def dashboard():
    db = DBConnection()
    lab_id = session.get('entity_id')
    
    # Cases allocated to this lab
    allocated_cases = db.execute_query("""
        SELECT h.id as allocation_id, c.crime_id, c.fir_no, c.crime_type
        FROM hosplaballocation h
        JOIN crime c ON h.case_id = c.crime_id
        WHERE h.lab_id = %s AND h.status = 'allocated'
    """, (lab_id,), fetchall=True) or []
    
    # Reports uploaded by this lab
    reports = db.execute_query("""
        SELECT r.report_id, c.fir_no, r.file_name, r.status
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE r.lab_id = %s
    """, (lab_id,), fetchall=True) or []
    
    return render_template('lab/dashboard.html', allocated_cases=allocated_cases, reports=reports)

@lab_bp.route('/upload_report/<int:allocation_id>/<int:crime_id>', methods=['GET', 'POST'])
@login_required(role='lab')
def upload_report(allocation_id, crime_id):
    db = DBConnection()
    lab_id = session.get('entity_id')
    
    crime = db.execute_query("SELECT * FROM crime WHERE crime_id = %s", (crime_id,), fetchone=True)
    
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file part', 'danger')
            return redirect(request.url)
            
        file = request.files['file']
        if file.filename == '':
            flash('No selected file', 'danger')
            return redirect(request.url)
            
        if file and allowed_file(file.filename):
            original_filename = secure_filename(file.filename)
            unique_filename = f"{uuid.uuid4().hex}_{original_filename}"
            upload_path = os.path.join(Config.UPLOAD_FOLDER, 'report', unique_filename)
            
            # Ensure dir exists
            os.makedirs(os.path.dirname(upload_path), exist_ok=True)
            file.save(upload_path)
            
            # 1. Write to MySQL DB
            report_id = db.execute_query("""
                INSERT INTO report (crime_id, lab_id, file_name, status)
                VALUES (%s, %s, %s, 'pending')
            """, (crime_id, lab_id, unique_filename), commit=True)
            
            # Update allocation status
            db.execute_query("UPDATE hosplaballocation SET status = 'completed' WHERE id = %s", (allocation_id,), commit=True)
            
            # 2. Write to Blockchain
            bc = BlockchainHelper()
            if bc.is_connected():
                date_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                # Using strings for blockchain
                bc.add_report(
                    fileid=str(report_id),
                    lid=str(session.get('login_id')),
                    date=date_str,
                    description=crime['description'],
                    refid=str(crime['fir_no']),
                    status='pending',
                    filename=unique_filename
                )
                flash('Report uploaded successfully and recorded on Blockchain.', 'success')
            else:
                flash('Report uploaded to DB successfully. Blockchain connection failed.', 'warning')
                
            return redirect(url_for('lab.dashboard'))
            
    return render_template('lab/upload_report.html', crime=crime, allocation_id=allocation_id)
