from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.utils import login_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
from datetime import datetime

doctor_bp = Blueprint('doctor', __name__)

@doctor_bp.route('/dashboard')
@login_required(role='doctor')
def dashboard():
    db = DBConnection()
    doctor_id = session.get('entity_id')
    
    # Reports allocated to this doctor for verification
    allocated = db.execute_query("""
        SELECT a.allocated_report_id, a.report_id, c.fir_no, r.file_name, a.status, r.status as report_status
        FROM allocated_report a
        JOIN report r ON a.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE a.doctor_id = %s
        ORDER BY a.allocated_date DESC
    """, (doctor_id,), fetchall=True) or []
    
    return render_template('doctor/dashboard.html', allocated=allocated)

@doctor_bp.route('/verify/<int:allocated_id>/<int:report_id>', methods=['GET', 'POST'])
@login_required(role='doctor')
def verify(allocated_id, report_id):
    db = DBConnection()
    
    report = db.execute_query("""
        SELECT r.file_name, c.fir_no, c.description, c.crime_id
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE r.report_id = %s
    """, (report_id,), fetchone=True)
    
    if request.method == 'POST':
        action = request.form.get('action') # 'verified' or 'rejected'
        
        # 1. Update allocated_report
        db.execute_query("UPDATE allocated_report SET status = %s WHERE allocated_report_id = %s", (action, allocated_id), commit=True)
        
        # 2. Update report status
        db.execute_query("UPDATE report SET status = %s WHERE report_id = %s", (action, report_id), commit=True)
        
        # 3. Add to reports_verified
        db.execute_query("INSERT INTO reports_verified (allocate_report_id, status) VALUES (%s, %s)", (allocated_id, action), commit=True)
        
        # 4. Write verification to Blockchain
        bc = BlockchainHelper()
        if bc.is_connected():
            date_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            bc.add_report(
                fileid=str(report_id),
                lid=str(session.get('login_id')),
                date=date_str,
                description=f"Doctor Verification: {action}",
                refid=str(report['fir_no']),
                status=action,
                filename=report['file_name']
            )
            flash(f'Report {action} successfully and secured on Blockchain.', 'success')
        else:
            flash(f'Report {action} in DB, but Blockchain connection failed.', 'warning')
            
        return redirect(url_for('doctor.dashboard'))
        
    return render_template('doctor/verify.html', report=report, allocated_id=allocated_id, report_id=report_id)
