# pyrefly: ignore [missing-import]
from flask import Blueprint, render_template
from app.utils import login_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper

admin_bp = Blueprint('admin', __name__)

@admin_bp.route('/dashboard')
@login_required(role='admin')
def dashboard():
    db = DBConnection()
    police = db.execute_query("""
        SELECT p.* FROM police_station p 
        JOIN login l ON p.login_id = l.login_id 
        WHERE l.status = 'approved'
    """, fetchall=True) or []
    
    hospitals = db.execute_query("""
        SELECT h.* FROM hospital h 
        JOIN login l ON h.login_id = l.login_id 
        WHERE l.status = 'approved'
    """, fetchall=True) or []
    
    return render_template('admin/dashboard.html', police=police, hospitals=hospitals)

@admin_bp.route('/approvals')
@login_required(role='admin')
def approvals():
    db = DBConnection()
    pending = db.execute_query("SELECT * FROM login WHERE status = 'pending'", fetchall=True) or []
    return render_template('admin/approvals.html', pending=pending)

@admin_bp.route('/approve/<int:login_id>', methods=['POST'])
@login_required(role='admin')
def approve_account(login_id):
    db = DBConnection()
    db.execute_query("UPDATE login SET status = 'approved' WHERE login_id = %s", (login_id,), commit=True)
    from flask import flash, redirect, url_for
    flash('Account approved successfully.', 'success')
    return redirect(url_for('admin.approvals'))

@admin_bp.route('/reject/<int:login_id>', methods=['POST'])
@login_required(role='admin')
def reject_account(login_id):
    db = DBConnection()
    db.execute_query("UPDATE login SET status = 'rejected' WHERE login_id = %s", (login_id,), commit=True)
    from flask import flash, redirect, url_for
    flash('Account rejected.', 'danger')
    return redirect(url_for('admin.approvals'))

@admin_bp.route('/blockchain')
@login_required(role='admin')
def blockchain():
    bc = BlockchainHelper()
    reports = bc.get_all_reports()
    return render_template('admin/blockchain.html', reports=reports)
