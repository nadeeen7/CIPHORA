from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.utils import login_required
from app.db import DBConnection

police_bp = Blueprint('police', __name__)

@police_bp.route('/dashboard')
@login_required(role='police')
def dashboard():
    db = DBConnection()
    station_id = session.get('entity_id')
    
    # Get crimes
    crimes = db.execute_query(
        "SELECT * FROM crime WHERE station_id = %s ORDER BY date_of_crime DESC",
        (station_id,), fetchall=True
    ) or []
    
    # Get requested reports
    requests = db.execute_query("""
        SELECT fr.forensic_report_request_id, c.fir_no, h.name as hospital_name, fr.status
        FROM forensic_report_request fr
        JOIN crime c ON fr.crime_id = c.crime_id
        JOIN hospital h ON fr.hospital_id = h.hospital_id
        WHERE fr.station_id = %s
        ORDER BY fr.forensic_report_request_id DESC
    """, (station_id,), fetchall=True) or []
    
    return render_template('police/dashboard.html', crimes=crimes, requests=requests)

@police_bp.route('/add_crime', methods=['GET', 'POST'])
@login_required(role='police')
def add_crime():
    if request.method == 'POST':
        crime_type = request.form.get('crime_type')
        date_of_crime = request.form.get('date_of_crime')
        description = request.form.get('description')
        fir_no = request.form.get('fir_no')
        venue_place = request.form.get('venue_place')
        venue_city = request.form.get('venue_city')
        venue_state = request.form.get('venue_state')
        station_id = session.get('entity_id')
        
        db = DBConnection()
        db.execute_query("""
            INSERT INTO crime (crime_type, station_id, date_of_crime, description, fir_no, venue_place, venue_city, venue_state)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (crime_type, station_id, date_of_crime, description, fir_no, venue_place, venue_city, venue_state), commit=True)
        
        flash('Crime record added successfully.', 'success')
        return redirect(url_for('police.dashboard'))
        
    return render_template('police/add_crime.html')

@police_bp.route('/request_report/<int:crime_id>', methods=['GET', 'POST'])
@login_required(role='police')
def request_report(crime_id):
    db = DBConnection()
    
    if request.method == 'POST':
        hospital_id = request.form.get('hospital_id')
        station_id = session.get('entity_id')
        
        db.execute_query("""
            INSERT INTO forensic_report_request (station_id, crime_id, hospital_id, status)
            VALUES (%s, %s, %s, 'pending')
        """, (station_id, crime_id, hospital_id), commit=True)
        
        flash('Report requested successfully.', 'success')
        return redirect(url_for('police.dashboard'))
        
    crime = db.execute_query("SELECT * FROM crime WHERE crime_id = %s", (crime_id,), fetchone=True)
    hospitals = db.execute_query("SELECT * FROM hospital", fetchall=True) or []
    
    return render_template('police/request_report.html', crime=crime, hospitals=hospitals)
