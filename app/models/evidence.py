from datetime import datetime, date
from sqlalchemy import Column, Integer, String, DateTime, Date, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base
from app.tz import utc_now_naive

class Report(Base):
    __tablename__ = 'report'

    report_id = Column(Integer, primary_key=True, autoincrement=True)
    crime_id = Column(Integer, ForeignKey('crime.crime_id', ondelete='CASCADE'), nullable=False)
    lab_id = Column(Integer, ForeignKey('lab.lab_id', ondelete='CASCADE'), nullable=False)
    file_name = Column(String(255), nullable=False)
    status = Column(String(30), nullable=False, default='pending')

    # Evidence Integrity Fields (Independent of Blockchain)
    sha256_hash = Column(String(64), nullable=True, index=True)
    md5_hash = Column(String(32), nullable=True)

    # Blockchain Status & Transaction References (Stored separately from integrity data)
    blockchain_tx_hash = Column(String(66), nullable=True, index=True)
    blockchain_status = Column(String(30), default='pending')
    blockchain_block_number = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=utc_now_naive)


    # Current Custodian Reference
    current_custodian_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)

    crime = relationship("Crime", back_populates="reports")
    lab = relationship("Lab", back_populates="reports")
    current_custodian = relationship("Login", foreign_keys=[current_custodian_id])
    allocated_reports = relationship("AllocatedReport", back_populates="report", cascade="all, delete-orphan")
    custody_events = relationship("ChainOfCustody", back_populates="report", cascade="all, delete-orphan")


class AllocatedReport(Base):
    __tablename__ = 'allocated_report'

    allocated_report_id = Column(Integer, primary_key=True, autoincrement=True)
    doctor_id = Column(Integer, ForeignKey('doctor.doctor_id', ondelete='CASCADE'), nullable=False)
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='CASCADE'), nullable=False)
    allocated_date = Column(Date, nullable=False, default=date.today)
    status = Column(String(30), nullable=False, default='pending')

    doctor = relationship("Doctor", back_populates="allocated_reports")
    report = relationship("Report", back_populates="allocated_reports")
    verifications = relationship("ReportVerified", back_populates="allocated_report", cascade="all, delete-orphan")


class ReportVerified(Base):
    __tablename__ = 'reports_verified'

    reports_verified_id = Column(Integer, primary_key=True, autoincrement=True)
    allocate_report_id = Column(Integer, ForeignKey('allocated_report.allocated_report_id', ondelete='CASCADE'), nullable=False)
    status = Column(String(100), nullable=False)
    verified_at = Column(DateTime, default=utc_now_naive)

    allocated_report = relationship("AllocatedReport", back_populates="verifications")

