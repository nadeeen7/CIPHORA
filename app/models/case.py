from datetime import date
from sqlalchemy import Column, Integer, String, Date, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base

class Crime(Base):
    __tablename__ = 'crime'

    crime_id = Column(Integer, primary_key=True, autoincrement=True)
    crime_type = Column(String(60), nullable=False)
    station_id = Column(Integer, ForeignKey('police_station.station_id', ondelete='CASCADE'), nullable=False)
    date_of_crime = Column(Date, nullable=False)
    description = Column(String(500), nullable=False)
    fir_no = Column(String(50), nullable=False, index=True)
    venue_place = Column(String(60), nullable=False)
    venue_city = Column(String(60), nullable=False)
    venue_state = Column(String(60), nullable=False)

    police_station = relationship("PoliceStation", back_populates="crimes")
    requests = relationship("ForensicReportRequest", back_populates="crime", cascade="all, delete-orphan")
    allocations = relationship("HospLabAllocation", back_populates="crime", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="crime", cascade="all, delete-orphan")
    custody_events = relationship("ChainOfCustody", back_populates="crime")


class ForensicReportRequest(Base):
    __tablename__ = 'forensic_report_request'

    forensic_report_request_id = Column(Integer, primary_key=True, autoincrement=True)
    station_id = Column(Integer, ForeignKey('police_station.station_id', ondelete='CASCADE'), nullable=False)
    crime_id = Column(Integer, ForeignKey('crime.crime_id', ondelete='CASCADE'), nullable=False)
    hospital_id = Column(Integer, ForeignKey('hospital.hospital_id', ondelete='CASCADE'), nullable=False)
    status = Column(String(30), default='pending')

    crime = relationship("Crime", back_populates="requests")


class HospLabAllocation(Base):
    __tablename__ = 'hosplaballocation'

    id = Column(Integer, primary_key=True, autoincrement=True)
    case_id = Column(Integer, ForeignKey('crime.crime_id', ondelete='CASCADE'), nullable=False)
    lab_id = Column(Integer, ForeignKey('lab.lab_id', ondelete='CASCADE'), nullable=False)
    status = Column(String(30), default='allocated')

    crime = relationship("Crime", back_populates="allocations")

