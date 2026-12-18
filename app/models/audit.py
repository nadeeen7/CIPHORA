from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base
from app.tz import utc_now_naive

class AuditLog(Base):
    __tablename__ = 'audit_logs'

    log_id = Column(Integer, primary_key=True, autoincrement=True)
    login_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    action = Column(String(255), nullable=False)
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime, default=utc_now_naive)

    user = relationship("Login", back_populates="audit_logs")


class Notification(Base):
    __tablename__ = 'notifications'

    notification_id = Column(Integer, primary_key=True, autoincrement=True)
    login_id = Column(Integer, ForeignKey('login.login_id', ondelete='CASCADE'), nullable=False)
    message = Column(String(255), nullable=False)
    is_read = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utc_now_naive)

    user = relationship("Login", back_populates="notifications")


class SessionModel(Base):
    __tablename__ = 'sessions'

    session_id = Column(String(255), primary_key=True)
    login_id = Column(Integer, ForeignKey('login.login_id', ondelete='CASCADE'), nullable=False)
    token = Column(Text, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=utc_now_naive)


    user = relationship("Login", back_populates="sessions")

