"""
CIPHORA Administrator Account Setup & Password Reset Tool.
Usage:
    python create_admin.py
    python create_admin.py [username] [password]

Default credentials created:
    Username: admin
    Password: admin
"""
import sys
from werkzeug.security import generate_password_hash

def main():
    username = sys.argv[1].strip() if len(sys.argv) > 1 else 'admin'
    password = sys.argv[2].strip() if len(sys.argv) > 2 else 'admin'
    
    hashed = generate_password_hash(password, method='scrypt')
    success = False

    # Method 1: Try SQLAlchemy ORM (supports PostgreSQL ciphora_db)
    try:
        from app.database import db_session
        from app.models import Login
        with db_session() as session:
            user = session.query(Login).filter(Login.user_name == username).first()
            if user:
                user.password = hashed
                user.type = 'admin'
                user.status = 'approved'
                user.failed_attempts = 0
                user.locked_until = None
                session.commit()
                print(f"[SUCCESS] Admin account '{username}' has been updated and unlocked with password '{password}'.")
            else:
                new_user = Login(
                    user_name=username,
                    password=hashed,
                    type='admin',
                    status='approved',
                    failed_attempts=0
                )
                session.add(new_user)
                session.commit()
                print(f"[SUCCESS] Admin account '{username}' has been created with password '{password}' (Status: approved).")
            success = True
    except Exception as e:
        print(f"[INFO] SQLAlchemy method failed ({e}). Trying raw DB connection...")

    # Method 2: Try DBConnection fallback (MySQL / raw SQL)
    if not success:
        try:
            from app.db import DBConnection
            db = DBConnection()
            conn = db.connect()
            if conn:
                existing = db.execute_query("SELECT login_id FROM login WHERE user_name = %s", (username,), fetchone=True)
                if existing:
                    db.execute_query(
                        "UPDATE login SET password = %s, type = 'admin', status = 'approved', failed_attempts = 0, locked_until = NULL WHERE user_name = %s",
                        (hashed, username),
                        commit=True
                    )
                    print(f"[SUCCESS] Admin account '{username}' updated via DBConnection.")
                else:
                    db.execute_query(
                        "INSERT INTO login (user_name, password, type, status, failed_attempts) VALUES (%s, %s, 'admin', 'approved', 0)",
                        (username, hashed),
                        commit=True
                    )
                    print(f"[SUCCESS] Admin account '{username}' created via DBConnection.")
                success = True
            else:
                print("[ERROR] Could not connect to database. Make sure PostgreSQL or MySQL is running.")
        except Exception as e:
            print(f"[ERROR] DBConnection failed: {e}")

if __name__ == '__main__':
    main()


