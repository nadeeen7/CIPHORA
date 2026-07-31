import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from app.db import DBConnection

def main():
    db = DBConnection()
    
    # Check if 'status' column exists
    res = db.execute_query("SHOW COLUMNS FROM login LIKE 'status'", fetchone=True)
    if not res:
        print("Adding 'status' column to 'login' table...")
        db.execute_query("ALTER TABLE login ADD COLUMN status VARCHAR(30) DEFAULT 'approved'", commit=True)
    else:
        print("'status' column already exists.")

if __name__ == '__main__':
    main()
