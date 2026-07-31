import os
import sys

# Add the project directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from werkzeug.security import generate_password_hash
from app.db import DBConnection

def main():
    new_hash = generate_password_hash('admin')
    print(f"Generated hash: {new_hash}")
    
    db = DBConnection()
    # Update admin user
    res = db.execute_query("UPDATE login SET password = %s WHERE user_name = 'admin'", (new_hash,), commit=True)
    if res is not None:
        print("Successfully updated admin password hash in the database.")
    else:
        print("Failed to update database.")

if __name__ == '__main__':
    main()
