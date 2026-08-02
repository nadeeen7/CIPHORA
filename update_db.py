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

    res = db.execute_query("SHOW COLUMNS FROM login LIKE 'failed_attempts'", fetchone=True)
    if not res:
        print("Adding 'failed_attempts' column to 'login' table...")
        db.execute_query("ALTER TABLE login ADD COLUMN failed_attempts INT(11) DEFAULT 0", commit=True)

    res = db.execute_query("SHOW COLUMNS FROM login LIKE 'locked_until'", fetchone=True)
    if not res:
        print("Adding 'locked_until' column to 'login' table...")
        db.execute_query("ALTER TABLE login ADD COLUMN locked_until DATETIME DEFAULT NULL", commit=True)

    print("Creating audit_logs, notifications, sessions tables if they do not exist...")
    db.execute_query("""
    CREATE TABLE IF NOT EXISTS `audit_logs` (
      `log_id` INT(11) NOT NULL AUTO_INCREMENT,
      `login_id` INT(11) DEFAULT NULL,
      `action` VARCHAR(255) NOT NULL,
      `ip_address` VARCHAR(45) DEFAULT NULL,
      `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`log_id`),
      FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE SET NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """, commit=True)

    db.execute_query("""
    CREATE TABLE IF NOT EXISTS `notifications` (
      `notification_id` INT(11) NOT NULL AUTO_INCREMENT,
      `login_id` INT(11) NOT NULL,
      `message` VARCHAR(255) NOT NULL,
      `is_read` BOOLEAN DEFAULT FALSE,
      `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`notification_id`),
      FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """, commit=True)

    db.execute_query("""
    CREATE TABLE IF NOT EXISTS `sessions` (
      `session_id` VARCHAR(255) NOT NULL,
      `login_id` INT(11) NOT NULL,
      `token` TEXT NOT NULL,
      `expires_at` DATETIME NOT NULL,
      `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`session_id`),
      FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """, commit=True)
    
if __name__ == '__main__':
    main()
