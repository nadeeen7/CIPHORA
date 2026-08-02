import mysql.connector
from .config import Config

class DBConnection:
    def __init__(self):
        self.host = Config.DB_HOST
        self.user = Config.DB_USER
        self.password = Config.DB_PASSWORD
        self.database = Config.DB_NAME
        self.connection = None

    def connect(self):
        try:
            self.connection = mysql.connector.connect(
                host=self.host,
                user=self.user,
                password=self.password,
                database=self.database
            )
            return self.connection
        except mysql.connector.Error as err:
            print(f"Error: {err}")
            return None

    def close(self):
        if self.connection and self.connection.is_connected():
            self.connection.close()

    def execute_query(self, query, params=None, fetchone=False, fetchall=False, commit=False):
        conn = self.connect()
        if not conn:
            return None
        
        cursor = conn.cursor(dictionary=True)
        try:
            if params:
                cursor.execute(query, params)
            else:
                cursor.execute(query)
                
            result = None
            if fetchone:
                result = cursor.fetchone()
            elif fetchall:
                result = cursor.fetchall()
                
            if commit:
                conn.commit()
                # Return the last inserted id for inserts, or rowcount / True for updates and deletes
                if query.strip().upper().startswith("INSERT"):
                    result = cursor.lastrowid
                elif result is None:
                    result = cursor.rowcount if (cursor.rowcount is not None and cursor.rowcount >= 0) else True
                    
            return result
        except mysql.connector.Error as err:
            print(f"Query Error: {err}")
            if commit:
                conn.rollback()
            return None
        finally:
            cursor.close()
            self.close()
