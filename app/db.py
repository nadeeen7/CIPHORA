import os
import re
from .config import Config
from .database import get_engine

class DBConnection:
    def __init__(self):
        self.host = Config.DB_HOST
        self.user = Config.DB_USER
        self.password = Config.DB_PASSWORD
        self.database = Config.DB_NAME
        self.connection = None

    def connect(self):
        # 1. Prefer SQLAlchemy engine connection if DATABASE_URL is set or active
        try:
            engine = get_engine()
            raw_conn = engine.raw_connection()
            return raw_conn
        except Exception as e:
            # 2. Fall back to direct mysql.connector if MySQL is running
            try:
                import mysql.connector
                self.connection = mysql.connector.connect(
                    host=self.host,
                    user=self.user,
                    password=self.password,
                    database=self.database
                )
                return self.connection
            except Exception as err:
                print(f"Database Connection Error: {err}")
                return None

    def close(self):
        if self.connection:
            try:
                self.connection.close()
            except Exception:
                pass
            self.connection = None

    def execute_query(self, query, params=None, fetchone=False, fetchall=False, commit=False):
        engine = get_engine()
        try:
            conn = engine.raw_connection()
        except Exception:
            conn = self.connect()
        if not conn:
            return None

        # Determine dialect for parameter style and dictionary cursor
        dialect_name = getattr(getattr(engine, 'dialect', None), 'name', '')
        is_sqlite = (dialect_name == 'sqlite') or ('sqlite' in conn.__class__.__module__)
        is_mysql = (dialect_name == 'mysql') or ('mysql' in conn.__class__.__module__)
        is_postgres = (dialect_name == 'postgresql') or ('psycopg' in conn.__class__.__module__)

        # For MySQL connector, dictionary cursor can be requested
        if is_mysql:
            cursor = conn.cursor(dictionary=True)
        else:
            cursor = conn.cursor()

        try:
            formatted_query = query
            formatted_params = params

            if is_sqlite and '%s' in formatted_query:
                formatted_query = formatted_query.replace('%s', '?')

            if formatted_params is not None:
                cursor.execute(formatted_query, formatted_params)
            else:
                cursor.execute(formatted_query)

            result = None
            if fetchone:
                row = cursor.fetchone()
                if row is not None:
                    if is_mysql:
                        result = row
                    else:
                        cols = [d[0] for d in cursor.description] if cursor.description else []
                        result = dict(zip(cols, row))
            elif fetchall:
                rows = cursor.fetchall()
                if rows is not None:
                    if is_mysql:
                        result = rows
                    else:
                        cols = [d[0] for d in cursor.description] if cursor.description else []
                        result = [dict(zip(cols, r)) for r in rows]

            if commit:
                conn.commit()
                if result is None:
                    if query.strip().upper().startswith("INSERT"):
                        result = getattr(cursor, 'lastrowid', None)
                        if result is None or result == 0:
                            result = True
                    else:
                        result = cursor.rowcount if (cursor.rowcount is not None and cursor.rowcount >= 0) else True

            return result
        except Exception as err:
            print(f"Query Error: {err}")
            if commit:
                try:
                    conn.rollback()
                except Exception:
                    pass
            return None
        finally:
            try:
                cursor.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
