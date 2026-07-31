import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'default_secret_key')
    DB_HOST = os.environ.get('DB_HOST', 'localhost')
    DB_USER = os.environ.get('DB_USER', 'root')
    DB_PASSWORD = os.environ.get('DB_PASSWORD', '')
    DB_NAME = os.environ.get('DB_NAME', 'forensic_db')
    
    GANACHE_URL = os.environ.get('GANACHE_URL', 'http://127.0.0.1:7545')
    CONTRACT_ADDRESS = os.environ.get('CONTRACT_ADDRESS', '')
    
    UPLOAD_FOLDER = os.path.join(os.getcwd(), 'app', 'static', 'uploads')
