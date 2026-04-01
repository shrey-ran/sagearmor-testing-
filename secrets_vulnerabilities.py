"""
Secrets & Sensitive Data Vulnerabilities
"""
import os
import json
from flask import Flask, request

app = Flask(__name__)

# Vulnerability 1: Hardcoded API Key
API_KEY = "sk-1234567890abcdefghijk"
SECRET_KEY = "super_secret_key_12345"

# Vulnerability 2: Database credentials in code
DB_USER = "admin"
DB_PASSWORD = "password123"
DB_HOST = "db.example.com"
DB_NAME = "production_database"

# Hardcoded AWS credentials
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Hardcoded private key (shortened for example)
PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA2Z3qX2c7p8...
-----END RSA PRIVATE KEY-----"""

# Vulnerability 3: Secrets in environment variables (hardcoded fallback)
STRIPE_KEY = os.getenv("STRIPE_KEY", "sk_test_1234567890")
TWILIO_TOKEN = os.getenv("TWILIO_TOKEN", "AC1234567890abcdefghijk")

# Vulnerability 4: Credentials in config comment
# OLD TOKENS - DO NOT USE
# OLD_TOKEN = "ghp_1234567890abcdefghijklmnopqrst"
# BACKUP_API_KEY = "sk_9876543210zyxwvutsrq"

@app.route('/config', methods=['GET'])
def get_config():
    # VULNERABLE: Returning sensitive config data
    config = {
        'api_key': API_KEY,
        'db_host': DB_HOST,
        'db_user': DB_USER
    }
    return config, 200

@app.route('/debug', methods=['GET'])
def debug():
    # VULNERABLE: Debug information with sensitive data
    debug_info = {
        'aws_key': AWS_ACCESS_KEY,
        'stripe_key': STRIPE_KEY,
        'environment': os.environ.copy()
    }
    return debug_info, 200

# Vulnerability 5: Secrets in logs
import logging
logger = logging.getLogger(__name__)

@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')
    api_key = request.json.get('api_key')
    
    # VULNERABLE: Logging sensitive data
    logger.info(f"User {username} attempting login with API key {api_key}")
    logger.debug(f"Password being validated: {password}")
    
    return {'status': 'logged in'}, 200

# Vulnerability 6: Secrets in error messages
@app.route('/validate-token', methods=['POST'])
def validate_token():
    token = request.json.get('token')
    expected_token = SECRET_KEY + "_token"
    
    if token != expected_token:
        # VULNERABLE: Returning expected token in error
        return {
            'error': f'Invalid token. Expected: {expected_token}'
        }, 401
    
    return {'status': 'valid'}, 200

# Vulnerability 7: Hardcoded encryption key
ENCRYPTION_KEY = "ThisIsA32CharacterEncryptionKeyX"

@app.route('/encrypt', methods=['POST'])
def encrypt_data():
    data = request.json.get('data')
    # Using hardcoded key
    from cryptography.fernet import Fernet
    cipher = Fernet(ENCRYPTION_KEY.encode().ljust(32)[:32])
    encrypted = cipher.encrypt(data.encode())
    return {'encrypted': encrypted.decode()}, 200

# Vulnerability 8: Credentials in file paths
@app.route('/connect-db', methods=['GET'])
def connect_db():
    connection_string = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}/{DB_NAME}"
    # VULNERABLE: Using plaintext connection string
    return {'connection': connection_string}, 200

# Vulnerability 9: API credentials in headers defaults
DEFAULT_HEADERS = {
    'Authorization': f'Bearer {API_KEY}',
    'X-API-Key': SECRET_KEY,
    'X-AWS-Key': AWS_ACCESS_KEY
}

# Vulnerability 10: Session secrets not rotated
SESSION_SECRET = "session_secret_123_never_changes"
