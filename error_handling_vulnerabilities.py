"""
Error Handling, Logging & Dependency Vulnerabilities
"""
import traceback
import logging
from flask import Flask, request

app = Flask(__name__)

# Configure logging (VULNERABLE: No filtering for sensitive data)
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    filename='/var/log/app.log'
)
logger = logging.getLogger(__name__)

# Vulnerability 1: Information disclosure via exception
@app.route('/process', methods=['GET'])
def process():
    try:
        user_id = int(request.args.get('id'))
        # Some processing
        result = 10 / user_id  # Potential division by zero
    except Exception as e:
        # VULNERABLE: Full stack trace exposed to user
        return {
            'error': str(e),
            'traceback': traceback.format_exc()
        }, 500

# Vulnerability 2: Debug information in error response
@app.route('/search', methods=['GET'])
def search():
    try:
        query = request.args.get('q')
        # Simulate database query
        results = []
    except Exception as e:
        # VULNERABLE: Returns debug information
        import sys
        return {
            'error': str(e),
            'python_version': sys.version,
            'platform': sys.platform,
            'path': sys.path
        }, 500

# Vulnerability 3: Error handling with sensitive data leak
@app.route('/login', methods=['POST'])
def login():
    try:
        username = request.json.get('username')
        password = request.json.get('password')
        db_password = 'correct_password_123'
        
        if password != db_password:
            # VULNERABLE: Leaks expected password in error
            return {
                'error': 'Invalid password',
                'expected_format': 'must be same as stored password'
                # This hints at actual password format
            }, 401
    except Exception as e:
        logger.error(f"Login error: {e}, DB password: {db_password}")
        return {'error': 'Internal error'}, 500

# Vulnerability 4: Logging with sensitive data
@app.route('/api-call', methods=['POST'])
def api_call():
    api_key = request.json.get('api_key')
    data = request.json.get('data')
    
    # VULNERABLE: Logging sensitive API key
    logger.info(f"API call with key: {api_key}, data: {data}")
    logger.debug(f"Full request: {request.json}")
    
    return {'status': 'processed'}, 200

# Vulnerability 5: Exception handler too broad
@app.route('/generic-handler', methods=['GET'])
def generic_handler():
    try:
        # Code that might fail
        pass
    except:  # VULNERABLE: Bare except catches everything
        # Might hide security-relevant exceptions
        return {'error': 'An error occurred'}, 500

# Vulnerability 6: Generic error message but exposed internally
@app.route('/data', methods=['GET'])
def get_data():
    try:
        user_id = request.args.get('id')
        # Simulate database access
        if user_id == 'admin':
            # Simulating access check
            pass
    except Exception as e:
        # VULNERABLE: Generic message but logs everything
        logger.error(f"Access error: {str(e)} | Request: {request.environ} | User: {request.remote_addr}")
        return {'error': 'Access denied'}, 403

# Vulnerability 7: Stack trace in production
@app.errorhandler(Exception)
def handle_error(error):
    # VULNERABLE: Returns full error details in production
    return {
        'error': str(error),
        'type': type(error).__name__,
        'traceback': traceback.format_exc()
    }, 500

# Vulnerability 8: Logging passwords
@app.route('/set-password', methods=['POST'])
def set_password():
    old_password = request.json.get('old_password')
    new_password = request.json.get('new_password')
    
    # VULNERABLE: Logging passwords
    logger.info(f"Password change attempt from {request.remote_addr}")
    logger.debug(f"Old: {old_password}, New: {new_password}")
    
    return {'status': 'password updated'}, 200

# Vulnerability 9: Exposed error codes
@app.route('/validate', methods=['POST'])
def validate():
    data = request.json.get('data')
    
    # VULNERABLE: Specific error codes leak implementation details
    if not data:
        return {'error_code': 'E001', 'message': 'Missing data'}, 400
    if len(data) < 5:
        return {'error_code': 'E002', 'message': 'Data too short'}, 400
    if contains_sql(data):
        return {'error_code': 'E003', 'message': 'SQL injection detected'}, 400

def contains_sql(data):
    sql_keywords = ['select', 'insert', 'delete', 'drop']
    return any(kw in data.lower() for kw in sql_keywords)

# Vulnerability 10: Missing error context
@app.before_request
def before_request():
    try:
        # Unused validation
        pass
    except:
        # VULNERABLE: Silent failure - errors not logged
        pass

# Vulnerability 11: Dependency vulnerabilities example
# These would be in requirements.txt:
# - insecure-package==1.0.0  # Known vulnerability
# - old-library==2.5  # Deprecated, many known issues
# - unpatched-framework==3.1.0  # No longer maintained

# Vulnerability 12: Using known vulnerable version
import requests  # Hypothetically an old version with known CVE
# Example: requests==2.6.0 has known security issues

@app.route('/fetch-data', methods=['POST'])
def fetch_data():
    url = request.json.get('url')
    try:
        # VULNERABLE: Using old requests version with SSL bugs
        response = requests.get(url, timeout=1)
        return {'data': response.text}, 200
    except Exception as e:
        # VULNERABLE: Might expose internal error details
        return {'error': 'Fetch failed'}, 500

# Vulnerability 13: No response headers security
@app.route('/api-endpoint', methods=['GET'])
def api_endpoint():
    # VULNERABLE: Missing security headers
    # No X-Frame-Options
    # No X-Content-Type-Options
    # No Content-Security-Policy
    return {'data': 'response'}, 200

# Vulnerability 14: Error message too verbose
@app.route('/complex-operation', methods=['POST'])
def complex_operation():
    try:
        operation = request.json.get('operation')
        result = perform_operation(operation)
        return {'result': result}, 200
    except ValueError as e:
        # VULNERABLE: Returns entire operation context
        return {
            'error': f'Operation {operation} failed: {str(e)}',
            'operation_details': operation,
            'suggestion': 'Operation contains invalid characters'
        }, 400

def perform_operation(op):
    # Simulated operation
    return 'success'

# Vulnerability 15: Information leakage through timing
import time

@app.route('/timing-attack', methods=['POST'])
def timing_attack():
    username = request.json.get('username')
    password = request.json.get('password')
    
    # VULNERABLE: Different response times leak information
    import hashlib
    correct_hash = hashlib.sha256('admin123'.encode()).hexdigest()
    user_hash = hashlib.sha256(password.encode()).hexdigest()
    
    # Timing varies based on password correctness
    for i in range(len(correct_hash)):
        if correct_hash[i] != user_hash[i]:
            return {'error': 'Invalid credentials'}, 401
        time.sleep(0.01)  # Timing leak
    
    return {'token': 'valid'}, 200
