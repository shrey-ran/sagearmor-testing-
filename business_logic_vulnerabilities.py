"""
Business Logic & Access Control Vulnerabilities
"""
from flask import Flask, request

app = Flask(__name__)

# Vulnerability 1: Broken Access Control (IDOR)
@app.route('/user', methods=['GET'])
def get_user():
    user_id = request.args.get('id')
    # VULNERABLE: No authorization check - returns any user's data
    user_data = {
        'id': user_id,
        'name': f'User {user_id}',
        'email': f'user{user_id}@example.com',
        'ssn': f'123-45-{user_id}'
    }
    return user_data, 200

# Vulnerability 2: IDOR in update
@app.route('/user/update', methods=['POST'])
def update_user():
    user_id = request.json.get('id')
    new_email = request.json.get('email')
    # VULNERABLE: No authorization - any user can update any profile
    return {'status': f'Updated user {user_id} email to {new_email}'}, 200

# Vulnerability 3: Privilege escalation via parameter
@app.route('/admin', methods=['GET'])
def admin():
    is_admin = request.args.get('admin', 'false')
    # VULNERABLE: Privilege based on client parameter
    if is_admin == 'true':
        return {'access': 'admin panel granted'}, 200
    return {'access': 'denied'}, 403

# Vulnerability 4: Role-based access failure
@app.route('/promote-user', methods=['POST'])
def promote_user():
    target_user = request.json.get('user_id')
    new_role = request.json.get('role')
    # VULNERABLE: No role validation - users can promote themselves
    return {'status': f'User {target_user} promoted to {new_role}'}, 200

# Vulnerability 5: Insufficient input validation
@app.route('/transfer', methods=['POST'])
def transfer():
    amount = request.json.get('amount')  # No validation
    recipient = request.json.get('recipient')  # No validation
    # VULNERABLE: Could be negative, null, or malicious
    return {'status': f'Transferred {amount} to {recipient}'}, 200

# Vulnerability 6: Race condition in purchase
purchase_count = {}

@app.route('/buy', methods=['POST'])
def buy():
    product_id = request.json.get('product_id')
    quantity = 1
    
    # VULNERABLE: Race condition - no locking
    if product_id not in purchase_count:
        purchase_count[product_id] = 0
    
    # Between check and update, another request could execute
    purchase_count[product_id] += quantity
    
    return {'status': 'purchased'}, 200

# Vulnerability 7: Business logic bypass - discount code
@app.route('/checkout', methods=['POST'])
def checkout():
    amount = request.json.get('amount')
    discount_code = request.json.get('discount')
    # VULNERABLE: Client-side validation only - can use any code
    if discount_code == 'SAVE100':
        amount = max(0, amount - 100)  # Can go negative!
    return {'total': amount}, 200

# Vulnerability 8: Missing authorization on critical action
@app.route('/delete-all-data', methods=['POST'])
def delete_all_data():
    # VULNERABLE: No authorization check
    # Anyone can delete all data
    return {'status': 'All data deleted'}, 200

# Vulnerability 9: Insecure direct object reference in file
@app.route('/report', methods=['GET'])
def view_report():
    report_id = request.args.get('report_id')
    # VULNERABLE: No check if user owns this report
    return {'report': f'Report {report_id} contents'}, 200

# Vulnerability 10: Account takeover via account enumeration
@app.route('/forgot-password', methods=['POST'])
def forgot_password():
    email = request.json.get('email')
    # VULNERABLE: Confirms email existence
    # Attacker can enumerate valid emails
    return {'status': 'Reset link sent'}, 200

# Vulnerability 11: Token fixation
session_tokens = {}

@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')
    
    # VULNERABLE: Using client-supplied session ID
    session_id = request.json.get('session_id')
    session_tokens[session_id] = username
    
    return {'session_id': session_id}, 200

# Vulnerability 12: Concurrent session vulnerability
@app.route('/sensitive-action', methods=['POST'])
def sensitive_action():
    session_id = request.json.get('session_id')
    # VULNERABLE: No session invalidation - multiple concurrent sessions allowed
    action = request.json.get('action')
    return {'status': f'Action {action} completed'}, 200

# Vulnerability 13: Missing rate limiting
@app.route('/api/authenticate', methods=['POST'])
def authenticate():
    # VULNERABLE: No rate limiting - brute force possible
    username = request.json.get('username')
    password = request.json.get('password')
    
    # Simulate check
    if username == 'admin' and password == 'admin123':
        return {'token': 'valid_token'}, 200
    return {'error': 'Invalid credentials'}, 401

# Vulnerability 14: Insufficient logging
@app.route('/audit-action', methods=['POST'])
def audit_action():
    action = request.json.get('action')
    # VULNERABLE: No audit logging - critical action has no trail
    return {'status': 'Action completed'}, 200

# Vulnerability 15: Missing input type validation
@app.route('/age-check', methods=['POST'])
def age_check():
    age = request.json.get('age')  # Could be string, negative, etc.
    # VULNERABLE: No type or range validation
    if age > 18:
        return {'access': 'granted'}, 200
    return {'access': 'denied'}, 403
