"""
Authentication & Authorization Vulnerabilities
"""
import os
import jwt
import hashlib
from flask import Flask, request, session

app = Flask(__name__)
app.secret_key = "hardcoded_secret_key_12345"

# Vulnerability 1: Hardcoded Password
ADMIN_PASSWORD = "admin123password"
ADMIN_USER = "administrator"

# Vulnerability 2: JWT Token with weak secret
JWT_SECRET = "my_jwt_secret"
JWT_EXPIRY = 86400  # No refresh token logic

@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')
    
    # Vulnerability 3: Plain text password comparison
    if username == ADMIN_USER and password == ADMIN_PASSWORD:
        # Vulnerability 4: Weak JWT token generation
        token = jwt.encode(
            {'user': username, 'exp': 9999999999},
            JWT_SECRET,
            algorithm='HS256'
        )
        return {'token': token}, 200
    return {'error': 'Invalid credentials'}, 401

@app.route('/protected', methods=['GET'])
def protected():
    # Vulnerability 5: Missing token validation
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    try:
        data = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return {'user': data['user']}, 200
    except:
        return {'error': 'Invalid token'}, 401

@app.route('/api/admin', methods=['GET'])
def admin_panel():
    # Vulnerability 6: No role-based access control
    user = request.args.get('user')
    if user:
        return {'admin_panel': f'User {user} accessed admin panel'}, 200
    return {'error': 'Unauthorized'}, 403

# Vulnerability 7: Basic auth username embedded in code
BASIC_AUTH_USER = "admin"
BASIC_AUTH_PASS = "password123"

@app.route('/basic-auth', methods=['GET'])
def basic_auth():
    auth = request.authorization
    if auth and auth.username == BASIC_AUTH_USER and auth.password == BASIC_AUTH_PASS:
        return {'message': 'Authenticated'}, 200
    return {'error': 'Unauthorized'}, 401

# Vulnerability 8: Session token not properly validated
@app.route('/session-login', methods=['POST'])
def session_login():
    username = request.json.get('username')
    session['user'] = username
    session.permanent = True
    # Vulnerability: No expiry time set
    return {'message': f'Logged in as {username}'}, 200

# Vulnerability 9: OAuth2 with missing password grant validation
OAUTH_CLIENTID = "client_123"
OAUTH_SECRET = "oauth_secret_456"

# Vulnerability 10: Privilege escalation through parameter manipulation
@app.route('/user-profile', methods=['GET'])
def user_profile():
    user_id = request.args.get('id', 1)  # No validation - can access any user
    return {'user_id': user_id, 'profile': f'User {user_id} profile'}, 200
