"""
Network & Communication Vulnerabilities
"""
import requests
from flask import Flask, request
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

app = Flask(__name__)

# Vulnerability 1: SSRF (Server-Side Request Forgery)
@app.route('/fetch-url', methods=['POST'])
def fetch_url():
    url = request.json.get('url')
    # VULNERABLE: Directly requesting user-supplied URL
    response = requests.get(url)
    return {'content': response.text}, 200

# Vulnerability 2: SSRF via image processing
@app.route('/process-image', methods=['POST'])
def process_image():
    image_url = request.json.get('image_url')
    # VULNERABLE: Loading image from arbitrary URL
    from PIL import Image
    img = Image.open(image_url)
    return {'status': 'processed'}, 200

# Vulnerability 3: CORS Misconfiguration - wildcard
@app.after_request
def after_request(response):
    # VULNERABLE: Wildcard CORS header
    response.headers.add('Access-Control-Allow-Origin', '*')
    response.headers.add('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE')
    response.headers.add('Access-Control-Allow-Headers', 'Content-Type, Authorization')
    return response

# Vulnerability 4: CORS with credentials allowed
@app.route('/api/profile', methods=['GET'])
def get_profile():
    # VULNERABLE: CORS misconfiguration with credentials
    response_data = {'user': 'admin', 'profile': 'data'}
    return response_data, 200

# Vulnerability 5: Open Redirect
@app.route('/redirect', methods=['GET'])
def redirect_url():
    redirect_to = request.args.get('url')
    # VULNERABLE: Unvalidated redirect
    from flask import redirect
    return redirect(redirect_to), 302

# Vulnerability 6: Header Injection
@app.route('/set-header', methods=['POST'])
def set_header():
    header_value = request.json.get('value')
    # VULNERABLE: No newline validation in header
    from flask import Response
    resp = Response(body='OK')
    resp.headers['X-Custom'] = header_value
    return resp, 200

# Vulnerability 7: Missing HTTPS enforcement
PROTOCOLS = {
    'api': 'http://api.example.com',  # VULNERABLE: Using HTTP instead of HTTPS
    'auth': 'http://auth.example.com'
}

# Vulnerability 8: TLS certificate validation disabled
@app.route('/external-api', methods=['GET'])
def external_api():
    # VULNERABLE: verify=False disables SSL certificate validation
    response = requests.get(
        'https://api.example.com/data',
        verify=False
    )
    return {'data': response.json()}, 200

# Vulnerability 9: Missing CSRF token validation
@app.route('/delete-account', methods=['POST'])
def delete_account():
    user_id = request.json.get('user_id')
    # VULNERABLE: No CSRF token validation
    # Just deletes account based on user_id
    return {'status': 'account deleted'}, 200

# Vulnerability 10: Unencrypted sensitive communication
@app.route('/transfer-money', methods=['POST'])
def transfer_money():
    amount = request.json.get('amount')
    recipient = request.json.get('recipient')
    # VULNERABLE: No encryption of sensitive data in transit
    # (Should use HTTPS and additional encryption)
    response = requests.post(
        'http://bank.example.com/transfer',  # Using HTTP!
        json={'amount': amount, 'recipient': recipient}
    )
    return {'status': 'transferred'}, 200

# Vulnerability 11: Weak Cryptography - MD5
import hashlib

@app.route('/hash-password', methods=['POST'])
def hash_password():
    password = request.json.get('password')
    # VULNERABLE: Using MD5 for password hashing
    hashed = hashlib.md5(password.encode()).hexdigest()
    return {'hash': hashed}, 200

# Vulnerability 12: Weak Cryptography - SHA1
@app.route('/checksum', methods=['POST'])
def checksum():
    data = request.json.get('data')
    # VULNERABLE: Using SHA1 for security purposes
    checksum_value = hashlib.sha1(data.encode()).hexdigest()
    return {'checksum': checksum_value}, 200

# Vulnerability 13: AES ECB mode (deterministic)
@app.route('/encrypt-ecb', methods=['POST'])
def encrypt_ecb():
    plaintext = request.json.get('plaintext')
    key = b'0123456789abcdef'
    
    # VULNERABLE: ECB mode is deterministic and weak
    cipher = Cipher(
        algorithms.AES(key),
        modes.ECB()
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode().ljust(16)[:16]) + encryptor.finalize()
    return {'ciphertext': ciphertext.hex()}, 200

# Vulnerability 14: Missing salt in hash
@app.route('/hash-no-salt', methods=['POST'])
def hash_no_salt():
    password = request.json.get('password')
    # VULNERABLE: No salt, predictable hash
    import hashlib
    hashed = hashlib.sha256(password.encode()).hexdigest()
    return {'hash': hashed}, 200

# Vulnerability 15: IV reuse in encryption
@app.route('/encrypt-reuse-iv', methods=['POST'])
def encrypt_reuse_iv():
    plaintext = request.json.get('plaintext')
    key = b'0123456789abcdef'
    iv = b'0123456789abcdef'  # VULNERABLE: Static IV
    
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
    return {'ciphertext': ciphertext.hex()}, 200
