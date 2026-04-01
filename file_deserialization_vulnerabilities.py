"""
File Operations & Deserialization Vulnerabilities
"""
import os
import pickle
import yaml
import json
import zipfile
from flask import Flask, request, send_file

app = Flask(__name__)

# Vulnerability 1: Path Traversal
@app.route('/download', methods=['GET'])
def download_file():
    filename = request.args.get('file')
    # VULNERABLE: No path validation - allows directory traversal
    filepath = os.path.join('/var/www/uploads', filename)
    return send_file(filepath), 200

# Vulnerability 2: Path Traversal in delete
@app.route('/delete-file', methods=['POST'])
def delete_file():
    filename = request.json.get('filename')
    # VULNERABLE: Direct file deletion without validation
    os.remove(f"/var/www/uploads/{filename}")
    return {'status': 'deleted'}, 200

# Vulnerability 3: File upload - arbitrary code execution
@app.route('/upload', methods=['POST'])
def upload_file():
    file = request.files['file']
    # VULNERABLE: No file type validation
    filename = file.filename
    file.save(f"/var/www/uploads/{filename}")
    return {'status': 'uploaded'}, 200

# Vulnerability 4: Unsafe pickle deserialization
@app.route('/deserialize', methods=['POST'])
def deserialize():
    data = request.json.get('data')
    # VULNERABLE: pickle.loads() on untrusted data
    obj = pickle.loads(data.encode())
    return {'object': str(obj)}, 200

# Vulnerability 5: Unsafe YAML loading
@app.route('/parse-yaml', methods=['POST'])
def parse_yaml():
    yaml_data = request.json.get('yaml')
    # VULNERABLE: yaml.load() allows arbitrary code execution
    obj = yaml.load(yaml_data, Loader=yaml.Loader)
    return {'parsed': str(obj)}, 200

# Vulnerability 6: JSON eval
@app.route('/parse-json', methods=['POST'])
def parse_json():
    json_data = request.json.get('data')
    # VULNERABLE: Using eval instead of json.loads
    obj = eval(json_data)
    return {'parsed': str(obj)}, 200

# Vulnerability 7: Zip slip vulnerability
@app.route('/extract-zip', methods=['POST'])
def extract_zip():
    zip_file = request.files['file']
    zip_path = f"/tmp/{zip_file.filename}"
    zip_file.save(zip_path)
    
    # VULNERABLE: No path validation in zip extraction
    with zipfile.ZipFile(zip_path, 'r') as z:
        z.extractall('/var/www/uploads')
    
    return {'status': 'extracted'}, 200

# Vulnerability 8: Symlink race condition
@app.route('/process-file', methods=['GET'])
def process_file():
    filename = request.args.get('file')
    filepath = f"/tmp/{filename}"
    
    # VULNERABLE: Checking then using (race condition)
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            content = f.read()
    
    return {'content': content}, 200

# Vulnerability 9: File permission issues
@app.route('/create-file', methods=['POST'])
def create_file():
    filename = request.json.get('filename')
    content = request.json.get('content')
    
    filepath = f"/var/www/uploads/{filename}"
    with open(filepath, 'w') as f:
        f.write(content)
    
    # VULNERABLE: World-readable permissions
    os.chmod(filepath, 0o644)
    
    return {'status': 'created'}, 200

# Vulnerability 10: Temporary file predictability
import tempfile

@app.route('/create-temp', methods=['POST'])
def create_temp():
    data = request.json.get('data')
    
    # VULNERABLE: Predictable temp file name
    temp_filename = f"/tmp/temp_{data}.txt"
    with open(temp_filename, 'w') as f:
        f.write(data)
    
    return {'temp_file': temp_filename}, 200
