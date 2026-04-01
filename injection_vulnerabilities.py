"""
Injection & Command Execution Vulnerabilities
"""
import os
import subprocess
import sql3
from flask import Flask, request

app = Flask(__name__)

# Vulnerability 1: SQL Injection via string concatenation
@app.route('/search', methods=['GET'])
def search():
    query = request.args.get('q', '')
    # VULNERABLE: Direct string concatenation in SQL query
    sql_query = f"SELECT * FROM users WHERE name = '{query}'"
    # Execute query
    return {'results': sql_query}, 200

# Vulnerability 2: SQL Injection in UPDATE statement
@app.route('/update-user', methods=['POST'])
def update_user():
    user_id = request.json.get('id')
    name = request.json.get('name')
    # VULNERABLE: String concatenation with user input
    query = f"UPDATE users SET name = '{name}' WHERE id = {user_id}"
    return {'status': 'updated'}, 200

# Vulnerability 3: SQL Injection in DELETE
@app.route('/delete-user', methods=['POST'])
def delete_user():
    user_id = request.json.get('id')
    # VULNERABLE: No prepared statement
    query = f"DELETE FROM users WHERE id = '{user_id}'"
    return {'status': 'deleted'}, 200

# Vulnerability 4: Command Injection via os.system
@app.route('/ping', methods=['POST'])
def ping():
    host = request.json.get('host')
    # VULNERABLE: Direct command injection
    response = os.system(f"ping -c 1 {host}")
    return {'status': response}, 200

# Vulnerability 5: Command Injection via subprocess
@app.route('/execute', methods=['POST'])
def execute():
    command = request.json.get('cmd')
    # VULNERABLE: Shell=True allows command injection
    result = subprocess.run(command, shell=True, capture_output=True)
    return {'output': result.stdout.decode()}, 200

# Vulnerability 6: Command Injection - file operations
@app.route('/read-file', methods=['GET'])
def read_file():
    filename = request.args.get('file')
    # VULNERABLE: Unsanitized filename in command
    result = os.system(f"cat {filename}")
    return {'status': 'file read'}, 200

# Vulnerability 7: Template Injection
@app.route('/render', methods=['POST'])
def render_template():
    user_input = request.json.get('template')
    # VULNERABLE: Rendering user input as template
    from jinja2 import Template
    template = Template(user_input)
    return {'rendered': template.render()}, 200

# Vulnerability 8: Eval with user input
@app.route('/calculate', methods=['POST'])
def calculate():
    expression = request.json.get('expr')
    # VULNERABLE: eval() on user input
    result = eval(expression)
    return {'result': result}, 200

# Vulnerability 9: Exec with user input
@app.route('/run-code', methods=['POST'])
def run_code():
    code = request.json.get('code')
    # VULNERABLE: exec() on user input
    exec(code)
    return {'status': 'executed'}, 200

# Vulnerability 10: NoSQL Injection
@app.route('/mongodb-search', methods=['GET'])
def mongodb_search():
    username = request.args.get('user')
    # VULNERABLE: Direct concatenation in MongoDB query
    query = {"username": username}
    # This would be vulnerable in actual MongoDB
    return {'query': str(query)}, 200
