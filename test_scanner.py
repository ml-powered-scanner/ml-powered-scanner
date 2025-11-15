from flask import Flask, request, render_template, jsonify
import joblib
import numpy as np

app = Flask(__name__)

# Sample vulnerable targets for testing
TEST_TARGETS = {
    "XSS_Victim": "Website with unescaped user input in JavaScript: <script>alert('xss')</script>",
    "SQLi_Victim": "Login page with SQL query: SELECT * FROM users WHERE username='admin' OR '1'='1",
    "DDoS_Target": "Server vulnerable to ping flood and SYN attacks", 
    "Secure_Site": "Properly configured website with input validation"
}

def predict_vulnerability(target_desc):
    # Simulate ML prediction based on target description
    desc = str(target_desc).lower()
    
    if 'xss' in desc or 'script' in desc or '<' in desc:
        return 'XSS', 'Detected unescaped HTML/script tags in input'
    elif 'sql' in desc or 'select' in desc or 'query' in desc:
        return 'SQLi', 'Found SQL query patterns indicating injection vulnerability'
    elif 'ddos' in desc or 'flood' in desc or 'syn' in desc:
        return 'DDoS', 'Identified service vulnerable to resource exhaustion'
    else:
        return 'None', 'No obvious vulnerability patterns detected'

@app.route('/')
def index():
    return '''
    <html>
    <body>
        <h1>Interactive Vulnerability Scanner</h1>
        <h3>Test Different Targets:</h3>
        <form action="/scan" method="post">
            <select name="target">
                <option value="XSS_Victim">XSS Vulnerable Site</option>
                <option value="SQLi_Victim">SQL Injection Vulnerable</option>
                <option value="DDoS_Target">DDoS Vulnerable Server</option>
                <option value="Secure_Site">Secure Website</option>
            </select>
            <input type="submit" value="Scan Target">
        </form>
    </body>
    </html>
    '''

@app.route('/scan', methods=['POST'])
def scan():
    target = request.form['target']
    target_desc = TEST_TARGETS[target]
    
    vuln_type, explanation = predict_vulnerability(target_desc)
    
    return f'''
    <html>
    <body>
        <h1>Scan Results for {target}</h1>
        <h3>Vulnerability Detected: {vuln_type}</h3>
        <h3>AI Explanation: {explanation}</h3>
        <h3>Recommended Action:</h3>
        <p>{get_recommendation(vuln_type)}</p>
        <a href="/">Scan Another Target</a>
    </body>
    </html>
    '''

def get_recommendation(vuln_type):
    recommendations = {
        'XSS': 'Implement input sanitization and Content Security Policy',
        'SQLi': 'Use parameterized queries and input validation',
        'DDoS': 'Configure rate limiting and DDoS protection services',
        'None': 'Continue regular security monitoring'
    }
    return recommendations.get(vuln_type, 'No specific recommendation')

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001)