from flask import Flask, render_template, request, jsonify
import joblib
import numpy as np
import os
from recon_scanner import scan_target, extract_features_from_scan

app = Flask(__name__)

# Global variables for ML model
model = None
feature_names = None
label_map = None

def load_ml_assets():
    """Load the trained model and related assets"""
    global model, feature_names, label_map
    
    try:
        model = joblib.load('/app/final_model.joblib')
        feature_names = joblib.load('/app/feature_names.joblib')
        label_map = joblib.load('/app/label_map.joblib')
        print("[+] ML assets loaded successfully")
        return True
    except Exception as e:
        print(f"[-] Error loading ML assets: {e}")
        return False

def generate_xai_explanation(prediction_label, top_features):
    """Generate human-readable explanation for the prediction"""
    
    explanation_parts = []
    
    # Translate feature names to human-readable explanations
    feature_translations = {
        'Description_Length': "the length of service description",
        'Open_Port_80': "an open web port (80)",
        'Apache_Version_Outdated': "an outdated Apache web server",
        'Open_Port_445': "an open SMB port (445)",
        'Service_Apache': "Apache web server detected"
    }
    
    for feature in top_features[:3]:  # Top 3 features
        if feature in feature_translations:
            explanation_parts.append(feature_translations[feature])
        else:
            explanation_parts.append(feature)
    
    if explanation_parts:
        reasoning = f"The model predicted **{prediction_label}** based on: "
        reasoning += ", ".join(explanation_parts) + "."
    else:
        reasoning = "Model prediction was inconclusive due to low feature significance."
    
    return reasoning

def get_attack_script(prediction):
    """Get the corresponding attack script based on prediction"""
    script_mapping = {
        'SQLi': 'sqli_script.py',
        'XSS': 'xss_script.py', 
        'DDoS': 'ddos_script.py',
        'DNS_Tunneling': 'dns_client.py'
    }
    
    script_name = script_mapping.get(prediction, 'ddos_script.py')
    script_path = os.path.join('/app', script_name)
    
    try:
        with open(script_path, 'r') as f:
            return f.read()
    except FileNotFoundError:
        return f"# Attack script for {prediction}\n# Script file not found: {script_name}"

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    """Perform vulnerability scan on target"""
    try:
        target_ip = request.json.get('target_ip', 'web_victim')
        
        # Step 1: Perform reconnaissance
        print(f"[*] Starting reconnaissance on {target_ip}")
        scan_results = scan_target(target_ip)
        features, recon_feature_names = extract_features_from_scan(scan_results)
        
        # For demo, we'll use a simple feature (description length simulation)
        # In real implementation, you'd use the actual reconnaissance features
        demo_features = np.array([[50]])  # Simulated description length
        
        # Step 2: ML Prediction
        if model is not None:
            prediction_numeric = model.predict(demo_features)[0]
            
            # Convert numeric prediction back to label
            reverse_label_map = {v: k for k, v in label_map.items()}
            prediction_label = reverse_label_map.get(prediction_numeric, "Unknown")
            
            # Step 3: XAI Explanation (simplified)
            top_features = ['Description_Length']  # Simplified for demo
            explanation = generate_xai_explanation(prediction_label, top_features)
            
            # Step 4: Get attack script
            attack_script = get_attack_script(prediction_label)
            
            result = {
                'status': 'success',
                'target': target_ip,
                'prediction': prediction_label,
                'explanation': explanation,
                'attack_script': attack_script,
                'scan_results': scan_results
            }
        else:
            result = {
                'status': 'error',
                'message': 'ML model not loaded'
            }
            
    except Exception as e:
        result = {
            'status': 'error',
            'message': f'Scan failed: {str(e)}'
        }
    
    return jsonify(result)

# Create simple attack scripts for demonstration
def create_demo_scripts():
    """Create demo attack scripts"""
    scripts = {
        'sqli_script.py': '''
# SQL Injection Attack Script
import requests

def sql_injection_scan(target):
    print(f"Scanning {target} for SQL injection vulnerabilities...")
    # SQL injection detection logic would go here
    return "SQLi vulnerabilities found"
''',
        'xss_script.py': '''
# XSS Attack Script
import requests

def xss_scan(target):
    print(f"Scanning {target} for XSS vulnerabilities...")
    # XSS detection logic would go here
    return "XSS vulnerabilities found"
'''
    }
    
    for script_name, content in scripts.items():
        script_path = os.path.join('/app', script_name)
        if not os.path.exists(script_path):
            with open(script_path, 'w') as f:
                f.write(content)

if __name__ == '__main__':
    # Load ML assets on startup
    if load_ml_assets():
        # Create demo scripts
        create_demo_scripts()
        print("[+] Starting Flask application...")
        app.run(host='0.0.0.0', port=5000, debug=True)
    else:
        print("[-] Failed to load ML assets. Cannot start application.")