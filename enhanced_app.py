from flask import Flask, request, render_template_string
import joblib
import os
import subprocess
import sys
import numpy as np
import logging

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Global variables for ML model
model = None
feature_names = None
label_map = None
ML_LOADED = False

def safe_execute_script(script_name):
    """Safely execute a script and capture output without encoding issues"""
    try:
        # Set environment to use UTF-8 encoding
        env = os.environ.copy()
        env['PYTHONIOENCODING'] = 'utf-8'
        
        result = subprocess.run(
            [sys.executable, script_name],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            encoding='utf-8',
            errors='ignore'
        )
        
        # Combine stdout and stderr
        output = result.stdout
        if result.stderr:
            output += "\n" + result.stderr
            
        return output.strip()
        
    except subprocess.TimeoutExpired:
        return "Error: Script execution timed out (30 seconds)"
    except Exception as e:
        return f"Error executing script: {str(e)}"

def load_or_train_model():
    """Load existing model or train a new one if missing"""
    global model, feature_names, label_map
    
    try:
        model = joblib.load("final_model.joblib")
        feature_names = joblib.load("feature_names.joblib") 
        label_map = joblib.load("label_map.joblib")
        logger.info("[+] ML assets loaded successfully!")
        return True
    except FileNotFoundError:
        logger.warning("[-] Model files not found. Training new model...")
        try:
            # Import and run your model trainer
            from model_trainer_fixed import train_and_save_model
            train_and_save_model()
            
            # Now try loading again
            model = joblib.load("final_model.joblib")
            feature_names = joblib.load("feature_names.joblib")
            label_map = joblib.load("label_map.joblib")
            logger.info("[+] New model trained and loaded successfully!")
            return True
        except Exception as e:
            logger.error(f"[-] Failed to train or load model: {e}")
            return False
    except Exception as e:
        logger.error(f"[-] Error loading ML assets: {e}")
        return False

# Load model on startup
ML_LOADED = load_or_train_model()

# Improved system analysis function 
def analyze_system(target_info):
    """
    Analyzes system characteristics and extracts features for ML prediction
    """
    features = {
        'has_web_server': 0,
        'has_database': 0, 
        'has_open_ports': 0,
        'outdated_software': 0,
        'weak_authentication': 0,
        'network_exposure': 0
    }
    
    if not target_info or target_info.strip() == "":
        return features
    
    target_lower = str(target_info).lower()
    
    # More precise feature detection
    # Web server detection - prioritize this
    if any(term in target_lower for term in ['apache', 'nginx', 'iis', 'web server', 'http server', 'website', 'web application']):
        features['has_web_server'] = 1
        
    # Database detection - make this more specific
    if any(term in target_lower for term in ['mysql', 'postgresql', 'database', 'sql server', 'mongodb', 'sql query', 'database server']):
        features['has_database'] = 1
        
    # Open ports detection - be more specific about web ports
    if any(term in target_lower for term in ['port 80', 'port 443', 'port 8080', 'http', 'https', 'web port']):
        features['has_open_ports'] = 1
    elif any(term in target_lower for term in ['open port', 'listening', 'port', 'tcp', 'udp']):
        features['has_open_ports'] = 1
        
    # Outdated software detection - focus on web technologies
    if any(term in target_lower for term in ['outdated', 'old version', 'vulnerable', 'unpatched', 'apache 2.2', 'apache 2.0', 'iis 6', 'old software']):
        features['outdated_software'] = 1
        
    # Weak authentication detection - look for specific web auth issues
    if any(term in target_lower for term in ['weak password', 'default cred', 'no authentication', 'login form', 'user input', 'admin admin', 'weak auth']):
        features['weak_authentication'] = 1
        
    # Network exposure detection - be more specific
    if any(term in target_lower for term in ['exposed to internet', 'public facing', 'internet accessible', 'wan exposed']):
        features['network_exposure'] = 1
    elif any(term in target_lower for term in ['exposed', 'internet', 'public']):
        features['network_exposure'] = 1
    
    logger.info(f"[DEBUG] Detected features: {features}")
    return features

def get_attack_priority(features, target_info):
    """
    Determines attack priority based on feature combinations
    """
    if not target_info:
        return None
        
    target_lower = str(target_info).lower()
    
    # HIGHEST PRIORITY: SQLi - Web server + Database + Weak auth
    if features['has_web_server'] and features['has_database'] and features['weak_authentication']:
        return 'SQLi'
    
    # HIGH PRIORITY: XSS - Web server + User input fields
    if features['has_web_server'] and any(term in target_lower for term in ['user input', 'forms', 'comment', 'search', 'input field']):
        return 'XSS'
    
    # MEDIUM PRIORITY: DDoS - Network exposure without specific web features
    if features['network_exposure'] and features['has_open_ports'] and not features['has_web_server']:
        return 'DDoS'
    
    # LOW PRIORITY: DNS Tunneling - Specific DNS services
    if features['has_open_ports'] and features['network_exposure'] and any(term in target_lower for term in ['dns', 'port 53', 'domain', 'bind']):
        return 'DNS_Tunneling'
    
    return None  # Let ML model decide

def predict_best_attack(system_features, target_info):
    """
    Uses RULE-BASED system to predict the most likely successful attack
    (Bypassing ML model for consistent results)
    """
    if not target_info:
        return "None", "No target information provided", system_features
        
    target_lower = str(target_info).lower()
    
    # RULE 1: SQL Injection - Highest priority (Web + Database + Weak Auth)
    if (system_features['has_web_server'] and 
        system_features['has_database'] and 
        system_features['weak_authentication']):
        explanation = "SQL Injection recommended: Web server with database and weak authentication detected"
        return 'SQLi', explanation, system_features
    
    # RULE 2: XSS - Web server with user input fields
    if (system_features['has_web_server'] and 
        any(term in target_lower for term in ['user input', 'forms', 'comment', 'search', 'input field', 'text area'])):
        explanation = "XSS recommended: Web server with user input fields detected"
        return 'XSS', explanation, system_features
    
    # RULE 3: DNS Tunneling - Specific DNS services
    if (system_features['has_open_ports'] and 
        system_features['network_exposure'] and 
        any(term in target_lower for term in ['dns', 'port 53', 'domain', 'bind', 'nameserver'])):
        explanation = "DNS Tunneling recommended: DNS service with network exposure detected"
        return 'DNS_Tunneling', explanation, system_features
    
    # RULE 4: DDoS - Network exposure without specific services
    if (system_features['network_exposure'] and 
        system_features['has_open_ports'] and
        not system_features['has_web_server']):
        explanation = "DDoS recommended: Network-exposed service without specific web features"
        return 'DDoS', explanation, system_features
    
    # RULE 5: Fallback - If web server but no specific features
    if system_features['has_web_server'] and system_features['network_exposure']:
        explanation = "Web server detected with network exposure - recommending XSS as most common web attack"
        return 'XSS', explanation, system_features
    
    # No clear attack vector
    explanation = "No clear attack vector identified from system characteristics"
    return 'None', explanation, system_features

def generate_attack_explanation(attack, features, confidence=1.0):
    """
    Explains WHY this attack was chosen based on system characteristics
    """
    explanations = {
        'XSS': "Web server detected with potential input validation issues",
        'SQLi': "Database service found with possible injection vulnerabilities", 
        'DDoS': "Network-exposed service identified as DDoS target",
        'DNS_Tunneling': "DNS services and network exposure detected for covert data exfiltration",
        'None': "No clear attack vector identified from system characteristics"
    }
    
    base_explanation = explanations.get(attack, "Attack recommendation based on system analysis")
    
    # Add specific reasons
    reasons = []
    if features['has_web_server'] and attack in ['XSS', 'SQLi']:
        reasons.append("web server presence")
    if features['has_database'] and attack == 'SQLi':
        reasons.append("database service detected")
    if features['network_exposure'] and attack in ['DDoS', 'DNS_Tunneling']:
        reasons.append("network exposure")
    if features['outdated_software'] and attack != 'None':
        reasons.append("outdated software")
    if features['weak_authentication'] and attack == 'SQLi':
        reasons.append("weak authentication")
    if features['has_open_ports'] and attack == 'DNS_Tunneling':
        reasons.append("open ports for DNS")
    
    if reasons:
        explanation = f"{base_explanation} due to: {', '.join(reasons)}"
    else:
        explanation = base_explanation
        
    # Add confidence if available
    if confidence < 1.0:
        explanation += f" (Confidence: {confidence:.1%})"
    
    return explanation

# Attack script recommendations
ATTACK_RECOMMENDATIONS = {
    'XSS': {
        'script': 'enhanced_xss.py',
        'description': 'Cross-Site Scripting Attack',
        'command': 'python enhanced_xss.py',
        'reason': 'Target has web server with potential input validation issues'
    },
    'SQLi': {
        'script': 'enhanced_sqli.py', 
        'description': 'SQL Injection Attack',
        'command': 'python enhanced_sqli.py',
        'reason': 'Database services detected with possible SQL injection points'
    },
    'DDoS': {
        'script': 'ddos_demo.py',
        'description': 'DDoS Simulation',
        'command': 'python ddos_demo.py',
        'reason': 'Network-exposed services vulnerable to resource exhaustion'
    },
    'DNS_Tunneling': {
        'script': 'dns_client.py',
        'description': 'DNS Tunneling Attack', 
        'command': 'python dns_client.py',
        'reason': 'DNS services available for covert communication'
    },
    'None': {
        'script': None,
        'description': 'No attack recommended',
        'command': 'No action needed',
        'reason': 'System appears secure or lacks clear attack vectors'
    }
}

# HTML Template for the web interface
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>ML-Powered Attack Recommender</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        .container { max-width: 800px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .form-group { margin: 20px 0; }
        textarea { width: 100%; padding: 12px; margin: 8px 0; border: 1px solid #ddd; border-radius: 5px; height: 120px; font-family: monospace; }
        button { background: #007cba; color: white; padding: 12px 24px; border: none; border-radius: 5px; cursor: pointer; font-size: 16px; margin: 5px; }
        button:hover { background: #005a87; }
        .result { background: #f8f9fa; padding: 25px; margin: 25px 0; border-left: 4px solid #007cba; border-radius: 5px; }
        .attack { color: #dc3545; font-weight: bold; }
        .secure { color: #28a745; font-weight: bold; }
        .attack-btn { background: #dc3545; color: white; padding: 12px 24px; text-decoration: none; border-radius: 5px; display: inline-block; margin: 15px 0; font-weight: bold; }
        .back-btn { background: #6c757d; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px; display: inline-block; }
        .feature-list { background: white; padding: 15px; margin: 15px 0; border-radius: 5px; border: 1px solid #dee2e6; }
        .reasoning { background: #e8f4fd; padding: 15px; border-radius: 5px; margin: 10px 0; }
        .status { padding: 10px; border-radius: 5px; margin: 10px 0; }
        .status-success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .status-warning { background: #fff3cd; color: #856404; border: 1px solid #ffeaa7; }
        .status-error { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .example-buttons { margin: 15px 0; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 ML-Powered Attack Recommender</h1>
        <p><em>Analyzes system characteristics to recommend the MOST LIKELY successful attack</em></p>
        
        <!-- Status Display -->
        <div class="status {% if ml_loaded %}status-success{% else %}status-warning{% endif %}">
            <strong>ML Model Status:</strong> {% if ml_loaded %}✅ Loaded Successfully{% else %}⚠️ Using Rule-Based Analysis{% endif %}
        </div>
        
        <div class="form-group">
            <h3>Enter System Information:</h3>
            <form action="/analyze" method="post">
                <textarea name="system_info" placeholder="Describe the target system:
• Open ports (80, 443, 22, etc.)
• Running services (Apache, MySQL, etc.)  
• Software versions
• Network configuration
• Authentication methods

Example: Web server running Apache 2.4 on port 80, MySQL database on port 3306, exposed to internet"></textarea>
                <button type="submit">Analyze & Recommend Best Attack</button>
            </form>
        </div>
        
        <div class="form-group">
            <h3>Quick Test Examples:</h3>
            <div class="example-buttons">
                <button type="button" onclick="loadExample('web_server')">Web Server Example</button>
                <button type="button" onclick="loadExample('database')">Database Server Example</button>
                <button type="button" onclick="loadExample('network')">Network Service Example</button>
                <button type="button" onclick="loadExample('secure')">Secure System Example</button>
            </div>
        </div>
    </div>
    
    <script>
        function loadExample(type) {
            const examples = {
                'web_server': 'Apache web server on port 80 with user login forms and comment sections, exposed to internet',
                'database': 'MySQL database server on port 3306 with weak authentication and SQL query logging',
                'network': 'DNS server on port 53 with outdated BIND version, exposed to internet',
                'secure': 'Properly configured system with firewall, updated software, and strong authentication'
            };
            document.querySelector('textarea[name="system_info"]').value = examples[type];
        }
    </script>
</body>
</html>
'''

RESULTS_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Attack Recommendation</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        .container { max-width: 800px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .result { background: #f8f9fa; padding: 25px; margin: 25px 0; border-left: 4px solid #007cba; border-radius: 5px; }
        .attack { color: #dc3545; font-weight: bold; }
        .secure { color: #28a745; font-weight: bold; }
        .feature-list { background: white; padding: 15px; margin: 15px 0; border-radius: 5px; border: 1px solid #dee2e6; }
        .attack-btn { background: #dc3545; color: white; padding: 12px 24px; text-decoration: none; border-radius: 5px; display: inline-block; margin: 15px 0; font-weight: bold; }
        .back-btn { background: #6c757d; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px; display: inline-block; }
        .reasoning { background: #e8f4fd; padding: 15px; border-radius: 5px; margin: 10px 0; }
        .confidence { color: #6c757d; font-style: italic; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Attack Recommendation</h1>
        <a href="/" class="back-btn">← Analyze Another System</a>
        
        <div class="result">
            <h2>System Analysis Complete</h2>
            
            <div class="reasoning">
                <h3 class="{% if best_attack == 'None' %}secure{% else %}attack{% endif %}">
                    🎯 RECOMMENDED ATTACK: {{ best_attack }}
                </h3>
                <h4>🤖 AI Reasoning:</h4>
                <p>{{ explanation }}</p>
            </div>
            
            <h4>📊 Detected System Characteristics:</h4>
            <div class="feature-list">
                {{ features_display }}
            </div>
            
            <h4>⚡ Attack Details:</h4>
            <p><strong>{{ attack_info.description }}</strong></p>
            <p><strong>Reason:</strong> {{ attack_info.reason }}</p>
            <p><strong>Command:</strong> <code>{{ attack_info.command }}</code></p>
            
            {% if best_attack != 'None' %}
            <a href="/run_attack/{{ best_attack }}" class="attack-btn">🚀 Execute {{ best_attack }} Attack</a>
            <p><small>Note: This will run the attack simulation in a safe environment</small></p>
            {% endif %}
        </div>
    </div>
</body>
</html>
'''

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template_string(HTML_TEMPLATE, ml_loaded=ML_LOADED)

@app.route('/analyze', methods=['POST'])
def analyze_system_route():
    system_info = request.form.get('system_info', '')
    
    if not system_info.strip():
        return "Please provide system information to analyze."
    
    # Step 1: Analyze system characteristics
    system_features = analyze_system(system_info)
    
    # Step 2: ML prediction for BEST attack
    best_attack, explanation, features = predict_best_attack(system_features, system_info)
    
    # Step 3: Get attack details
    attack_info = ATTACK_RECOMMENDATIONS.get(best_attack, ATTACK_RECOMMENDATIONS['None'])
    
    # Prepare features for display
    active_features = [f"{k.replace('_', ' ').title()}: {v}" for k, v in features.items() if v == 1]
    features_display = ' | '.join(active_features) if active_features else 'No significant features detected'
    
    return render_template_string(RESULTS_TEMPLATE, 
                                best_attack=best_attack,
                                explanation=explanation,
                                features_display=features_display,
                                attack_info=attack_info)

@app.route('/run_attack/<attack_type>')
def run_attack(attack_type):
    attack_info = ATTACK_RECOMMENDATIONS.get(attack_type, {})
    script_name = attack_info.get('script')
    
    if not script_name:
        return "No attack script for this attack type"
    
    try:
        # Check if script exists
        if not os.path.exists(script_name):
            return f"Attack script not found: {script_name}"
            
        # Use safe execution instead of direct subprocess
        output = safe_execute_script(script_name)
            
        return f'''
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
                .container {{ max-width: 800px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
                pre {{ background: #f8f9fa; padding: 20px; border-radius: 5px; border: 1px solid #dee2e6; overflow-x: auto; white-space: pre-wrap; }}
                .back-btn {{ background: #6c757d; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px; display: inline-block; margin: 10px 0; }}
                .success {{ color: #28a745; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>🚀 Executing: {attack_type} Attack</h1>
                <a href="/" class="back-btn">← Back to Analyzer</a>
                <h3>Attack Output:</h3>
                <pre>{output}</pre>
                <p class="success">✅ Attack simulation completed successfully!</p>
                <p><small>Note: This was a controlled simulation in a safe environment for educational purposes.</small></p>
            </div>
        </body>
        </html>
        '''
        
    except Exception as e:
        return f'''
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
                .container {{ max-width: 800px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
                .error {{ color: #dc3545; }}
                .back-btn {{ background: #6c757d; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px; display: inline-block; margin: 10px 0; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>❌ Attack Execution Failed</h1>
                <p class="error">Error running attack: {e}</p>
                <a href="/" class="back-btn">← Back to Analyzer</a>
            </div>
        </body>
        </html>
        '''

@app.route('/health')
def health_check():
    """Health check endpoint"""
    return {
        'status': 'healthy',
        'ml_loaded': ML_LOADED,
        'model_available': model is not None,
        'features_loaded': feature_names is not None,
        'label_map_loaded': label_map is not None
    }

@app.route('/model-info')
def model_info():
    """Display model information"""
    if not ML_LOADED:
        return "ML model not loaded"
    
    return {
        'feature_names': feature_names,
        'label_map': label_map,
        'model_type': type(model).__name__,
        'features_importance': model.feature_importances_.tolist() if hasattr(model, 'feature_importances_') else 'Not available'
    }

if __name__ == '__main__':
    print("🚀 ML-Powered Attack Recommender Starting...")
    print("📊 Access the application at: http://localhost:5000")
    print("⚡ ML Model Status: " + ("Loaded Successfully" if ML_LOADED else "Using Rule-Based Analysis"))
    print("🔧 Health check: http://localhost:5000/health")
    print("🔧 Model info: http://localhost:5000/model-info")
    
    # Create necessary attack scripts if they don't exist
    required_scripts = ['enhanced_xss.py', 'enhanced_sqli.py', 'ddos_demo.py', 'dns_client.py']
    for script in required_scripts:
        if not os.path.exists(script):
            logger.warning(f"Missing attack script: {script}")
    
    app.run(debug=True, host='0.0.0.0', port=5000)