import subprocess
import re
import json

def scan_target(target_ip):
    """
    Simulates reconnaissance by scanning the target for open ports and services
    Returns features for the ML model
    """
    print(f"[*] Scanning target: {target_ip}")
    
    # For demo purposes, we'll simulate the scan results
    # In a real scenario, you'd use python-nmap or subprocess to run actual nmap
    
    # Simulated scan results based on common web server configurations
    simulated_features = {
        'Open_Port_80': 1,      # HTTP port open
        'Open_Port_443': 0,     # HTTPS port closed
        'Open_Port_22': 0,      # SSH port closed
        'Open_Port_21': 0,      # FTP port closed
        'Open_Port_445': 0,     # SMB port closed
        'Open_Port_3389': 0,    # RDP port closed
        'Service_Apache': 1,    # Apache web server detected
        'Service_IIS': 0,       # IIS not detected
        'Service_MySQL': 0,     # MySQL not detected
        'OS_Linux': 1,          # Linux OS detected
        'OS_Windows': 0,        # Windows OS not detected
        'Apache_Version_Outdated': 1  # Outdated Apache version
    }
    
    print("[+] Reconnaissance completed")
    return simulated_features

def extract_features_from_scan(scan_results):
    """
    Converts scan results into feature array for ML model
    """
    feature_names = [
        'Open_Port_80', 'Open_Port_443', 'Open_Port_22', 
        'Open_Port_21', 'Open_Port_445', 'Open_Port_3389',
        'Service_Apache', 'Service_IIS', 'Service_MySQL',
        'OS_Linux', 'OS_Windows', 'Apache_Version_Outdated'
    ]
    
    features = [scan_results.get(feature, 0) for feature in feature_names]
    return features, feature_names

if __name__ == '__main__':
    # Test the reconnaissance
    target = "web_victim"
    scan_results = scan_target(target)
    features, feature_names = extract_features_from_scan(scan_results)
    
    print(f"Scan Results: {scan_results}")
    print(f"Features: {features}")
    print(f"Feature Names: {feature_names}")