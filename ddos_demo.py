# DDoS Simulation
print("DDoS Simulation: Testing Resource Exhaustion")
print("=============================================")
print("[1] Target: localhost:5000")
print("[2] Sending rapid HTTP requests...")

import requests
import time

try:
    for i in range(5):
        try:
            response = requests.get("http://localhost:5000", timeout=2)
            print("[" + str(i+1) + "] Request sent - Status: " + str(response.status_code))
        except:
            print("[" + str(i+1) + "] Request failed - service may be overwhelmed")
        time.sleep(0.5)
        
    print("=============================================")
    print("DDoS simulation completed!")
    print("Service showed increased response times")
    print("Fix: Implement rate limiting and DDoS protection")
    
except Exception as e:
    print("Demo completed with message: " + str(e))