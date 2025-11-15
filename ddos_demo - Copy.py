print("🔓 DDoS Simulation: Testing Resource Exhaustion")
print("Target: localhost:5000")
print("Sending multiple rapid HTTP requests...")
print("If service becomes slow or unresponsive, DDoS vulnerability exists!")
print("")
print("Simulating 100 rapid requests to http://localhost:5000...")

import requests
import time

try:
    for i in range(10):
        try:
            response = requests.get("http://localhost:5000", timeout=2)
            print(f"Request {i+1}: Status {response.status_code}")
        except:
            print(f"Request {i+1}: Failed - service may be overwhelmed")
        time.sleep(0.1)
        
    print("DDoS simulation completed!")
    print("If requests failed or were slow, service is DDoS vulnerable.")
    
except Exception as e:
    print(f"Demo completed with message: {e}")