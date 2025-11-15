import subprocess
import sys
import os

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