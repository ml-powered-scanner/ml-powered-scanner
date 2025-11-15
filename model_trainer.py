import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import f1_score
import sys
import numpy as np

# --- Data Processing Function (Integrated) ---
DATA_PATH = "/data/exploitdb_full.csv" 
SAMPLE_ROWS = 1000 

def preprocess_data():
    """Loads data, samples, and prepares it for training."""
    print(f"[*] Attempting to load and sample data from {DATA_PATH}...")
    
    try:
        # Using the verified column headers for ExploitDB data:
        df = pd.read_csv(DATA_PATH, usecols=['description', 'type', 'vendorId', 'published', 'id']) 
        
        # Sample a small portion (1000 rows) for rapid training
        df = df.sample(n=SAMPLE_ROWS, random_state=42)

        # *** FINAL CORRECTION FOR TypeError ***
        # Fills missing text values (NaN/float) with an empty string so len() works.
        df['description'].fillna('', inplace=True) 
        
        # Create a simplified label based on keywords for training the ML flow
        df['Vulnerability_Type'] = df['type'].apply(
            lambda x: 'XSS' if 'xss' in str(x).lower() else (
                'SQLi' if 'sql' in str(x).lower() else 'None'
            )
        )
        
    except Exception as e:
        # This catch is now only for major structural errors (missing file, wrong final column names)
        print(f"FATAL ERROR: Failed to read CSV or process data.")
        print(f"Original Error: {e}")
        return None, None, None, None
        
    # --- Standard Preprocessing ---
    le = LabelEncoder()
    df['Vulnerability_Numeric'] = le.fit_transform(df['Vulnerability_Type'])
    label_map = dict(zip(le.classes_, le.transform(le.classes_)))
    
    y = df['Vulnerability_Numeric']
    
    # Use the length of the description as the numeric feature 
    X = pd.DataFrame(df.index.to_series().map(lambda x: len(df.loc[x, 'description'])), columns=['Description_Length'])

    feature_names = X.columns.tolist()
    print(f"[+] Data loaded and sampled. Total features: {len(feature_names)}")
    return X, y, feature_names, label_map


# --- Model Training and Saving Function ---
MODEL_PATH = "/app/final_model.joblib" 

def train_and_save_model():
    print("\n[*] Starting Model Training and Saving...")
    
    # 1. Load and Process Data
    X, y, feature_names, label_map = preprocess_data()
    
    if X is None:
        return
        
    # 2. Split Data (Training vs. Testing)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )
    
    # 3. Train the Random Forest Classifier
    rf_model = RandomForestClassifier(n_estimators=100, random_state=42)
    rf_model.fit(X_train, y_train)
    
    # 4. Evaluate 
    y_pred = rf_model.predict(X_test)
    f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
    
    print(f"[+] Model Trained. F1-Score (Weighted): {f1:.4f}")
    
    # 5. Save the Model and Metadata (Critical for integration)
    joblib.dump(rf_model, MODEL_PATH) 
    joblib.dump(feature_names, "/app/feature_names.joblib")
    joblib.dump(label_map, "/app/label_map.joblib")
    
    print(f"[+] Model, Features, and Label Map saved successfully to /app/ directory.")
    
if __name__ == '__main__':
    train_and_save_model()