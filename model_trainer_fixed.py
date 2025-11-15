import joblib 
import pandas as pd 
from sklearn.ensemble import RandomForestClassifier 
from sklearn.model_selection import train_test_split 
from sklearn.preprocessing import LabelEncoder 
from sklearn.metrics import f1_score 
import numpy as np 

# Create BETTER synthetic dataset that matches our feature detection
def create_balanced_dataset():
    """Creates a balanced dataset that matches our feature patterns"""
    print("[*] Creating IMPROVED training dataset...")
    
    # Define clear attack profiles based on our feature combinations
    attack_profiles = {
        'XSS': {
            'has_web_server': 1, 'has_database': 0, 'has_open_ports': 1,
            'outdated_software': 1, 'weak_authentication': 0, 'network_exposure': 1
        },
        'SQLi': {
            'has_web_server': 1, 'has_database': 1, 'has_open_ports': 1,
            'outdated_software': 1, 'weak_authentication': 1, 'network_exposure': 1
        },
        'DDoS': {
            'has_web_server': 0, 'has_database': 0, 'has_open_ports': 1,
            'outdated_software': 0, 'weak_authentication': 0, 'network_exposure': 1
        },
        'DNS_Tunneling': {
            'has_web_server': 0, 'has_database': 0, 'has_open_ports': 1,
            'outdated_software': 1, 'weak_authentication': 0, 'network_exposure': 1
        },
        'None': {
            'has_web_server': 0, 'has_database': 0, 'has_open_ports': 0,
            'outdated_software': 0, 'weak_authentication': 0, 'network_exposure': 0
        }
    }
    
    # Create more samples with some randomness
    samples_per_class = 100
    data = []
    
    for attack_type, profile in attack_profiles.items():
        for i in range(samples_per_class):
            # Add some realistic randomness (10% chance to flip features)
            sample = profile.copy()
            for feature in sample:
                if np.random.random() < 0.1:  # 10% chance to flip feature
                    sample[feature] = 1 - sample[feature]
            sample['attack_type'] = attack_type
            data.append(sample)
    
    df = pd.DataFrame(data)
    return df

def preprocess_data(): 
    """Prepares the balanced dataset for training."""
    
    # Create improved dataset
    df = create_balanced_dataset()
    
    # --- Preprocessing --- 
    le = LabelEncoder() 
    df['Vulnerability_Numeric'] = le.fit_transform(df['attack_type']) 
    label_map = dict(zip(le.classes_, le.transform(le.classes_))) 
 
    y = df['Vulnerability_Numeric'] 
 
    # Feature columns (exclude the target)
    feature_columns = ['has_web_server', 'has_database', 'has_open_ports', 
                      'outdated_software', 'weak_authentication', 'network_exposure']
    X = df[feature_columns]
 
    feature_names = X.columns.tolist() 
    print(f"[+] Improved dataset created. Total features: {len(feature_names)}")
    print(f"[+] Classes distribution: {df['attack_type'].value_counts().to_dict()}") 
    return X, y, feature_names, label_map 
 
# --- Model Training and Saving Function --- 
MODEL_PATH = "final_model.joblib" 
 
def train_and_save_model(): 
    print("\n[*] Starting IMPROVED Model Training...") 
 
    # 1. Load and Process Data 
    X, y, feature_names, label_map = preprocess_data() 
 
    # 2. Split Data (Training vs. Testing) 
    X_train, X_test, y_train, y_test = train_test_split( 
        X, y, test_size=0.3, random_state=42, stratify=y 
    ) 
 
    # 3. Train the Random Forest Classifier with better parameters
    rf_model = RandomForestClassifier(
        n_estimators=200, 
        random_state=42,
        max_depth=10,
        min_samples_split=5
    ) 
    rf_model.fit(X_train, y_train) 
 
    # 4. Evaluate 
    y_pred = rf_model.predict(X_test) 
    f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0) 
 
    print(f"[+] Model Trained. F1-Score (Weighted): {f1:.4f}") 
    print(f"[+] Available attacks: {label_map}") 
 
    # 5. Save the Model and Metadata 
    joblib.dump(rf_model, MODEL_PATH) 
    joblib.dump(feature_names, "feature_names.joblib") 
    joblib.dump(label_map, "label_map.joblib") 
 
    print(f"[+] IMPROVED Model saved successfully!") 
 
if __name__ == '__main__': 
    train_and_save_model()