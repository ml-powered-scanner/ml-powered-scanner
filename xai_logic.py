import numpy as np

# --- SIMULATED DATA (Person 1's inputs) ---
# These feature names must match the order of the importances array below
FEATURE_NAMES = ['Open_Port_80', 'Apache_v2.2_outdated', 'Open_Port_445', 'OS_Windows']

# Mock Model (Simulate feature importances from the ML model)
class MockModel:
    def __init__(self):
        # 0.45 importance for Port 80, 0.35 for outdated Apache, etc.
        self.feature_importances_ = np.array([0.45, 0.35, 0.10, 0.10]) 
MOCK_MODEL = MockModel()
# -------------------------------------------

def generate_xai_explanation(model, prediction_label, feature_names):
    """Generates a human-readable explanation for the model's prediction."""

    importances = model.feature_importances_
    feature_ranking = sorted(zip(feature_names, importances), key=lambda x: x[1], reverse=True)
    top_features = feature_ranking[:3] # Select the Top 3

    explanation_parts = []

    for feature, score in top_features:
        if score > 0.05: # Only include features that matter
            # Translate code names to human-readable phrases
            if 'Apache_v2.2' in feature:
                explanation_parts.append("an outdated Apache web server")
            elif 'Port_80' in feature:
                explanation_parts.append("an open web port (80)")
            elif 'Port_445' in feature:
                explanation_parts.append("an open SMB port (445)")

    # Construct the final sentence
    reasoning = f"The model predicted **{prediction_label}** based on: "
    reasoning += ", ".join(explanation_parts) + "."

    return reasoning, top_features

# Example Usage
if __name__ == '__main__':
    prediction = "SQL Injection" 
    explanation, top_features = generate_xai_explanation(MOCK_MODEL, prediction, FEATURE_NAMES)
    print("Prediction:", prediction)
    print("Explanation:", explanation)