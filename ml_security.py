# ml_security.py
import os
import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

class SecurityMLEngine:
    def __init__(self, model_dir='models'):
        """Initialize the ML engine for security incident detection."""
        self.model_dir = model_dir
        os.makedirs(model_dir, exist_ok=True)
        
        # Path for saved models
        self.anomaly_model_path = os.path.join(model_dir, 'anomaly_detector.joblib')
        self.classifier_model_path = os.path.join(model_dir, 'incident_classifier.joblib')
        
        # Initialize models
        self.anomaly_detector = None
        self.incident_classifier = None
        self.scaler = StandardScaler()
        
        # Load models if they exist
        self._load_models()
        
    def _load_models(self):
        """Load pre-trained models if they exist."""
        try:
            if os.path.exists(self.anomaly_model_path):
                self.anomaly_detector = joblib.load(self.anomaly_model_path)
                print("Anomaly detection model loaded successfully")
            
            if os.path.exists(self.classifier_model_path):
                self.incident_classifier = joblib.load(self.classifier_model_path)
                print("Incident classifier model loaded successfully")
        except Exception as e:
            print(f"Error loading models: {e}")
    
    def train_anomaly_detector(self, cloudtrail_logs, guardduty_findings):
        """
        Train an anomaly detection model using Isolation Forest algorithm.
        
        Args:
            cloudtrail_logs: Pandas DataFrame of normalized CloudTrail logs
            guardduty_findings: Pandas DataFrame of normalized GuardDuty findings
        """
        print("Training anomaly detection model...")
        
        # Prepare features for anomaly detection
        features = self._extract_anomaly_features(cloudtrail_logs, guardduty_findings)
        
        # Scale features
        scaled_features = self.scaler.fit_transform(features)
        
        # Train Isolation Forest model
        self.anomaly_detector = IsolationForest(
            n_estimators=100,
            contamination=0.05,  # Expected proportion of anomalies
            random_state=42
        )
        self.anomaly_detector.fit(scaled_features)
        
        # Save the model
        joblib.dump(self.anomaly_detector, self.anomaly_model_path)
        print("Anomaly detection model trained and saved successfully")
    
    def train_incident_classifier(self, training_data):
        """
        Train a classifier for incident type/severity prediction.
        
        Args:
            training_data: Pandas DataFrame with labeled incident data
        """
        print("Training incident classifier model...")
        
        # Prepare features and target
        X = training_data.drop(['type', 'severity', 'id', 'timestamp', 'status'], axis=1, errors='ignore')
        y_type = training_data['type']
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(X, y_type, test_size=0.2, random_state=42)
        
        # Train Random Forest classifier
        self.incident_classifier = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42
        )
        self.incident_classifier.fit(X_train, y_train)
        
        # Evaluate model
        y_pred = self.incident_classifier.predict(X_test)
        print("Model evaluation:")
        print(classification_report(y_test, y_pred))
        
        # Save the model
        joblib.dump(self.incident_classifier, self.classifier_model_path)
        print("Incident classifier model trained and saved successfully")
    
    def detect_anomalies(self, event_data):
        """
        Detect anomalies in new AWS events.
        
        Args:
            event_data: Dictionary or DataFrame containing event features
            
        Returns:
            is_anomaly: Boolean indicating if the event is anomalous
            anomaly_score: Anomaly score (-1 to 1, lower is more anomalous)
        """
        if self.anomaly_detector is None:
            print("Anomaly detection model not trained yet")
            return False, 0
        
        # Extract and preprocess features
        features = self._preprocess_event(event_data)
        
        # Scale features
        scaled_features = self.scaler.transform(features.reshape(1, -1))
        
        # Predict anomaly
        anomaly_score = self.anomaly_detector.decision_function(scaled_features)[0]
        is_anomaly = self.anomaly_detector.predict(scaled_features)[0] == -1
        
        return is_anomaly, anomaly_score
    
    def classify_incident(self, incident_data):
        """
        Classify the type and predict severity of an incident.
        
        Args:
            incident_data: Dictionary or DataFrame with incident features
            
        Returns:
            incident_type: Predicted incident type
            confidence: Confidence score for the prediction
        """
        if self.incident_classifier is None:
            print("Incident classifier model not trained yet")
            return "Unknown", 0
        
        # Extract and preprocess features
        features = self._preprocess_incident(incident_data)
        
        # Predict incident type
        incident_type = self.incident_classifier.predict(features.reshape(1, -1))[0]
        
        # Get prediction probabilities
        probas = self.incident_classifier.predict_proba(features.reshape(1, -1))[0]
        confidence = max(probas)
        
        return incident_type, confidence
    
    def _extract_anomaly_features(self, cloudtrail_logs, guardduty_findings):
        """
        Extract relevant features for anomaly detection.
        This is a simplified version - in production, you would extract many more features.
        """
        # Example features from CloudTrail
        cloudtrail_features = []
        if not cloudtrail_logs.empty:
            # Group by userIdentity and count actions per user
            user_actions = cloudtrail_logs.groupby('userIdentity.arn').size().reset_index(name='action_count')
            
            # Get unique event names per user
            user_unique_events = cloudtrail_logs.groupby('userIdentity.arn')['eventName'].nunique().reset_index(name='unique_events')
            
            # Count error responses
            error_responses = cloudtrail_logs[cloudtrail_logs['errorCode'].notna()].groupby('userIdentity.arn').size().reset_index(name='error_count')
            
            # Merge features
            cloudtrail_features = user_actions.merge(user_unique_events, on='userIdentity.arn', how='left')
            cloudtrail_features = cloudtrail_features.merge(error_responses, on='userIdentity.arn', how='left')
            cloudtrail_features.fillna(0, inplace=True)
        
        # Example features from GuardDuty
        guardduty_features = []
        if not guardduty_findings.empty:
            guardduty_features = guardduty_findings.groupby('resourceType')['severity'].mean().reset_index(name='avg_severity')
        
        # Combine features (in practice, you'd use more sophisticated feature engineering)
        # This is a placeholder - actual implementation would depend on your data structure
        combined_features = pd.DataFrame({
            'action_count': [10, 20, 5, 100],  # Example data
            'unique_events': [5, 10, 2, 30],   # Example data
            'error_count': [0, 2, 0, 5],       # Example data
            'avg_severity': [0, 3, 7, 0]       # Example data
        })
        
        return combined_features
    
    def _preprocess_event(self, event_data):
        """
        Preprocess a single event for anomaly detection.
        
        Args:
            event_data: Dictionary containing event data
            
        Returns:
            numpy array of features
        """
        # In practice, you'd extract the same features as in training
        # This is a simplified example
        features = np.array([
            event_data.get('action_count', 0),
            event_data.get('unique_events', 0),
            event_data.get('error_count', 0),
            event_data.get('avg_severity', 0)
        ])
        
        return features
    
    def _preprocess_incident(self, incident_data):
        """
        Preprocess incident data for classification.
        
        Args:
            incident_data: Dictionary containing incident data
            
        Returns:
            numpy array of features
        """
        # Extract relevant features for classification
        # This would be customized based on your specific data
        features = np.array([
            incident_data.get('action_count', 0),
            incident_data.get('unique_events', 0),
            incident_data.get('error_count', 0),
            incident_data.get('avg_severity', 0),
            # Add more features as needed
        ])
        
        return features

# Example usage for CloudTrail log analysis
def extract_cloudtrail_features(cloudtrail_logs):
    """
    Extract features from CloudTrail logs for ML analysis.
    
    Args:
        cloudtrail_logs: List of CloudTrail log entries
        
    Returns:
        DataFrame with extracted features
    """
    features = []
    
    for log in cloudtrail_logs:
        # Extract basic information
        event_time = log.get('eventTime')
        event_name = log.get('eventName')
        source_ip = log.get('sourceIPAddress')
        
        # Get user identity information
        user_identity = log.get('userIdentity', {})
        user_type = user_identity.get('type')
        user_name = user_identity.get('userName')
        
        # Extract request parameters (simplified)
        request_params = log.get('requestParameters', {})
        response_elements = log.get('responseElements', {})
        
        # Error information
        error_code = log.get('errorCode')
        error_message = log.get('errorMessage')
        
        # Create feature dictionary
        feature_dict = {
            'eventTime': event_time,
            'eventName': event_name,
            'sourceIPAddress': source_ip,
            'userIdentityType': user_type,
            'userName': user_name,
            'hasError': 1 if error_code else 0,
            # Add more features as needed
        }
        
        features.append(feature_dict)
    
    return pd.DataFrame(features)

# Helper function to generate synthetic training data for demo purposes
def generate_training_data(num_samples=1000):
    """Generate synthetic data for training the ML models."""
    np.random.seed(42)
    
    # Generate normal behavior data
    normal_data = pd.DataFrame({
        'action_count': np.random.poisson(10, size=int(num_samples * 0.8)),
        'unique_events': np.random.poisson(5, size=int(num_samples * 0.8)),
        'error_count': np.random.poisson(1, size=int(num_samples * 0.8)),
        'avg_severity': np.random.uniform(0, 3, size=int(num_samples * 0.8)),
        'type': np.random.choice(['Network', 'Authentication', 'Authorization'], size=int(num_samples * 0.8)),
        'severity': np.random.choice(['Low', 'Medium'], size=int(num_samples * 0.8)),
    })
    
    # Generate anomalous behavior data
    anomaly_data = pd.DataFrame({
        'action_count': np.random.poisson(50, size=int(num_samples * 0.2)),
        'unique_events': np.random.poisson(20, size=int(num_samples * 0.2)),
        'error_count': np.random.poisson(10, size=int(num_samples * 0.2)),
        'avg_severity': np.random.uniform(5, 10, size=int(num_samples * 0.2)),
        'type': np.random.choice(['Security', 'Data', 'Compliance'], size=int(num_samples * 0.2)),
        'severity': np.random.choice(['Medium', 'High'], size=int(num_samples * 0.2)),
    })
    
    # Combine normal and anomalous data
    all_data = pd.concat([normal_data, anomaly_data], ignore_index=True)
    
    # Add timestamp and id columns - use 'h' instead of 'H' for hours frequency
    all_data['timestamp'] = pd.date_range(start='2023-01-01', periods=num_samples, freq='h')
    all_data['id'] = [f'incident-{i}' for i in range(num_samples)]
    all_data['status'] = 'New'
    
    return all_data