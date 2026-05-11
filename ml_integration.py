# ml_integration.py - This file shows how to integrate the ML components with the existing app

import json
import datetime
import pandas as pd
from ml_security import SecurityMLEngine, generate_training_data

# Initialize the ML engine
ml_engine = SecurityMLEngine()

# Function to train models with synthetic data for demonstration
def train_models_with_demo_data():
    """Train ML models with synthetic data for demonstration purposes."""
    print("Training ML models with synthetic data...")
    
    # Generate synthetic training data
    training_data = generate_training_data(num_samples=2000)
    
    # Get the number of samples for consistency
    num_samples = len(training_data)
    
    # Create event names list with the exact length needed
    event_names = []
    events = ['EC2_CreateInstance', 'S3_PutObject', 'IAM_CreateUser']
    for i in range(num_samples):
        event_names.append(events[i % len(events)])
    
    # Simulate CloudTrail logs and GuardDuty findings for anomaly detection
    cloudtrail_logs = pd.DataFrame({
        'userIdentity.arn': training_data['id'],
        'eventName': event_names,
        'errorCode': [None] * num_samples
    })
    
    # Create resource types list with the exact length needed
    resource_types = []
    resources = ['Instance', 'S3Bucket', 'IAMUser']
    for i in range(num_samples):
        resource_types.append(resources[i % len(resources)])
    
    guardduty_findings = pd.DataFrame({
        'resourceType': resource_types,
        'severity': training_data['avg_severity']
    })
    
    # Train the models
    ml_engine.train_anomaly_detector(cloudtrail_logs, guardduty_findings)
    ml_engine.train_incident_classifier(training_data)
    
    print("ML models trained successfully!")

# Modify the IncidentManager class to integrate ML-based detection
class MLEnhancedIncidentManager:
    """
    Enhanced version of IncidentManager that integrates ML capabilities.
    This class extends the original IncidentManager with ML-based detection and classification.
    """
    def __init__(self, original_incident_manager, ml_engine):
        """
        Initialize with an existing IncidentManager instance and ML engine.
        
        Args:
            original_incident_manager: The original IncidentManager instance
            ml_engine: SecurityMLEngine instance for ML-based detection
        """
        self.incident_manager = original_incident_manager
        self.ml_engine = ml_engine
    
    def add_incident(self, incident):
        """
        Add incident with ML-based enhancement.
        
        Args:
            incident: Dictionary containing incident data
            
        Returns:
            incident_id: ID of the added incident
        """
        # Extract features for ML analysis
        event_data = self._extract_event_features(incident)
        
        # Use ML to detect if this is truly anomalous
        is_anomaly, anomaly_score = self.ml_engine.detect_anomalies(event_data)
        
        # If it's not anomalous and has medium/low severity, we might want to adjust or filter
        if not is_anomaly and incident.get('severity') != 'High':
            # Lower severity or add ML confidence information
            if incident.get('severity') == 'Medium' and anomaly_score > 0.5:
                incident['severity'] = 'Low'
                incident['description'] = f"[ML ADJUSTED: Low confidence] {incident.get('description', '')}"
        
        # For detected anomalies, we might want to escalate
        if is_anomaly and anomaly_score < -0.7 and incident.get('severity') == 'Medium':
            incident['severity'] = 'High'
            incident['description'] = f"[ML ESCALATED: Strong anomaly] {incident.get('description', '')}"
        
        # Add ML metadata to the incident details
        if 'details' in incident:
            try:
                details = json.loads(incident['details'])
                details['ml_analysis'] = {
                    'is_anomaly': is_anomaly,
                    'anomaly_score': float(anomaly_score),
                    'analysis_time': datetime.datetime.now().isoformat()
                }
                incident['details'] = json.dumps(details)
            except Exception as e:
                print(f"Error adding ML metadata to incident: {e}")
        
        # Use original incident manager to add the incident
        return self.incident_manager.add_incident(incident)
    
    def _extract_event_features(self, incident):
        """
        Extract features from an incident for ML analysis.
        
        Args:
            incident: Dictionary containing incident data
            
        Returns:
            event_features: Dictionary of features for ML analysis
        """
        # Basic features
        features = {
            'action_count': 1,  # Default for a single event
            'unique_events': 1,  # Default for a single event
            'error_count': 0    # Default - no errors
        }
        
        # Extract severity as a numeric value
        severity_map = {'Low': 1, 'Medium': 5, 'High': 10}
        features['avg_severity'] = severity_map.get(incident.get('severity'), 0)
        
        # Add more sophisticated feature extraction based on the incident type and details
        if incident.get('source') == 'EC2':
            features['action_count'] = 5  # Assume more activity with EC2
        elif incident.get('source') == 'GuardDuty':
            features['avg_severity'] = features['avg_severity'] * 1.5  # Weight GuardDuty findings higher
        
        # Extract information from details if available
        if 'details' in incident:
            try:
                details = json.loads(incident['details'])
                
                # Look for specific indicators in the details
                if 'public' in str(details).lower():
                    features['action_count'] += 3  # Public resources are more concerning
                
                if 'malicious' in str(details).lower() or 'unauthorized' in str(details).lower():
                    features['error_count'] += 2  # Potential attack indicators
                
            except Exception as e:
                print(f"Error extracting features from incident details: {e}")
        
        return features
    
    # Delegate other methods to the original incident manager
    def get_incident(self, incident_id):
        return self.incident_manager.get_incident(incident_id)
    
    def get_all_incidents(self):
        return self.incident_manager.get_all_incidents()
    
    def update_incident(self, incident_id, update_data):
        return self.incident_manager.update_incident(incident_id, update_data)
    
    def save_incidents(self):
        return self.incident_manager.save_incidents()

# Function to enhance check_unusual_activity with ML capabilities
def ml_enhanced_check_unusual_activity(original_check_function, ml_incident_manager):
    """
    Create an ML-enhanced version of the check_unusual_activity function.
    
    Args:
        original_check_function: The original check_unusual_activity function
        ml_incident_manager: Instance of MLEnhancedIncidentManager
        
    Returns:
        new_function: Enhanced function with ML capabilities
    """
    def enhanced_check_function():
        # Call the original function first
        original_check_function()
        
        try:
            # Additional ML-specific checks
            # Check for patterns across multiple incidents that might indicate a coordinated attack
            all_incidents = ml_incident_manager.get_all_incidents()
            
            # Skip if not enough incidents
            if len(all_incidents) < 3:
                return
            
            # Look for temporal patterns (e.g., multiple incidents in short time)
            recent_incidents = [
                inc for inc in all_incidents 
                if inc.get('status') != 'Resolved' and 
                   datetime.datetime.fromisoformat(inc.get('timestamp', '')) > 
                   (datetime.datetime.now() - datetime.timedelta(hours=1))
            ]
            
            # If we have multiple recent incidents, check for patterns
            if len(recent_incidents) >= 3:
                # Extract sources
                sources = [inc.get('source') for inc in recent_incidents]
                
                # If incidents come from multiple sources, might be a coordinated attack
                if len(set(sources)) >= 3:
                    ml_incident_manager.add_incident({
                        'type': 'Security',
                        'source': 'ML-Analysis',
                        'severity': 'High',
                        'description': 'Possible coordinated attack detected across multiple AWS services',
                        'details': json.dumps({
                            'related_incidents': [inc.get('id') for inc in recent_incidents],
                            'affected_services': list(set(sources)),
                            'detection_method': 'ML temporal pattern analysis'
                        })
                    })
        except Exception as e:
            print(f"Error in ML-enhanced activity check: {e}")
    
    return enhanced_check_function