# main.py
import os
import json
import boto3
import datetime
import time
import dash
import dash_bootstrap_components as dbc
from dash import dcc, html, Input, Output, State, dash_table
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from flask import Flask
from apscheduler.schedulers.background import BackgroundScheduler
from dotenv import load_dotenv

# Import ML components
from ml_security import SecurityMLEngine, generate_training_data
from ml_integration import MLEnhancedIncidentManager, ml_enhanced_check_unusual_activity, train_models_with_demo_data
from ml_dashboard import create_ml_components, register_ml_callbacks

# Load environment variables
load_dotenv()

# Configuration
AWS_REGION = os.getenv('AWS_REGION', 'us-east-1')
LOG_FILE = 'incident_logs.json'
MAX_INCIDENTS = 50  # Limit to stay within free tier constraints

# Initialize AWS clients
try:
    # Use environment variables or IAM role for authentication
    cloudwatch = boto3.client('cloudwatch', region_name=AWS_REGION)
    ec2 = boto3.client('ec2', region_name=AWS_REGION)
    cloudtrail = boto3.client('cloudtrail', region_name=AWS_REGION)
    guardduty = boto3.client('guardduty', region_name=AWS_REGION)
except Exception as e:
    print(f"AWS client initialization error: {e}")

# Incident storage
class IncidentManager:
    def __init__(self, log_file=LOG_FILE):
        self.log_file = log_file
        self.incidents = self._load_incidents()
        
    def _load_incidents(self):
        try:
            if os.path.exists(self.log_file):
                with open(self.log_file, 'r') as f:
                    return json.load(f)
            return []
        except Exception as e:
            print(f"Error loading incidents: {e}")
            return []
    
    def save_incidents(self):
        try:
            with open(self.log_file, 'w') as f:
                json.dump(self.incidents, f)
        except Exception as e:
            print(f"Error saving incidents: {e}")
    
    def add_incident(self, incident):
        timestamp = datetime.datetime.now().isoformat()
        incident['timestamp'] = timestamp
        incident['status'] = 'New'
        incident['id'] = str(int(time.time() * 1000))
        
        self.incidents.insert(0, incident)
        
        # Limit the number of stored incidents to stay within free tier limits
        if len(self.incidents) > MAX_INCIDENTS:
            self.incidents = self.incidents[:MAX_INCIDENTS]
            
        self.save_incidents()
        return incident['id']
    
    def update_incident(self, incident_id, update_data):
        for idx, incident in enumerate(self.incidents):
            if incident['id'] == incident_id:
                self.incidents[idx].update(update_data)
                self.save_incidents()
                return True
        return False
    
    def get_incident(self, incident_id):
        for incident in self.incidents:
            if incident['id'] == incident_id:
                return incident
        return None
    
    def get_all_incidents(self):
        return self.incidents

# Initialize incident manager
incident_manager = IncidentManager()

# Initialize ML engine
ml_engine = SecurityMLEngine()

# Train models with demo data (in production, you would use real data)
train_models_with_demo_data()

# Enhance the incident manager with ML capabilities
ml_incident_manager = MLEnhancedIncidentManager(incident_manager, ml_engine)

# Replace the original incident manager with the ML-enhanced version
incident_manager = ml_incident_manager

# AWS Monitoring Functions
def check_unusual_activity():
    try:
        # Check for unusual EC2 activity
        response = ec2.describe_instances()
        for reservation in response['Reservations']:
            for instance in reservation['Instances']:
                # Example: Flag instances with unusual security groups
                for sg in instance['SecurityGroups']:
                    if 'public' in sg['GroupName'].lower():
                        incident_manager.add_incident({
                            'type': 'Security',
                            'source': 'EC2',
                            'severity': 'Medium',
                            'description': f"Instance {instance['InstanceId']} has potentially insecure security group: {sg['GroupName']}",
                            'details': json.dumps(sg, default=str)
                        })
    except Exception as e:
        print(f"Error checking EC2 activity: {e}")

def check_guardduty_findings():
    try:
        # Check if GuardDuty is enabled and fetch findings
        detectors = guardduty.list_detectors()
        
        if detectors.get('DetectorIds'):
            for detector_id in detectors['DetectorIds']:
                findings = guardduty.list_findings(DetectorId=detector_id, MaxResults=10)
                
                if findings.get('FindingIds'):
                    finding_details = guardduty.get_findings(
                        DetectorId=detector_id,
                        FindingIds=findings['FindingIds']
                    )
                    
                    for finding in finding_details.get('Findings', []):
                        incident_manager.add_incident({
                            'type': 'Security',
                            'source': 'GuardDuty',
                            'severity': finding.get('Severity', 0) > 5 and 'High' or 'Medium',
                            'description': finding.get('Title', 'GuardDuty Finding'),
                            'details': json.dumps({
                                'finding_id': finding.get('Id'),
                                'description': finding.get('Description'),
                                'resource': finding.get('Resource', {})
                            }, default=str)
                        })
    except Exception as e:
        print(f"Error checking GuardDuty findings: {e}")

def check_billing_thresholds():
    try:
        # This is a simple example - a real implementation would use the AWS Cost Explorer API
        # but that requires additional permissions and might exceed free tier
        # Here we just create a mock incident for demonstration
        
        # In a real system, you would check actual billing data:
        # client = boto3.client('ce')
        # response = client.get_cost_and_usage(...)
        
        # For demo purposes:
        if not any(i['source'] == 'Billing' for i in incident_manager.get_all_incidents()):
            incident_manager.add_incident({
                'type': 'Cost',
                'source': 'Billing',
                'severity': 'Low',
                'description': 'Demo billing alert - usage approaching free tier limits',
                'details': json.dumps({
                    'service': 'EC2',
                    'current_usage': '80%',
                    'threshold': '85%',
                    'note': 'This is a demo incident. In production, use AWS Cost Explorer API.'
                })
            })
    except Exception as e:
        print(f"Error checking billing thresholds: {e}")

# Enhance check_unusual_activity with ML capabilities
original_check_unusual_activity = check_unusual_activity
check_unusual_activity = ml_enhanced_check_unusual_activity(original_check_unusual_activity, ml_incident_manager)

# Start background scheduler
scheduler = BackgroundScheduler()
scheduler.add_job(check_unusual_activity, 'interval', minutes=15)
scheduler.add_job(check_guardduty_findings, 'interval', minutes=30)
scheduler.add_job(check_billing_thresholds, 'interval', hours=12)
scheduler.start()

# Create Flask and Dash app
server = Flask(__name__)
app = dash.Dash(__name__, server=server, external_stylesheets=[dbc.themes.BOOTSTRAP])

# Get ML dashboard components
ml_components = create_ml_components()

# Define the dashboard layout
app.layout = html.Div([
    # Header
    dbc.Navbar(
        dbc.Container([
            html.A(
                dbc.Row([
                    dbc.Col(dbc.NavbarBrand("AWS Free Tier Incident Response", className="ms-2")),
                ], align="center", className="g-0"),
            ),
            dbc.NavbarToggler(id="navbar-toggler"),
        ]),
        color="dark",
        dark=True,
    ),
    
    # Main content
    dbc.Container([
        dbc.Row([
            # Stats cards
            dbc.Col([
                dbc.Row([
                    dbc.Col(
                        dbc.Card([
                            dbc.CardBody([
                                html.H4("Active Incidents", className="card-title"),
                                html.H2(id="active-incidents-count", className="card-text text-center"),
                            ])
                        ], color="danger", outline=True, className="mb-4"),
                        width=4
                    ),
                    dbc.Col(
                        dbc.Card([
                            dbc.CardBody([
                                html.H4("Resolved Today", className="card-title"),
                                html.H2(id="resolved-today-count", className="card-text text-center"),
                            ])
                        ], color="success", outline=True, className="mb-4"),
                        width=4
                    ),
                    dbc.Col(
                        dbc.Card([
                            dbc.CardBody([
                                html.H4("Total Incidents", className="card-title"),
                                html.H2(id="total-incidents-count", className="card-text text-center"),
                            ])
                        ], color="primary", outline=True, className="mb-4"),
                        width=4
                    ),
                ]),
                
                # Severity chart
                dbc.Card([
                    dbc.CardHeader("Incidents by Severity"),
                    dbc.CardBody(dcc.Graph(id="severity-chart")),
                ], className="mb-4"),
                
                # Source chart
                dbc.Card([
                    dbc.CardHeader("Incidents by Source"),
                    dbc.CardBody(dcc.Graph(id="source-chart")),
                ], className="mb-4"),
            ], md=4),
            
            # Incidents table
            dbc.Col([
                dbc.Card([
                    dbc.CardHeader([
                        dbc.Row([
                            dbc.Col(html.H4("Incident Log")),
                            dbc.Col(
                                dbc.Button("Refresh", id="refresh-button", color="primary", size="sm", className="float-end"),
                                width="auto"
                            )
                        ])
                    ]),
                    dbc.CardBody([
                        dash_table.DataTable(
                            id='incidents-table',
                            columns=[
                                {'name': 'Time', 'id': 'timestamp'},
                                {'name': 'Source', 'id': 'source'},
                                {'name': 'Severity', 'id': 'severity'},
                                {'name': 'Description', 'id': 'description'},
                                {'name': 'Status', 'id': 'status'},
                            ],
                            style_data_conditional=[
                                {
                                    'if': {'filter_query': '{severity} = "High"'},
                                    'backgroundColor': '#ffcccc',
                                },
                                {
                                    'if': {'filter_query': '{severity} = "Medium"'},
                                    'backgroundColor': '#ffffcc',
                                },
                                {
                                    'if': {'filter_query': '{status} = "Resolved"'},
                                    'backgroundColor': '#ccffcc',
                                }
                            ],
                            style_cell={
                                'overflow': 'hidden',
                                'textOverflow': 'ellipsis',
                                'maxWidth': 0,
                            },
                            style_table={'overflowX': 'auto'},
                            row_selectable='single',
                            selected_rows=[],
                            page_size=10,
                        )
                    ])
                ], className="mb-4"),
                
                # Incident details card (shown when incident is selected)
                dbc.Card([
                    dbc.CardHeader(html.H4("Incident Details", id="incident-details-title")),
                    dbc.CardBody([
                        html.Div(id="incident-details-content"),
                        html.Div([
                            dbc.Button("Mark as Resolved", id="resolve-button", color="success", className="me-2"),
                            dbc.Button("Add Note", id="add-note-button", color="primary"),
                        ], className="mt-3 d-none", id="incident-action-buttons")
                    ])
                ])
            ], md=8)
        ], className="mt-4"),
        
        # ML Analysis Section
        dbc.Row([
            dbc.Col([
                dbc.Card([
                    dbc.CardHeader([
                        dbc.Row([
                            dbc.Col(html.H4("Machine Learning Analysis")),
                        ])
                    ]),
                    dbc.CardBody([
                        ml_components
                    ])
                ], className="mb-4"),
            ], md=12)
        ], className="mt-4"),
    ], fluid=True),
    
    # Modals
    dbc.Modal([
        dbc.ModalHeader("Add Note"),
        dbc.ModalBody([
            dbc.Textarea(id="note-text", placeholder="Enter your note...", rows=5),
            dbc.Input(id="selected-incident-id", type="hidden"),
        ]),
        dbc.ModalFooter([
            dbc.Button("Cancel", id="note-cancel-button", className="me-2"),
            dbc.Button("Save Note", id="note-save-button", color="primary"),
        ])
    ], id="note-modal"),
    
    # Interval component for auto-refresh
    dcc.Interval(
        id='interval-component',
        interval=60*1000,  # in milliseconds (1 minute)
        n_intervals=0
    )
])

# Define callbacks
@app.callback(
    [Output('incidents-table', 'data'),
     Output('active-incidents-count', 'children'),
     Output('resolved-today-count', 'children'),
     Output('total-incidents-count', 'children'),
     Output('severity-chart', 'figure'),
     Output('source-chart', 'figure')],
    [Input('interval-component', 'n_intervals'),
     Input('refresh-button', 'n_clicks'),
     Input('note-save-button', 'n_clicks')]
)
def update_dashboard(n_intervals, n_refresh, n_save):
    incidents = incident_manager.get_all_incidents()
    
    # Process data for dashboard
    df = pd.DataFrame(incidents)
    
    # Convert timestamp string to datetime
    if not df.empty and 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['date'] = df['timestamp'].dt.date
        
        # Format timestamp for display
        df['timestamp'] = df['timestamp'].dt.strftime('%Y-%m-%d %H:%M')
    
    # Count metrics
    active_count = len(df[df['status'] != 'Resolved']) if not df.empty else 0
    
    today = datetime.datetime.now().date()
    resolved_today = len(df[(df['status'] == 'Resolved') & (df['date'] == today)]) if not df.empty else 0
    
    total_count = len(incidents)
    
    # Create severity chart
    if not df.empty and 'severity' in df.columns:
        severity_counts = df['severity'].value_counts().reset_index()
        severity_counts.columns = ['Severity', 'Count']
        
        severity_fig = px.pie(
            severity_counts, 
            values='Count', 
            names='Severity',
            color='Severity',
            color_discrete_map={'High': 'red', 'Medium': 'orange', 'Low': 'green'},
            hole=0.3
        )
        severity_fig.update_layout(margin=dict(t=0, b=0, l=0, r=0))
    else:
        severity_fig = go.Figure()
        severity_fig.update_layout(
            annotations=[dict(text="No data available", showarrow=False)]
        )
    
    # Create source chart
    if not df.empty and 'source' in df.columns:
        source_counts = df['source'].value_counts().reset_index()
        source_counts.columns = ['Source', 'Count']
        
        source_fig = px.bar(
            source_counts, 
            x='Source', 
            y='Count',
            color='Source'
        )
        source_fig.update_layout(margin=dict(t=0, b=0, l=0, r=0))
    else:
        source_fig = go.Figure()
        source_fig.update_layout(
            annotations=[dict(text="No data available", showarrow=False)]
        )
    
    # Prepare table data
    table_data = df.to_dict('records') if not df.empty else []
    
    return table_data, active_count, resolved_today, total_count, severity_fig, source_fig

@app.callback(
    [Output('incident-details-content', 'children'),
     Output('incident-details-title', 'children'),
     Output('incident-action-buttons', 'className'),
     Output('selected-incident-id', 'value')],
    [Input('incidents-table', 'selected_rows'),
     Input('incidents-table', 'data')]
)
def display_incident_details(selected_rows, table_data):
    if selected_rows and table_data:
        selected_index = selected_rows[0]
        selected_incident = table_data[selected_index]
        incident_id = selected_incident.get('id')
        
        # Fetch full incident details including any notes
        full_incident = incident_manager.get_incident(incident_id)
        
        if full_incident:
            # Format incident details for display
            details_content = []
            
            # Add main incident info
            details_content.extend([
                html.P([html.Strong("Source: "), full_incident.get('source')]),
                html.P([html.Strong("Type: "), full_incident.get('type')]),
                html.P([html.Strong("Severity: "), full_incident.get('severity')]),
                html.P([html.Strong("Status: "), full_incident.get('status')]),
                html.P([html.Strong("Description: "), full_incident.get('description')]),
                html.Hr()
            ])
            
            # Add technical details
            if 'details' in full_incident:
                try:
                    details_json = json.loads(full_incident['details'])
                    details_content.append(html.H5("Technical Details"))
                    
                    for key, value in details_json.items():
                        if isinstance(value, dict) or isinstance(value, list):
                            details_content.append(html.P([html.Strong(f"{key}: ")]))
                            details_content.append(html.Pre(json.dumps(value, indent=2)))
                        else:
                            details_content.append(html.P([html.Strong(f"{key}: "), str(value)]))
                except:
                    details_content.append(html.P([html.Strong("Raw Details: "), str(full_incident['details'])]))
            
            # Add notes if any
            if 'notes' in full_incident and full_incident['notes']:
                details_content.append(html.Hr())
                details_content.append(html.H5("Notes"))
                
                for note in full_incident['notes']:
                    details_content.append(
                        dbc.Card([
                            dbc.CardBody([
                                html.P(note.get('text', '')),
                                html.Small(f"Added: {note.get('timestamp', '')}", className="text-muted")
                            ])
                        ], className="mb-2")
                    )
            
            title = f"Incident Details: {incident_id}"
            action_buttons_class = "mt-3" if full_incident['status'] != 'Resolved' else "mt-3 d-none"
            
            return details_content, title, action_buttons_class, incident_id
    
    # No incident selected
    return "Select an incident to view details", "Incident Details", "mt-3 d-none", ""

@app.callback(
    Output('note-modal', 'is_open'),
    [Input('add-note-button', 'n_clicks'),
     Input('note-cancel-button', 'n_clicks'),
     Input('note-save-button', 'n_clicks')],
    [State('note-modal', 'is_open')]
)
def toggle_note_modal(n_add, n_cancel, n_save, is_open):
    ctx = dash.callback_context
    if not ctx.triggered:
        return is_open
    trigger_id = ctx.triggered[0]['prop_id'].split('.')[0]
    if trigger_id in ['add-note-button', 'note-cancel-button', 'note-save-button']:
        return not is_open
    return is_open

@app.callback(
    Output('note-text', 'value'),
    [Input('note-modal', 'is_open')],
    [State('note-text', 'value')]
)
def clear_note_text(is_open, value):
    if is_open:
        return value
    return ""

@app.callback(
    Output('interval-component', 'n_intervals'),
    [Input('note-save-button', 'n_clicks'),
     Input('resolve-button', 'n_clicks')],
    [State('note-text', 'value'),
     State('selected-incident-id', 'value')]
)
def handle_incident_actions(n_save, n_resolve, note_text, incident_id):
    ctx = dash.callback_context
    if not ctx.triggered:
        return dash.no_update
    
    trigger_id = ctx.triggered[0]['prop_id'].split('.')[0]
    
    if trigger_id == 'note-save-button' and note_text and incident_id:
        incident = incident_manager.get_incident(incident_id)
        if incident:
            if 'notes' not in incident:
                incident['notes'] = []
            
            incident['notes'].append({
                'text': note_text,
                'timestamp': datetime.datetime.now().isoformat()
            })
            
            incident_manager.update_incident(incident_id, incident)
    
    elif trigger_id == 'resolve-button' and incident_id:
        incident_manager.update_incident(incident_id, {'status': 'Resolved'})
    
    # Trigger a refresh by updating the interval component
    return 0  # Reset to force update

# Register ML-related callbacks
register_ml_callbacks(app)

# Entry point
if __name__ == '__main__':
    # Add demo incidents if none exist
    if not incident_manager.get_all_incidents():
        incident_manager.add_incident({
            'type': 'Security',
            'source': 'GuardDuty',
            'severity': 'High',
            'description': 'Potentially unauthorized API call from unusual location',
            'details': json.dumps({
                'finding_id': 'sample-finding-1',
                'location': 'Latvia',
                'user': 'iam-user-1',
                'api': 'CreateSecurityGroup'
            })
        })
        
        incident_manager.add_incident({
            'type': 'Network',
            'source': 'VPC',
            'severity': 'Medium',
            'description': 'Unusual outbound traffic pattern detected',
            'details': json.dumps({
                'vpc_id': 'vpc-sample123',
                'destination_ip': '203.0.113.5',
                'port': 22,
                'protocol': 'TCP',
                'volume': '15MB'
            })
        })
        
        incident_manager.add_incident({
            'type': 'Cost',
            'source': 'Billing',
            'severity': 'Low',
            'description': 'Approaching free tier limits for S3',
            'details': json.dumps({
                'service': 'S3',
                'current_usage': '85%',
                'threshold': '90%',
                'projected_date': '2023-05-30'
            })
        })
    
    # Run the app
    app.run_server(debug=True, host='0.0.0.0', port=8050)
