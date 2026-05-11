# ml_dashboard.py
import dash
import dash_bootstrap_components as dbc
from dash import dcc, html, Input, Output, State, callback
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import json
import numpy as np

def create_ml_components():
    """
    Create dashboard components for ML-related visualizations and controls.
    Returns components that can be integrated into the main dashboard.
    """
    # ML Insights Card
    ml_insights_card = dbc.Card([
        dbc.CardHeader("ML Security Insights"),
        dbc.CardBody([
            dcc.Graph(id="anomaly-score-graph"),
            html.Div([
                html.H5("Anomaly Detection Metrics", className="mt-4"),
                dbc.Row([
                    dbc.Col(
                        dbc.Card([
                            dbc.CardBody([
                                html.H4("Anomaly Score Threshold", className="card-title"),
                                dcc.Slider(
                                    id="anomaly-threshold-slider",
                                    min=-1,
                                    max=1,
                                    step=0.1,
                                    value=0,
                                    marks={i/10: str(i/10) for i in range(-10, 11, 2)},
                                ),
                                html.Div(id="threshold-output")
                            ])
                        ]),
                        width=12
                    ),
                ], className="mt-3"),
                dbc.Row([
                    dbc.Col(
                        dbc.Card([
                            dbc.CardBody([
                                html.H4("False Positive Rate", className="card-title"),
                                html.H2(id="false-positive-rate", className="card-text text-center"),
                            ])
                        ], color="warning", outline=True),
                        width=6
                    ),
                    dbc.Col(
                        dbc.Card([
                            dbc.CardBody([
                                html.H4("Detection Rate", className="card-title"),
                                html.H2(id="detection-rate", className="card-text text-center"),
                            ])
                        ], color="success", outline=True),
                        width=6
                    ),
                ], className="mt-3"),
                
                html.H5("Model Performance", className="mt-4"),
                dbc.Row([
                    dbc.Col(
                        dbc.Card([
                            dbc.CardBody([
                                html.H4("Confusion Matrix", className="card-title"),
                                dcc.Graph(id="confusion-matrix"),
                            ])
                        ]),
                        width=12
                    )
                ], className="mt-3"),
            ]),
        ])
    ], className="mb-4")
    
    # Model Training Card
    model_training_card = dbc.Card([
        dbc.CardHeader("ML Model Management"),
        dbc.CardBody([
            dbc.Button("Train Models", id="train-models-button", color="primary", className="me-2"),
            dbc.Button("Evaluate Models", id="evaluate-models-button", color="info", className="me-2"),
            html.Div(id="model-training-status", className="mt-3"),
            dcc.Interval(id="training-status-interval", interval=1000, n_intervals=0, disabled=True),
            html.Hr(),
            html.H5("Feature Importance"),
            dcc.Graph(id="feature-importance-graph"),
        ])
    ], className="mb-4")
    
    # Incident Prediction Card
    incident_prediction_card = dbc.Card([
        dbc.CardHeader("Incident Prediction"),
        dbc.CardBody([
            html.H5("Predicted Incident Distribution (Next 24h)"),
            dcc.Graph(id="incident-forecast-graph"),
            html.Hr(),
            html.H5("Risk Assessment"),
            dbc.Progress([
                dbc.Progress(value=25, color="success", bar=True),
                dbc.Progress(value=15, color="warning", bar=True),
                dbc.Progress(value=10, color="danger", bar=True),
            ], className="mb-3"),
            html.Div("Low: 25% | Medium: 15% | High: 10%", className="text-center"),
        ])
    ], className="mb-4")
    
    return html.Div([
        dbc.Row([
            dbc.Col(ml_insights_card, md=12),
        ]),
        dbc.Row([
            dbc.Col(model_training_card, md=6),
            dbc.Col(incident_prediction_card, md=6),
        ]),
    ])

def register_ml_callbacks(app):
    """
    Register callbacks for ML-related components.
    
    Args:
        app: The Dash app instance
    """
    
    @app.callback(
        Output("anomaly-score-graph", "figure"),
        [Input("refresh-button", "n_clicks"),
         Input("interval-component", "n_intervals")]
    )
    def update_anomaly_graph(n_clicks, n_intervals):
        """Update the anomaly score graph with recent incidents."""
        # This would normally fetch real data from your incident database
        # For demo, we'll generate random data
        timestamps = pd.date_range(start='2023-01-01', periods=50, freq='H')
        
        df = pd.DataFrame({
            'timestamp': timestamps,
            'anomaly_score': np.random.uniform(-1, 1, size=50),
            'incident_type': np.random.choice(['Security', 'Network', 'Cost'], size=50),
            'is_anomaly': np.random.choice([True, False], size=50, p=[0.2, 0.8])
        })
        
        # Create scatter plot with anomaly scores
        fig = px.scatter(
            df,
            x='timestamp',
            y='anomaly_score',
            color='is_anomaly',
            hover_data=['incident_type'],
            color_discrete_map={True: 'red', False: 'green'},
            title="Anomaly Scores Over Time"
        )
        
        # Add threshold line
        fig.add_shape(
            type="line",
            x0=df['timestamp'].min(),
            x1=df['timestamp'].max(),
            y0=0,
            y1=0,
            line=dict(color="orange", width=2, dash="dash"),
        )
        
        fig.update_layout(
            xaxis_title="Time",
            yaxis_title="Anomaly Score (lower = more anomalous)",
            legend_title="Is Anomaly"
        )
        
        return fig
    
    @app.callback(
        Output("threshold-output", "children"),
        [Input("anomaly-threshold-slider", "value")]
    )
    def update_threshold_output(value):
        """Display the selected anomaly threshold value."""
        return f"Current threshold: {value}"
    
    @app.callback(
        [Output("false-positive-rate", "children"),
         Output("detection-rate", "children")],
        [Input("anomaly-threshold-slider", "value")]
    )
    def update_detection_metrics(threshold):
        """Update detection metrics based on threshold value."""
        # In a real implementation, you would calculate these values
        # based on your model performance at different thresholds
        
        # For demo purposes, we'll use a simplified model
        # Lower threshold = higher detection rate but more false positives
        false_positive_rate = max(5, 20 - (threshold * 15))
        detection_rate = max(60, 90 - (threshold * 30))
        
        return f"{false_positive_rate:.1f}%", f"{detection_rate:.1f}%"
    
    @app.callback(
        Output("confusion-matrix", "figure"),
        [Input("evaluate-models-button", "n_clicks")]
    )
    def update_confusion_matrix(n_clicks):
        """Display a confusion matrix for the ML model performance."""
        if n_clicks is None:
            # Initial load - show a placeholder
            cm = np.array([[85, 15], [10, 90]])
        else:
            # Generate a realistic confusion matrix for demo
            cm = np.array([[85, 15], [10, 90]])
        
        # Create confusion matrix visualization
        labels = ["Normal", "Anomaly"]
        
        fig = go.Figure(data=go.Heatmap(
            z=cm,
            x=labels,
            y=labels,
            colorscale='RdBu',
            text=cm,
            texttemplate="%{text}",
            textfont={"size": 20},
            showscale=False
        ))
        
        fig.update_layout(
            title="Confusion Matrix",
            xaxis_title="Predicted",
            yaxis_title="Actual",
            xaxis={'side': 'top'}
        )
        
        return fig
    
    @app.callback(
        Output("feature-importance-graph", "figure"),
        [Input("evaluate-models-button", "n_clicks")]
    )
    def update_feature_importance(n_clicks):
        """Display feature importance for the trained ML models."""
        # In a real implementation, this would come from your trained model
        features = [
            "API call frequency", 
            "Unusual locations", 
            "Error rates", 
            "Resource access patterns",
            "Time of activity",
            "Request volume"
        ]
        
        importance = [0.28, 0.22, 0.18, 0.15, 0.10, 0.07]
        
        fig = px.bar(
            x=importance,
            y=features,
            orientation='h',
            labels={'x': 'Importance', 'y': 'Feature'},
            title="Feature Importance in Anomaly Detection"
        )
        
        fig.update_layout(yaxis={'categoryorder': 'total ascending'})
        
        return fig
    
    @app.callback(
        Output("incident-forecast-graph", "figure"),
        [Input("refresh-button", "n_clicks"),
         Input("interval-component", "n_intervals")]
    )
    def update_incident_forecast(n_clicks, n_intervals):
        """Generate a forecast of expected incidents for the next 24 hours."""
        # In a real implementation, this would use your ML model to predict
        # future incidents based on historical patterns
        
        hours = list(range(24))
        security_forecast = [np.random.poisson(0.7) for _ in range(24)]
        network_forecast = [np.random.poisson(0.5) for _ in range(24)]
        cost_forecast = [np.random.poisson(0.3) for _ in range(24)]
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatter(
            x=hours, 
            y=security_forecast,
            mode='lines+markers',
            name='Security'
        ))
        
        fig.add_trace(go.Scatter(
            x=hours, 
            y=network_forecast,
            mode='lines+markers',
            name='Network'
        ))
        
        fig.add_trace(go.Scatter(
            x=hours, 
            y=cost_forecast,
            mode='lines+markers',
            name='Cost'
        ))
        
        fig.update_layout(
            title="24-Hour Incident Forecast",
            xaxis_title="Hours from now",
            yaxis_title="Predicted incidents",
            legend_title="Incident Type",
            hovermode="x unified"
        )
        
        return fig
    
    @app.callback(
        Output("model-training-status", "children"),
        [Input("train-models-button", "n_clicks"),
         Input("training-status-interval", "n_intervals")],
        [State("training-status-interval", "disabled")]
    )
    def update_training_status(n_train, n_intervals, interval_disabled):
        """Handle model training and status updates."""
        ctx = dash.callback_context
        triggered_id = ctx.triggered[0]['prop_id'].split('.')[0] if ctx.triggered else None
        
        if triggered_id == "train-models-button" and n_train:
            # Start training process and enable the interval
            return [
                dbc.Alert("ML model training in progress...", color="info"),
                dcc.Store(id="training-state", data={"stage": 0, "complete": False})
            ]
        
        elif triggered_id == "training-status-interval" and not interval_disabled:
            # Update training progress
            stages = [
                "Preprocessing data...",
                "Training anomaly detection model...",
                "Training incident classifier...",
                "Evaluating model performance...",
                "Saving models...",
                "Training complete!"
            ]
            
            # Simulate progress through stages
            current_stage = min(n_intervals, len(stages) - 1)
            is_complete = current_stage == len(stages) - 1
            
            if is_complete:
                return [
                    dbc.Alert(stages[current_stage], color="success"),
                    dcc.Store(id="training-state", data={"stage": current_stage, "complete": True})
                ]
            else:
                return [
                    dbc.Alert(stages[current_stage], color="info"),
                    dcc.Store(id="training-state", data={"stage": current_stage, "complete": False})
                ]
        
        # Default initial state
        return "Click 'Train Models' to update the ML models with latest data"
    
    @app.callback(
        Output("training-status-interval", "disabled"),
        [Input("train-models-button", "n_clicks"),
         Input("model-training-status", "children")]
    )
    def toggle_interval(n_train, status_children):
        """Enable or disable the training status interval."""
        if not n_train:
            return True
            
        # Check if training is complete
        if isinstance(status_children, list) and len(status_children) > 1:
            # Extract data from the dcc.Store if it exists
            for child in status_children:
                if isinstance(child, dict) and child.get('props', {}).get('id') == 'training-state':
                    state = child.get('props', {}).get('data', {})
                    if state.get('complete', False):
                        return True
        
        # Training in progress
        return False