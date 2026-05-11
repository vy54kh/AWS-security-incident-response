# AWS Free Tier Incident Response Dashboard

> Real-time cloud security monitoring with ML-powered incident detection — built entirely within AWS Free Tier constraints.

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-232F3E?style=flat-square&logo=amazonwebservices&logoColor=white)
![Dash](https://img.shields.io/badge/Dash-008DE4?style=flat-square&logo=plotly&logoColor=white)
![Plotly](https://img.shields.io/badge/Plotly-3F4F75?style=flat-square&logo=plotly&logoColor=white)
![GuardDuty](https://img.shields.io/badge/GuardDuty-FF9900?style=flat-square&logo=amazonaws&logoColor=white)

---

## Overview

Most cloud security tools are built for enterprise budgets. This project brings enterprise-grade security monitoring to AWS Free Tier users — individual developers, students, and small businesses — at zero additional cost.

The dashboard monitors EC2 instances, GuardDuty findings, CloudTrail logs, and billing thresholds in real time, using a lightweight ML model to detect anomalies and classify incidents by severity. Everything runs within AWS Free Tier limits.

---

## Features

- **Automated incident detection** — scheduled checks every 15 minutes (EC2), 30 minutes (GuardDuty), 12 hours (billing)
- **ML anomaly detection** — identifies subtle security patterns and reduces false positives
- **Severity classification** — incidents prioritised automatically so you focus on what matters
- **Cost threshold monitoring** — early warnings before you exceed Free Tier limits
- **Interactive dashboard** — built with Dash and Plotly, accessible via any browser
- **Incident logging** — full history with statistical visualisation and in-depth analysis

---

## Architecture

```
AWS Services (EC2, GuardDuty, CloudTrail, Billing)
        │
        ▼
   boto3 (AWS SDK)
        │
        ▼
 Scheduled Monitoring Engine
   ├── Rate-limited API calls
   ├── ML anomaly detection model
   └── Severity classifier
        │
        ▼
  JSON local storage (max 50 incidents)
        │
        ▼
  Dash / Plotly dashboard
```

Designed for resource efficiency: batch scheduled processing keeps API calls low, and file-based JSON storage avoids any additional database services.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Dashboard | Python, Dash, Plotly |
| AWS integration | boto3 |
| ML / detection | scikit-learn (anomaly detection) |
| Monitored services | EC2, GuardDuty, CloudTrail, Billing |
| Storage | Local JSON (no database required) |

---

## Getting Started

**Prerequisites**

- Python 3.8+
- AWS account (Free Tier)
- AWS credentials configured (`aws configure`)

**Install dependencies**

```bash
pip install -r requirements.txt
```

**Run the dashboard**

```bash
python app.py
```

Open `http://localhost:8050` in your browser.

---

## AWS Permissions Required

The system requires read-only access to the following services:

```
ec2:DescribeInstances
ec2:DescribeSecurityGroups
guardduty:ListFindings
guardduty:GetFindings
cloudtrail:LookupEvents
ce:GetCostAndUsage
```

No write permissions needed — the system only monitors, never modifies resources.

---

## Future Work

- Integration with AWS Cost Explorer for deeper billing analysis
- Expanded ML features for predictive incident response
- Multi-account support
- Additional service coverage (S3, RDS, Lambda)
