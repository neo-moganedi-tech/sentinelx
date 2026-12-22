# SentinelX – Windows Security Monitoring and Threat Detection System

![Python](https://img.shields.io/badge/Python-3.12+-blue)
![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey)
![Status](https://img.shields.io/badge/Status-Completed-success)
![License](https://img.shields.io/badge/License-MIT-green)

## Overview

SentinelX is a Python-based Windows security monitoring
and threat detection application developed to monitor
Windows Security Event Logs and identify suspicious
authentication activities

The application collects Windows login events, stores
security information in an SQLite database and detects
potential brute-force attacks

## Objectives

- Monitor Windows authentication events
- Identify successful and failed login attempts
- Detect potential brute-force activity
- Generate security alerts
- Store and analyse security events
- Provide a centralised security monitoring dashboard

## Features

- Windows Security Event Log collection
- Successful login monitoring (Event ID 4624)
- Failed login monitoring (Event ID 4625)
- Brute-force detection
- Severity-based security alerts
- SQLite database integration
- Interactive Streamlit dashboard
- Security event filtering
- CSV event export
- Automated detection tests

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application development |
| Streamlit | Dashboard |
| SQLite | Event storage |
| Pandas | Data presentation |
| Windows Event Logs | Security data source |
| XML | Event log parsing |

## Detection Logic

SentinelX identifies potential brute-force activity
when five or more failed login attempts occur from
the same username and IP address within ten minutes

The detection engine generates a HIGH severity alert
when the threshold is reached

## Installation

1. Install Python 3.12 or later
2. Clone or download the repository
3. Open the project directory
4. Create a virtual environment
5. Install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Running SentinelX

Run the dashboard:

```powershell
python -m streamlit run app.py
```

Open the local URL displayed in your terminal

## Testing

Run the detection engine tests:

```powershell
python -m unittest discover -s tests -v
```

## Screenshots

Screenshots demonstrating the application
will be available in the screenshots directory

## Security and Limitations

- Windows Security log access may require elevated permissions
- The collector retrieves a limited number of recent events per collection
- The application is a prototype and does not provide
  continuous background monitoring
- The brute-force rule is a basic detection rule and
  may produce false positives
- Simulated events are used for demonstration and
  are not evidence of actual attacks

## Author

Neo Moganedi
