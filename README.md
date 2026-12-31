# Intelligent Network Performance Monitoring and Anomaly Detection System

This project is designed to help network administrators monitor small institutional networks, detect performance anomalies, and receive alerts before users experience outages.

Built with **Python (Flask)**, **SQLite / MySQL**, **Bootstrap 5**, and **Chart.js**.

---

## Current Architecture & Approach

1. **Automated Background Telemetry (`modules/monitor.py`)**:
   * Continuous background polling worker running at configurable intervals (default: 10s).
   * Cross-platform ICMP ping and ARP cache discovery.
   * Dual-interface fallback (Ethernet LAN vs Wireless LAN NIC MAC tracking) to automatically sync IPs and MAC addresses when devices switch connection types.
2. **Statistical Anomaly Detection (`modules/detector.py`)**:
   * Uses **Median Absolute Deviation (MAD)** statistical moving baseline analysis for robust latency anomaly detection.
   * Enforces strict duplicate suppression: ensures only one unresolved alert exists per device to eliminate alert flooding.
3. **Interactive Web Dashboard (`templates/`, `app.py`)**:
   * Overview cards displaying registered devices, online status, and unreachable counts connected directly to the database.
   * Dynamic device statistics modal popup with metrics (latency, packet loss, interface status) and one-click close/click-outside behavior.
   * Device management inventory supporting manual entry, subnet scanning with MAC auto-discovery, device type categorization (`Router`, `Switch`, `LAB desktop computer`), and renaming.
4. **Resilient Database Layer (`database.py`)**:
   * Primary support for **MySQL** with automatic fallback to local **SQLite** (`network_monitor.db`).

---

## 📁 Project Directory Structure

```text
network-monitor/
├── app.py                 # Flask web server, page routes & REST API endpoints
├── config.py              # Centralized configuration (DB credentials, thresholds)
├── database.py            # Database connector (MySQL with SQLite fallback)
├── schema.sql             # Database schema definition
├── requirements.txt       # Python dependencies (Flask, PyMySQL)
├── README.md
├── modules/               # Core backend modules
│   ├── __init__.py
│   ├── monitor.py         # ICMP ping worker, ARP caching & dual-interface MAC discovery
│   └── detector.py        # Static rules and MAD statistical anomaly detection
├── static/                # Static frontend assets (CSS, JS)
├── templates/             # Bootstrap 5 HTML templates (Dashboard, Devices, Alerts)
└── tests/                 # Automated test suite
```

---

## 💻 How to Run the Project

### 1. Activate the Virtual Environment
```bash
source venv/bin/activate
# or on Windows:
# .venv\Scripts\Activate.ps1
```

### 2. Start the Application
```bash
python3 app.py
```

Access the dashboard at `http://127.0.0.1:5000`.
