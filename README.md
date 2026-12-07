# Intelligent Network Performance Monitoring and Anomaly Detection System for Small Institutional Networks

A complete full-stack network monitoring solution designed for small institutional networks (university campus departments, computer science labs, small offices).

Built with **Python**, **Flask**, **MySQL**, **Bootstrap 5**, **HTML5/CSS3/JavaScript**, and **Chart.js**.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph Institutional Network
        D1["Local Server (127.0.0.1)"]
        D2["Gateway Router (192.168.1.1)"]
        D3["Campus Core DNS (8.8.8.8)"]
        D4["External Gateway (1.1.1.1)"]
    end

    subgraph Backend Engine
        M["Background Network Monitor<br>(modules/monitor.py)"]
        DET["Intelligent Anomaly Detector<br>(modules/detector.py)<br>• Z-Score Dynamic Baseline (μ ± 2.5σ)<br>• Static Severity Thresholds"]
    end

    subgraph Data Layer
        DB[("MySQL Database / SQLite Fallback<br>(network_monitor)")]
    end

    subgraph Presentation Layer
        APP["Flask Web Application<br>(app.py)"]
        DASH["Web Dashboard<br>• Bootstrap 5 Responsive UI<br>• Real-Time Chart.js Visualizations<br>• Live Anomaly Simulator"]
    end

    D1 & D2 & D3 & D4 -->|ICMP Ping Telemetry| M
    M --> DET
    M -->|Insert Metrics| DB
    DET -->|Log Anomaly Alerts| DB
    DB --> APP
    APP --> DASH
```

---

## 🚀 Key Project Features

1. **Automated Continuous Network Monitoring**:
   * Probes institutional hosts via ICMP ping every 10 seconds.
   * Tracks **Round-Trip Time (Latency in ms)**, **Packet Loss percentage**, and **Host Availability (ONLINE / DEGRADED / OFFLINE)**.
2. **Dual-Layer Intelligent Anomaly Detection**:
   * **Rule-based Thresholds**: Identifies complete host outages (`100% loss`), degraded packet loss (`>20%`), and latency spikes (`>80ms` warning, `>180ms` critical).
   * **Dynamic Baseline Z-Score Detection**: Calculates moving mean ($\mu$) and standard deviation ($\sigma$) over past readings. Flags abnormal latency ($Z \ge 2.5$) even when latency is below static thresholds.
   * **Alert De-Duplication**: Prevents alert flooding during sustained incidents.
3. **Interactive Web Dashboard**:
   * Overview cards: Total Devices, Online Status, Active Anomalies, Average Latency.
   * Dynamic **Chart.js Multi-Line Latency Graph** with live 5-second polling via the Fetch API.
   * Recent anomaly table with one-click **"Resolve"** actions.
4. **Device Inventory Management**:
   * Add, remove, and review institutional equipment.
   * On-demand **"Ping Now"** diagnostic button for instant status updates.
5. **Demonstration Anomaly Simulator**:
   * Built specifically for university semester presentations: trigger a **300ms Latency Spike** or **Complete Host Outage** with one click to showcase real-time alert generation to professors and examiners.
6. **Dual Database Support**:
   * Primary: **MySQL** (configured in `config.py` and `schema.sql`).
   * Fallback: Auto-detects if MySQL is offline and automatically uses local **SQLite** (`network_monitor.db`) so your project never crashes during an evaluation.

---

## 📁 Project Directory Structure

```text
NetworkMonitoringSystem/
│
├── app.py                 # Flask web server, page routes & REST API endpoints
├── config.py              # Centralized configuration (DB credentials, thresholds)
├── database.py            # Database connector (MySQL with SQLite fallback)
├── schema.sql             # MySQL database and table creation script
├── requirements.txt       # Python dependencies (Flask, PyMySQL)
├── README.md              # Project documentation and presentation guide
│
├── modules/               # Core backend modules
│   ├── __init__.py
│   ├── monitor.py         # ICMP ping worker and background telemetry thread
│   └── detector.py        # Rule-based and Z-score statistical anomaly detector
│
├── static/                # Static frontend assets
│   ├── css/
│   │   └── style.css      # Custom dashboard styling and live animations
│   └── js/
│       └── dashboard.js   # Chart.js rendering and real-time polling logic
│
├── templates/             # Jinja2 HTML templates
│   ├── base.html          # Global layout (Navbar, CDNs, Footer)
│   ├── index.html         # Main dashboard with live chart and anomaly simulator
│   ├── devices.html       # Institutional device inventory and management
│   └── alerts.html        # Anomaly incident history log with filters & CSV export
│
└── tests/                 # Automated unit & integration tests
    └── test_system.py     # End-to-end tests for DB, monitor, detector & Flask API
```

---

## 💻 How to Run the Project

### 1. Open Terminal in the Project Directory
```powershell
cd c:\Users\daaww\Downloads\NetworkMonitoringSystem
```

### 2. Activate the Virtual Environment
```powershell
.\.venv\Scripts\Activate.ps1
```
*(If PowerShell shows a script execution error, run: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`)*

### 3. (Optional) Run with MySQL via XAMPP
* Open the **XAMPP Control Panel** and click **Start** next to **MySQL**.
* The application will automatically detect MySQL on `localhost:3306`, create the `network_monitor` database, and seed the initial devices.
* *(Note: If MySQL is not running, the system will seamlessly run using the local SQLite fallback!)*

### 4. Start the Application
```powershell
python app.py
```

### 5. Open in Your Browser
Open your web browser and navigate to:
```
http://127.0.0.1:5000
```

### 6. Run Automated Tests
```powershell
python -m unittest discover -s tests -v
```

---

## 🎓 Tips for Your Semester Project Presentation

1. **Demonstrate the Dashboard**:
   * Show the 4 summary cards updating in real-time.
   * Point out the **Chart.js multi-line graph** tracking latency trends across devices.
2. **Demonstrate Intelligent Anomaly Detection**:
   * Navigate to the **Demonstration Anomaly Injector** card on the right side of the dashboard.
   * Select a device (e.g., *Campus Gateway Router*) and click **"Inject Latency Spike (>300ms)"**.
   * Show your professor that within seconds:
     1. The latency line on the chart spikes upward.
     2. The Z-Score detection algorithm detects the anomaly ($Z \ge 2.5$).
     3. A **CRITICAL LATENCY_SPIKE** alert appears in the active alerts list.
3. **Demonstrate Device Diagnostics**:
   * Go to the **Devices** tab, click **"Ping"** next to any host, and show the live diagnostic feedback.
   * Register a new device using the modal dialog.
4. **Demonstrate Resolution**:
   * Go to the **Anomaly Alerts** tab and click **"Resolve"** on an active alert to show how network administrators manage incidents.
