# Network Performance Monitoring and Anomaly Detection System for Small Institutional Networks

This project designed to help network administrator to monitor and receive alerts of network problems before a user report them this helps newtork administrator of small institutional networks to fix the problems early.

Built with **Python**,  **MySQL**, **HTML5/CSS3/JavaScript**, and 

---


## Key Project Features

1. **Automated Continuous Network Monitoring**:
   * Probes institutional hosts via ICMP ping every 5 seconds.
   * Tracks **Round-Trip Time (Latency in ms)**, **Packet Loss percentage**, and **Host Availability (ONLINE / DEGRADED / OFFLINE)**.
2. **Dual-Layer Intelligent Anomaly Detection**:
   * **Rule-based Thresholds**: Identifies complete host outages (`100% loss`), degraded packet loss (`>20%`), and latency spikes (`>80ms` warning, `>180ms` critical).
   * **Median Absolute Deviation(MAD)**: Calculates moving mean ($\mu$) and standard deviation ($\sigma$) over past readings. Flags abnormal latency ($Z \ge 2.5$) even when latency is below static thresholds.
   * **Alert De-Duplication**: Prevents alert flooding during sustained incidents.
3. **Interactive Web Dashboard**:
   * Overview cards: Total Devices, Online Status, Active Anomalies, Average Latency.
   * Dynamic  **Multi-Line Latency Graph** with live 5-second polling via the Fetch API.
   * Recent anomaly table with one-click **"Resolve"** actions.
4. **Device Inventory Management**:
   * Add, remove, and review institutional equipment.
   * On-demand **"Ping Now"** diagnostic button for instant status updates.
5. **anomal detection** is based on median absolute deviation
6. MAD : in mathimatics is a measure of how  spread a data point is
7. MAD= (xi- Mean) where xi is data point 
6. **Dual Database Support**:
   * Primary: **MySQL** 
   * Fallback: Auto-detects if MySQL is offline and automatically uses local **SQLite**  


## 📁 Project Directory Structure

```text
NetworkMonitoringSystem/
│
├── app.py                 # Flask web server, page routes & REST API endpoints
├── config.py              # Centralized configuration (DB credentials, thresholds)
├── database.py            # Database connector (MySQL with SQLite fallback)
├── schema.sql             # MySQL database and table creation script
├── requirements.txt       # Python dependencies (Flask, PyMySQL)
├── README.md
|---server.py

│
├── modules/               # Core backend modules
│   ├── __init__.py
│   ├── monitor.py         # ICMP ping worker and background telemetry thread
│   └── detector.py        # Rule-based and median absolute deviation (MAD) statistical anomaly detector
│
├── static/                # Static frontend assets
│   ├── css/
│   │   └── style.css      # Custom dashboard styling and live animations
│   └── js/
│       └── dashboard.js   # rendering statics for dashboard
│
├── templates/            
│   ├── base.html          # Global layout 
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
cd  <this project>
```

### 2. Activate the Virtual Environment
``` for windows 
powershell
.\.venv\Scripts\Activate.ps1
for linux 
bash
. .venv/bin/activate
```


### 3. (Optional) Run with MySQL via XAMPP
* Open the **XAMPP Control Panel** and click **Start** next to **MySQL**.
* The application will automatically detect MySQL on `localhost:3306`, create the `network_monitor` database, and seed the initial devices.


### 4. Start the Application
```powershell
python app.py

for linux
bash
python3 app.py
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
