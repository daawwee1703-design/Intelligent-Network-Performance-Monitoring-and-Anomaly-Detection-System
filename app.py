"""
Main Flask Web Application.
Serves the web dashboard and REST API for real-time network monitoring,
anomaly detection visualization, and device management.
"""

import os
import io
import re
import csv
import atexit
import ipaddress
from flask import Flask, render_template, request, jsonify, Response
import config
import database
from modules import monitor

app = Flask(__name__)
app.config['SECRET_KEY'] = config.SECRET_KEY

# Ensure database is initialized
database.init_db()

# Start background monitor worker (can be disabled via env var during unit tests)
if os.environ.get("DISABLE_BACKGROUND_MONITOR") != "1":
    monitor.start_background_monitor(config.MONITOR_INTERVAL_SECONDS)
    atexit.register(monitor.stop_background_monitor)


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def _is_ip_literal(host):
    """Returns True if host is a literal IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_valid_host(host):
    """Validates an IPv4/IPv6 address or RFC-compliant hostname."""
    if not host or any(ch.isspace() for ch in host):
        return False
    if _is_ip_literal(host):
        return True
    return bool(_HOSTNAME_RE.match(host))


@app.context_processor
def inject_globals():
    """Injects global template variables available across all pages."""
    return {"db_engine": database.get_active_engine().upper()}


# -------------------------------------------------------------------
# Web Page Routes (HTML Templates)
# -------------------------------------------------------------------

@app.route("/")
def index():
    """Main System Dashboard page."""
    devices = database.fetch_all("SELECT * FROM devices ORDER BY name ASC")
    active_alerts = database.fetch_all("""
        SELECT a.*, d.name AS device_name, d.ip_address 
        FROM alerts a
        JOIN devices d ON a.device_id = d.id
        WHERE a.is_resolved = 0
        ORDER BY a.created_at DESC LIMIT 10
    """)
    return render_template("index.html", devices=devices, active_alerts=active_alerts)


@app.route("/devices")
def devices_page():
    """Device Inventory Management page."""
    devices = database.fetch_all("SELECT * FROM devices ORDER BY id ASC")
    return render_template("devices.html", devices=devices)


def _query_alerts(severity="ALL", status="all", limit=100):
    """Fetches filtered alerts joined with device details."""
    conditions = []
    params = []

    severity = (severity or "ALL").upper()
    if severity in ("CRITICAL", "WARNING", "INFO"):
        conditions.append("a.severity = %s")
        params.append(severity)

    status = (status or "all").lower()
    if status == "active":
        conditions.append("a.is_resolved = 0")
    elif status == "resolved":
        conditions.append("a.is_resolved = 1")

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    sql = f"""
        SELECT a.*, d.name AS device_name, d.ip_address, d.device_type
        FROM alerts a
        JOIN devices d ON a.device_id = d.id
        {where_clause}
        ORDER BY a.created_at DESC, a.id DESC LIMIT %s
    """
    params.append(limit)
    return database.fetch_all(sql, tuple(params))


@app.route("/alerts")
def alerts_page():
    """Anomaly Incident Log and History page."""
    severity = request.args.get("severity", "ALL").upper()
    status = request.args.get("status", "all").lower()
    alerts = _query_alerts(severity=severity, status=status, limit=100)
    return render_template(
        "alerts.html",
        alerts=alerts,
        selected_severity=severity,
        selected_status=status
    )


# -------------------------------------------------------------------
# REST API Endpoints (Consumed by Frontend & Chart.js)
# -------------------------------------------------------------------

@app.route("/api/summary", methods=["GET"])
def api_summary():
    """Returns high-level statistics for the dashboard metric cards."""
    devices = database.fetch_all("SELECT status FROM devices")
    total_devices = len(devices)
    online_count = sum(1 for d in devices if d['status'] == 'ONLINE')
    offline_count = sum(1 for d in devices if d['status'] == 'OFFLINE')
    degraded_count = sum(1 for d in devices if d['status'] == 'DEGRADED')

    active_alerts_row = database.fetch_one("SELECT COUNT(*) as count FROM alerts WHERE is_resolved = 0")
    active_alerts = active_alerts_row['count'] if active_alerts_row else 0

    # Calculate average latency across all recent successful pings (last 20)
    recent_metrics = database.fetch_all("""
        SELECT latency_ms FROM metrics 
        WHERE latency_ms IS NOT NULL AND status != 'OFFLINE'
        ORDER BY id DESC LIMIT 20
    """)
    if recent_metrics:
        avg_latency = round(sum(m['latency_ms'] for m in recent_metrics) / len(recent_metrics), 1)
    else:
        avg_latency = 0.0

    return jsonify({
        "total_devices": total_devices,
        "online_count": online_count,
        "offline_count": offline_count,
        "degraded_count": degraded_count,
        "active_alerts": active_alerts,
        "avg_latency_ms": avg_latency,
        "db_engine": database.get_active_engine().upper()
    })


@app.route("/api/metrics/recent", methods=["GET"])
def api_recent_metrics():
    """
    Returns time-series latency metrics for Chart.js.
    Provides up to the last 15 readings per device.
    """
    devices = database.fetch_all("SELECT id, name FROM devices ORDER BY id ASC")
    chart_data = {
        "labels": [],
        "datasets": []
    }

    # Distinct palette colors for Chart.js lines
    colors = [
        {"border": "#0d6efd", "bg": "rgba(13, 110, 253, 0.1)"},   # Blue
        {"border": "#198754", "bg": "rgba(25, 135, 84, 0.1)"},    # Green
        {"border": "#fd7e14", "bg": "rgba(253, 126, 20, 0.1)"},   # Orange
        {"border": "#6f42c1", "bg": "rgba(111, 66, 193, 0.1)"},   # Purple
        {"border": "#0dcaf0", "bg": "rgba(13, 202, 240, 0.1)"},   # Cyan
        {"border": "#d63384", "bg": "rgba(214, 51, 132, 0.1)"}    # Pink
    ]

    # Fetch up to the last 15 readings per device and right-align along the latest timeline
    device_series = []
    max_points = 0
    longest_timestamps = []

    for dev in devices:
        metrics = database.fetch_all("""
            SELECT latency_ms, timestamp FROM metrics 
            WHERE device_id = %s 
            ORDER BY id DESC LIMIT 15
        """, (dev['id'],))
        metrics.reverse()
        device_series.append((dev, metrics))
        if len(metrics) > max_points:
            max_points = len(metrics)
            longest_timestamps = [str(m['timestamp'])[-8:] for m in metrics]

    chart_data["labels"] = longest_timestamps

    for idx, (dev, metrics) in enumerate(device_series):
        points = [m['latency_ms'] if m['latency_ms'] is not None else 0 for m in metrics]
        # Left-pad shorter histories with None so all series align at the latest timestamps
        if len(points) < max_points:
            points = [None] * (max_points - len(points)) + points

        color = colors[idx % len(colors)]
        chart_data["datasets"].append({
            "label": dev['name'],
            "data": points,
            "borderColor": color["border"],
            "backgroundColor": color["bg"],
            "tension": 0.3,
            "fill": True,
            "spanGaps": True
        })

    return jsonify(chart_data)


@app.route("/api/devices", methods=["GET", "POST"])
def api_devices():
    """List all devices or register a new institutional device with real live verification."""
    if request.method == "POST":
        data = request.get_json() or request.form
        name = data.get("name", "").strip()
        target = data.get("ip_address", "").strip()
        hostname = (data.get("hostname") or "").strip() or None
        raw_mac = (data.get("mac_address") or "").strip()
        dev_type = data.get("device_type", "Workstation").strip()
        location = data.get("location", "Institutional Lab").strip()
        require_reachable = bool(data.get("require_reachable", False))

        if not name or not target:
            return jsonify({"status": "error", "message": "Name and IP address (or hostname) are required."}), 400

        if not _is_valid_host(target):
            return jsonify({"status": "error", "message": "Please enter a valid IP address or hostname."}), 400

        if hostname and not _is_valid_host(hostname):
            return jsonify({"status": "error", "message": "Please enter a valid hostname."}), 400

        mac_address = None
        if raw_mac:
            mac_address = monitor.normalize_mac(raw_mac)
            if not mac_address:
                return jsonify({"status": "error", "message": "Invalid MAC address format (use AA:BB:CC:DD:EE:FF)."}), 400

        # If user entered a hostname into the primary target field, resolve it to a real IP
        ip = target
        if not _is_ip_literal(target):
            if not hostname:
                hostname = target
            resolved_ip = monitor.resolve_hostname(target)
            if resolved_ip:
                ip = resolved_ip
            elif require_reachable:
                return jsonify({
                    "status": "error",
                    "message": f"Could not resolve hostname '{target}' on the network."
                }), 422

        # Check for duplicate IP
        existing = database.fetch_one("SELECT id FROM devices WHERE ip_address = %s", (ip,))
        if existing:
            return jsonify({"status": "error", "message": f"Device with IP {ip} already exists."}), 409

        # Execute real live probe to verify reachability and discover real metadata
        probe = monitor.ping_device(ip, count=2, timeout_sec=1, device_type=dev_type)
        if require_reachable and probe["status"] == "OFFLINE":
            return jsonify({
                "status": "error",
                "message": (
                    f"Host '{ip}' did not respond to ICMP ping (100% packet loss). "
                    "Verify the device is online or uncheck 'Verify host is reachable'."
                )
            }), 422

        if not hostname and _is_ip_literal(ip):
            hostname = monitor.reverse_dns(ip)

        if not mac_address and probe["status"] != "OFFLINE" and not ip.startswith("127.") and ip != "localhost":
            ip_to_mac, _ = monitor.get_arp_mappings()
            mac_address = ip_to_mac.get(ip)

        engine = database.get_active_engine()
        last_checked_expr = "CURRENT_TIMESTAMP" if engine == "mysql" else "datetime('now')"
        sql = f"""
            INSERT INTO devices (name, ip_address, hostname, mac_address, device_type, location, status, last_checked)
            VALUES (%s, %s, %s, %s, %s, %s, %s, {last_checked_expr})
        """
        new_id = database.insert_and_get_id(
            sql,
            (name, ip, hostname, mac_address, dev_type, location, probe["status"])
        )
        database.execute_query(
            "INSERT INTO metrics (device_id, latency_ms, packet_loss, status) VALUES (%s, %s, %s, %s)",
            (new_id, probe["latency_ms"], probe["packet_loss"], probe["status"])
        )

        return jsonify({
            "status": "success",
            "device_id": new_id,
            "ip_address": ip,
            "hostname": hostname,
            "mac_address": mac_address,
            "probe_status": probe["status"],
            "latency_ms": probe["latency_ms"],
            "message": f"Device registered ({probe['status']})."
        }), 201

    devices = database.fetch_all("SELECT * FROM devices ORDER BY id ASC")
    return jsonify(devices)


@app.route("/api/devices/discover", methods=["POST"])
def api_discover_devices():
    """Scans the active local subnet to discover real online devices on the network."""
    discovery = monitor.discover_local_network()
    return jsonify({"status": "success", **discovery})


@app.route("/api/devices/<int:device_id>", methods=["DELETE"])
def api_delete_device(device_id):
    """Deletes a device and cascades to its metrics and alerts."""
    database.execute_query("DELETE FROM devices WHERE id = %s", (device_id,))
    return jsonify({"status": "success", "message": f"Device #{device_id} deleted."})


@app.route("/api/devices/<int:device_id>/ping", methods=["POST"])
def api_ping_device(device_id):
    """Triggers an immediate on-demand probe for a single device."""
    dev = database.fetch_one("SELECT * FROM devices WHERE id = %s", (device_id,))
    if not dev:
        return jsonify({"status": "error", "message": "Device not found."}), 404

    result = monitor.probe_and_record(dev)
    return jsonify({"status": "success", "result": result})


@app.route("/api/alerts/active", methods=["GET"])
def api_active_alerts():
    """Returns active unresolved alerts for live dashboard updates."""
    alerts = _query_alerts(status="active", limit=10)
    for alert in alerts:
        if alert.get("created_at") is not None:
            alert["created_at"] = str(alert["created_at"])
    return jsonify(alerts)


@app.route("/api/alerts/export", methods=["GET"])
def api_export_alerts():
    """Exports filtered anomaly alerts as a downloadable CSV report."""
    severity = request.args.get("severity", "ALL").upper()
    status = request.args.get("status", "all").lower()
    alerts = _query_alerts(severity=severity, status=status, limit=1000)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Alert ID", "Severity", "Device Name", "IP Address", "Device Type",
        "Alert Type", "Message", "Recorded Value", "Threshold Value",
        "Status", "Created At"
    ])
    for a in alerts:
        writer.writerow([
            a["id"],
            a["severity"],
            a["device_name"],
            a["ip_address"],
            a["device_type"],
            a["alert_type"],
            a["message"],
            a["metric_value"] if a["metric_value"] is not None else "",
            a["threshold_value"] if a["threshold_value"] is not None else "",
            "Resolved" if a["is_resolved"] else "Active",
            str(a["created_at"])
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=anomaly_alerts_report.csv"}
    )


@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
def api_resolve_alert(alert_id):
    """Marks an active anomaly alert as resolved by the network administrator."""
    database.execute_query("UPDATE alerts SET is_resolved = 1 WHERE id = %s", (alert_id,))
    return jsonify({"status": "success", "message": f"Alert #{alert_id} resolved."})


@app.route("/api/simulate/<int:device_id>/<string:action>", methods=["POST"])
def api_simulate_anomaly(device_id, action):
    """
    Demonstration helper endpoint:
    Action can be 'spike' (latency jump to ~300ms) or 'drop' (100% loss / host down).
    Injects the anomaly and immediately probes the device to display the alert live!
    """
    dev = database.fetch_one("SELECT * FROM devices WHERE id = %s", (device_id,))
    if not dev:
        return jsonify({"status": "error", "message": "Device not found."}), 404

    anomaly_type = "spike" if action == "spike" else "drop"
    monitor.inject_anomaly(device_id, anomaly_type=anomaly_type, duration_seconds=30)
    
    # Run immediate probe to reflect on dashboard
    probe_result = monitor.probe_and_record(dev)

    return jsonify({
        "status": "success",
        "action": action,
        "device": dev['name'],
        "probe_result": probe_result,
        "message": f"Simulated {action} anomaly injected for {dev['name']}."
    })


if __name__ == "__main__":
    print(f"\n==================================================================")
    print(f" Intelligent Network Performance Monitoring & Anomaly Detection")
    print(f" Starting Web Dashboard at: http://{config.FLASK_HOST}:{config.FLASK_PORT}")
    print(f" Database Mode: {database.get_active_engine().upper()}")
    print(f"==================================================================\n")
    app.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=config.DEBUG,
        use_reloader=False
    )
