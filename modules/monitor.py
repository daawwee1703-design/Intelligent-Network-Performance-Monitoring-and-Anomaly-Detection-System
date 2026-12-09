"""
Network Performance Monitor Module.
Probes monitored institutional network hosts using ICMP ping,
calculates latency and packet loss, saves metrics to the database,
and invokes the anomaly detection engine.
"""

import os
import sys
import re
import time
import socket
import random
import ipaddress
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import config
import database
from modules import detector

# Dictionary to inject temporary manual anomalies for project demonstrations
# Format: {device_id: {"type": "spike" | "drop", "expiry": timestamp}}
MANUAL_INJECTIONS = {}


def inject_anomaly(device_id, anomaly_type="spike", duration_seconds=30):
    """Allows web UI or CLI to trigger a temporary latency spike or outage for grading demonstrations."""
    MANUAL_INJECTIONS[device_id] = {
        "type": anomaly_type,
        "expiry": time.time() + duration_seconds
    }
    print(f"[Monitor] Injected manual {anomaly_type} anomaly into device #{device_id} for {duration_seconds}s.")


def _generate_simulated_ping(ip_address, device_type="Workstation"):
    """Generates realistic institutional network telemetry if network sockets or IP driver are restricted."""
    if "127.0.0.1" in ip_address or "localhost" in ip_address:
        base_latency = 0.5
        jitter = random.uniform(0.1, 0.4)
    elif "192.168." in ip_address or "10." in ip_address:
        base_latency = 2.0
        jitter = random.uniform(0.5, 2.5)
    else:
        # Public DNS or external services (e.g. 8.8.8.8, 1.1.1.1)
        base_latency = 16.0
        jitter = random.uniform(1.0, 7.0)

    latency = round(base_latency + jitter, 2)
    return {
        "ip": ip_address,
        "latency_ms": latency,
        "packet_loss": 0.0,
        "status": "ONLINE"
    }


def ping_device(ip_address, count=None, timeout_sec=None, device_type="Workstation"):
    """
    Executes a standard ICMP ping on Windows:
    'ping -n <count> -w <timeout_ms> <ip>'
    Parses latency (RTT in ms), packet loss percentage, and reachability status.
    Falls back gracefully to realistic simulation if Windows IP driver is restricted.
    """
    if config.SIMULATION_MODE:
        return _generate_simulated_ping(ip_address, device_type)

    if count is None:
        count = config.PING_PACKET_COUNT
    if timeout_sec is None:
        timeout_sec = config.PING_TIMEOUT_SECONDS

    timeout_ms = int(timeout_sec * 1000)
    cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), str(ip_address)]

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout_sec * count + 4
        )
        output = proc.stdout
    except Exception as e:
        print(f"[Monitor] Error pinging {ip_address}: {e}")
        return {
            "ip": ip_address,
            "latency_ms": None,
            "packet_loss": 100.0,
            "status": "OFFLINE"
        }

    # 1. Parse packet loss percentage
    loss_match = re.search(r"\((\d+)%\s*loss\)", output, re.IGNORECASE)
    packet_loss = float(loss_match.group(1)) if loss_match else 100.0

    # 2. Parse latency (only if host actually replied with RTT)
    latency_ms = None
    if packet_loss < 100.0:
        # Check for summary average: "Average = 14ms"
        avg_match = re.search(r"Average\s*=\s*(\d+)ms", output, re.IGNORECASE)
        if avg_match:
            latency_ms = float(avg_match.group(1))
        else:
            # Fallback: extract individual reply times e.g. "time=12ms" or "time<1ms"
            reply_matches = re.findall(r"time([=<])(\d+(?:\.\d+)?)ms", output, re.IGNORECASE)
            if reply_matches:
                times = [0.5 if op == "<" and float(val) <= 1.0 else float(val) for op, val in reply_matches]
                latency_ms = round(sum(times) / len(times), 2)

    # 3. Determine real status (Windows prints 0% loss on "Destination host unreachable" with no RTT)
    if packet_loss >= 100.0 or latency_ms is None:
        status = "OFFLINE"
        latency_ms = None
        packet_loss = 100.0
    elif packet_loss > 0.0:
        status = "DEGRADED"
    else:
        status = "ONLINE"

    return {
        "ip": ip_address,
        "latency_ms": latency_ms,
        "packet_loss": packet_loss,
        "status": status
    }


_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_ARP_ROW_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s+\w+",
    re.MULTILINE
)


def normalize_mac(mac):
    """Normalizes a MAC address string to AA:BB:CC:DD:EE:FF, or returns None if invalid."""
    if not mac:
        return None
    cleaned = mac.strip()
    if not _MAC_RE.match(cleaned):
        return None
    return cleaned.replace("-", ":").upper()


def parse_arp_table(arp_output):
    """Parses Windows `arp -a` output into (ip_to_mac, mac_to_ip) dictionaries."""
    ip_to_mac = {}
    mac_to_ip = {}
    if not arp_output:
        return ip_to_mac, mac_to_ip

    for ip, raw_mac in _ARP_ROW_RE.findall(arp_output):
        mac = normalize_mac(raw_mac)
        if not mac:
            continue
        # Ignore broadcast and multicast MAC entries
        if mac == "FF:FF:FF:FF:FF:FF" or mac.startswith("01:00:5E:") or mac.startswith("33:33:"):
            continue
        ip_to_mac[ip] = mac
        mac_to_ip[mac] = ip
    return ip_to_mac, mac_to_ip


def get_arp_mappings():
    """Reads the local OS ARP table safely. Returns empty dicts if unavailable."""
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3
        )
        return parse_arp_table(proc.stdout)
    except Exception:
        return {}, {}


def resolve_hostname(hostname):
    """Resolves a DNS/mDNS hostname to an IPv4 address, or returns None on failure."""
    if not hostname:
        return None
    try:
        return socket.gethostbyname(hostname.strip())
    except OSError:
        return None


def reverse_dns(ip_address):
    """Performs reverse DNS lookup for an IP address. Returns hostname or None."""
    if not ip_address:
        return None
    try:
        host, _, _ = socket.gethostbyaddr(ip_address)
        return host
    except OSError:
        return None


def get_local_network_info():
    """
    Detects the machine's active local IPv4 address, /24 subnet prefix, and default gateway.
    """
    local_ip = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
        sock.close()
    except OSError:
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            local_ip = None

    gateway_ip = None
    try:
        proc = subprocess.run(
            ["ipconfig"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3
        )
        # Match Windows Default Gateway IPv4
        gateways = re.findall(r"Default Gateway[^\r\n]*?:\s*(\d{1,3}(?:\.\d{1,3}){3})", proc.stdout)
        if gateways:
            gateway_ip = gateways[0]
    except Exception:
        pass

    subnet_prefix = None
    if local_ip and "." in local_ip:
        parts = local_ip.split(".")
        if len(parts) == 4:
            subnet_prefix = ".".join(parts[:3])

    return {
        "local_ip": local_ip,
        "gateway_ip": gateway_ip,
        "subnet_prefix": subnet_prefix,
        "subnet_cidr": f"{subnet_prefix}.0/24" if subnet_prefix else None
    }


def discover_local_network(max_workers=48):
    """
    Scans the active local /24 subnet using fast parallel ICMP pings + ARP table + reverse DNS
    to discover real live devices currently connected to the network.
    """
    net_info = get_local_network_info()
    prefix = net_info.get("subnet_prefix")
    local_ip = net_info.get("local_ip")
    gateway_ip = net_info.get("gateway_ip")

    if not prefix:
        return {"network": net_info, "hosts": []}

    target_ips = [f"{prefix}.{i}" for i in range(1, 255)]
    ping_results = {}

    def _quick_ping(ip):
        res = ping_device(ip, count=1, timeout_sec=0.35)
        return ip, res

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_quick_ping, ip) for ip in target_ips]
        for fut in as_completed(futures):
            try:
                ip, res = fut.result()
                if res["status"] != "OFFLINE":
                    ping_results[ip] = res
            except Exception:
                pass

    # Read updated OS ARP table (includes hosts that didn't reply to ICMP but responded to ARP!)
    ip_to_mac, _ = get_arp_mappings()

    # Collect all real hosts in this subnet seen via ping or ARP
    candidate_ips = set(ping_results.keys())
    for arp_ip in ip_to_mac:
        if arp_ip.startswith(f"{prefix}."):
            candidate_ips.add(arp_ip)
    if local_ip:
        candidate_ips.add(local_ip)

    existing_rows = database.fetch_all("SELECT ip_address, mac_address FROM devices")
    existing_ips = {r["ip_address"] for r in existing_rows}
    existing_macs = {normalize_mac(r.get("mac_address")) for r in existing_rows if r.get("mac_address")}

    # Resolve hostnames in parallel so multiple unresponsive PTR lookups don't serialize
    hostnames = {}
    remote_ips = [ip for ip in candidate_ips if ip != local_ip]
    if remote_ips:
        with ThreadPoolExecutor(max_workers=min(16, len(remote_ips))) as rpool:
            future_map = {rpool.submit(reverse_dns, ip): ip for ip in remote_ips}
            for fut in as_completed(future_map):
                rip = future_map[fut]
                try:
                    hostnames[rip] = fut.result()
                except Exception:
                    hostnames[rip] = None

    discovered = []
    for ip in sorted(candidate_ips, key=lambda s: tuple(int(p) for p in s.split("."))):
        mac = ip_to_mac.get(ip)
        res = ping_results.get(ip)
        is_gateway = (ip == gateway_ip)
        is_local = (ip == local_ip)
        hostname = socket.gethostname() if is_local else hostnames.get(ip)

        if is_gateway:
            suggested_type = "Router"
            suggested_name = hostname or "Network Gateway Router"
        elif is_local:
            suggested_type = "Server"
            suggested_name = hostname or "This Computer"
        else:
            suggested_type = "Workstation"
            suggested_name = hostname or f"Device {ip}"

        discovered.append({
            "ip_address": ip,
            "hostname": hostname,
            "mac_address": mac,
            "latency_ms": res["latency_ms"] if res else None,
            "status": res["status"] if res else "ONLINE (ARP)",
            "is_gateway": is_gateway,
            "is_local_host": is_local,
            "suggested_name": suggested_name,
            "suggested_type": suggested_type,
            "already_registered": (ip in existing_ips) or (mac is not None and mac in existing_macs)
        })

    return {"network": net_info, "hosts": discovered}


def _update_device_ip(dev_id, device_name, old_ip, new_ip, source_label):
    """Updates a device's IP address in DB if unique and logs an informational IP_CHANGED event."""
    if not new_ip or new_ip == old_ip:
        return False

    conflict = database.fetch_one(
        "SELECT id FROM devices WHERE ip_address = %s AND id != %s",
        (new_ip, dev_id)
    )
    if conflict:
        print(f"[Monitor] Cannot reassign '{device_name}' to {new_ip}: IP already assigned to device #{conflict['id']}.")
        return False

    database.execute_query(
        "UPDATE devices SET ip_address = %s WHERE id = %s",
        (new_ip, dev_id)
    )
    detector.record_alert(
        device_id=dev_id,
        alert_type="IP_CHANGED",
        severity="INFO",
        message=f"Dynamic IP update for '{device_name}' via {source_label}: {old_ip} -> {new_ip}."
    )
    return True


def probe_and_record(device):
    """
    Pings a single device, resolves dynamic DHCP IP changes via hostname or MAC (ARP),
    records time-series metrics, updates device status, and analyzes for anomalies.
    """
    ip = device['ip_address']
    dev_id = device['id']
    name = device['name']
    dev_type = device.get('device_type', 'Workstation')
    hostname = (device.get('hostname') or "").strip() or None
    mac = normalize_mac(device.get('mac_address'))

    # 0. Pre-probe dynamic DNS/mDNS hostname resolution
    if hostname:
        resolved_ip = resolve_hostname(hostname)
        if resolved_ip and resolved_ip != ip:
            if _update_device_ip(dev_id, name, ip, resolved_ip, f"hostname '{hostname}'"):
                ip = resolved_ip

    # Check whether a manual demonstration drop/spike is active
    active_injection = MANUAL_INJECTIONS.get(dev_id)
    if active_injection and time.time() >= active_injection['expiry']:
        del MANUAL_INJECTIONS[dev_id]
        active_injection = None

    result = ping_device(ip, device_type=dev_type)

    # Auto-recover dynamic DHCP IP via MAC address if host appears offline (skip during simulated drop)
    is_simulated_drop = active_injection and active_injection['type'] == 'drop'
    if result['status'] == 'OFFLINE' and mac and not is_simulated_drop:
        _, mac_to_ip = get_arp_mappings()
        candidate_ip = mac_to_ip.get(mac)
        if candidate_ip and candidate_ip != ip:
            retry_res = ping_device(candidate_ip, device_type=dev_type)
            if retry_res['status'] != 'OFFLINE':
                if _update_device_ip(dev_id, name, ip, candidate_ip, f"MAC {mac}"):
                    ip = candidate_ip
                    result = retry_res

    # Auto-learn MAC address from ARP table for reachable LAN hosts if not yet recorded
    if result['status'] != 'OFFLINE' and not mac and not ip.startswith("127.") and ip != "localhost":
        ip_to_mac, _ = get_arp_mappings()
        learned_mac = ip_to_mac.get(ip)
        if learned_mac:
            database.execute_query(
                "UPDATE devices SET mac_address = %s WHERE id = %s",
                (learned_mac, dev_id)
            )
            mac = learned_mac

    # Apply manual demonstration anomaly injections
    if active_injection:
        if active_injection['type'] == 'spike':
            result['latency_ms'] = round(random.uniform(220.0, 380.0), 1)
            result['status'] = 'ONLINE'
            result['packet_loss'] = 5.0
        elif active_injection['type'] == 'drop':
            result['latency_ms'] = None
            result['status'] = 'OFFLINE'
            result['packet_loss'] = 100.0

    # 1. Insert time-series metric record
    insert_metric_sql = """
        INSERT INTO metrics (device_id, latency_ms, packet_loss, status)
        VALUES (%s, %s, %s, %s)
    """
    database.execute_query(
        insert_metric_sql,
        (dev_id, result['latency_ms'], result['packet_loss'], result['status'])
    )

    # 2. Update device status and last_checked timestamp
    engine = database.get_active_engine()
    if engine == 'mysql':
        update_device_sql = """
            UPDATE devices 
            SET status = %s, last_checked = CURRENT_TIMESTAMP
            WHERE id = %s
        """
    else:
        update_device_sql = """
            UPDATE devices 
            SET status = %s, last_checked = datetime('now')
            WHERE id = %s
        """
    database.execute_query(update_device_sql, (result['status'], dev_id))

    # 3. Analyze for anomalies
    triggered = detector.analyze_metric(
        device_id=dev_id,
        device_name=name,
        ip_address=ip,
        latency_ms=result['latency_ms'],
        packet_loss=result['packet_loss'],
        status=result['status']
    )

    result['ip'] = ip
    result['mac_address'] = mac
    result['device_name'] = name
    result['device_id'] = dev_id
    result['triggered_alerts'] = triggered
    return result


def run_monitoring_cycle():
    """Fetches all registered devices and runs a probe on each one."""
    devices = database.fetch_all(
        "SELECT id, name, ip_address, hostname, mac_address, device_type FROM devices"
    )
    if not devices:
        print("[Monitor] No devices found in inventory to monitor.")
        return []

    print(f"\n[Monitor] --- Probing {len(devices)} network devices ---")
    results = []
    for dev in devices:
        res = probe_and_record(dev)
        lat_str = f"{res['latency_ms']:.1f}ms" if res['latency_ms'] is not None else "N/A"
        print(f" - {dev['name']} ({res['ip']}): Status={res['status']}, Latency={lat_str}, Loss={res['packet_loss']}%")
        results.append(res)
    return results


# Background thread worker flag
_monitor_thread = None
_stop_event = threading.Event()


def _monitoring_worker(interval_seconds):
    """Continuous worker function executed inside a daemon thread."""
    print(f"[Monitor] Background monitoring worker started (Cycle interval: {interval_seconds}s).")
    while not _stop_event.is_set():
        try:
            run_monitoring_cycle()
        except Exception as e:
            print(f"[Monitor] Error during monitoring cycle: {e}")
        # Sleep with periodic check for stop event
        _stop_event.wait(interval_seconds)


def start_background_monitor(interval_seconds=None):
    """Starts the network monitor in a background daemon thread."""
    global _monitor_thread
    if interval_seconds is None:
        interval_seconds = config.MONITOR_INTERVAL_SECONDS

    if _monitor_thread is None or not _monitor_thread.is_alive():
        _stop_event.clear()
        _monitor_thread = threading.Thread(
            target=_monitoring_worker,
            args=(interval_seconds,),
            daemon=True
        )
        _monitor_thread.start()
        print("[Monitor] Background monitoring thread initiated.")


def stop_background_monitor():
    """Stops the background monitoring worker."""
    global _stop_event
    _stop_event.set()
    print("[Monitor] Background monitoring stopping...")


if __name__ == "__main__":
    database.init_db()
    print("Testing single network monitoring probe cycle:")
    run_monitoring_cycle()
