-- =====================================================================
-- Project: Intelligent Network Performance Monitoring & Anomaly Detection
-- Target: Small Institutional Networks (University/School/Lab)
-- Database Initialization Script (schema.sql)
-- =====================================================================

CREATE DATABASE IF NOT EXISTS network_monitor;
USE network_monitor;

-- Table 1: Monitored Devices Inventory
CREATE TABLE IF NOT EXISTS devices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45) NOT NULL UNIQUE,
    hostname VARCHAR(255) NULL DEFAULT NULL,         -- Optional DNS/mDNS hostname for DHCP environments
    mac_address VARCHAR(17) NULL DEFAULT NULL,       -- Optional MAC address (AA:BB:CC:DD:EE:FF) for ARP IP rediscovery
    device_type VARCHAR(50) DEFAULT 'Workstation',  -- e.g., Router, Switch, Server, Workstation, Access Point
    location VARCHAR(100) DEFAULT 'Institutional Lab',
    status VARCHAR(20) DEFAULT 'UNKNOWN',           -- ONLINE, OFFLINE, DEGRADED, UNKNOWN
    last_checked TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table 2: Time-series Performance Metrics
CREATE TABLE IF NOT EXISTS metrics (
    id INT AUTO_INCREMENT PRIMARY KEY,
    device_id INT NOT NULL,
    latency_ms FLOAT NULL,                          -- Round-trip time in milliseconds
    packet_loss FLOAT DEFAULT 0.0,                  -- Percentage of dropped packets (0 - 100%)
    status VARCHAR(20) DEFAULT 'ONLINE',            -- ONLINE, OFFLINE, TIMEOUT
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
    INDEX idx_device_time (device_id, timestamp)
);

-- Table 3: Anomaly Detection Alerts
CREATE TABLE IF NOT EXISTS alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    device_id INT NOT NULL,
    alert_type VARCHAR(50) NOT NULL,                -- LATENCY_SPIKE, PACKET_LOSS, HOST_DOWN, UNSTABLE_CONNECTION
    severity VARCHAR(20) DEFAULT 'WARNING',         -- INFO, WARNING, CRITICAL
    message TEXT NOT NULL,
    metric_value FLOAT NULL,                        -- Recorded value that triggered the alert
    threshold_value FLOAT NULL,                     -- Expected baseline or threshold value
    is_resolved BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
    INDEX idx_created (created_at)
);

-- Seed Initial Institutional Network Devices
INSERT INTO devices (name, ip_address, device_type, location, status)
VALUES 
    ('Local Host Server', '127.0.0.1', 'Server', 'Server Room A', 'ONLINE'),
    ('Campus Gateway Router', '192.168.1.1', 'Router', 'Main Telecom Rack', 'UNKNOWN'),
    ('Institutional Core DNS', '8.8.8.8', 'Server', 'External Network Hub', 'UNKNOWN'),
    ('Backup Cloud DNS', '1.1.1.1', 'Server', 'External Network Hub', 'UNKNOWN')
ON DUPLICATE KEY UPDATE name=VALUES(name);
