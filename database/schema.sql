-- AegisAI MySQL 8+ / MariaDB Compatible Database Schema
-- Stores users (bcrypt), log sources, raw logs, ML alerts, correlated incidents,
-- user phishing checks, dynamic detection rules/thresholds, reports, and audit logs.

CREATE DATABASE IF NOT EXISTS aegis_ai
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE aegis_ai;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  email VARCHAR(160) NOT NULL UNIQUE,
  full_name VARCHAR(120) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin', 'analyst', 'user') NOT NULL DEFAULT 'user',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  last_login_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS log_sources (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  source_type ENUM('syslog', 'firewall', 'auth', 'dns', 'web_proxy', 'endpoint') NOT NULL,
  host_or_ip VARCHAR(120) NOT NULL,
  ingest_protocol VARCHAR(40) NOT NULL DEFAULT 'JSON/HTTPS',
  description VARCHAR(255) NOT NULL DEFAULT '',
  status ENUM('active', 'paused') NOT NULL DEFAULT 'active',
  events_ingested INT NOT NULL DEFAULT 0,
  last_event_at DATETIME NULL,
  created_by_id INT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_sources_user FOREIGN KEY (created_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS detection_rules (
  id INT AUTO_INCREMENT PRIMARY KEY,
  rule_code VARCHAR(40) NOT NULL UNIQUE,
  name VARCHAR(140) NOT NULL,
  module_name ENUM('phishing', 'intrusion', 'log_anomaly', 'correlation') NOT NULL,
  attack_type VARCHAR(80) NOT NULL,
  risk_threshold INT NOT NULL DEFAULT 60,
  min_events_to_correlate INT NOT NULL DEFAULT 2,
  time_window_minutes INT NOT NULL DEFAULT 30,
  severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'high',
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  description VARCHAR(500) NOT NULL DEFAULT '',
  updated_by_id INT NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_rules_user FOREIGN KEY (updated_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS incidents (
  id INT AUTO_INCREMENT PRIMARY KEY,
  incident_code VARCHAR(40) NOT NULL UNIQUE,
  title VARCHAR(200) NOT NULL,
  primary_attack_type VARCHAR(80) NOT NULL,
  risk_score INT NOT NULL DEFAULT 0,
  severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
  status ENUM('open', 'investigating', 'resolved') NOT NULL DEFAULT 'open',
  correlated_modules_json JSON NOT NULL,
  alert_count INT NOT NULL DEFAULT 1,
  affected_user VARCHAR(120) NOT NULL DEFAULT '',
  affected_device VARCHAR(120) NOT NULL DEFAULT '',
  source_ip VARCHAR(64) NOT NULL DEFAULT '',
  short_reason VARCHAR(500) NOT NULL DEFAULT '',
  timeline_json JSON NOT NULL,
  assigned_analyst_id INT NULL,
  resolution_notes TEXT NULL,
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  resolved_at DATETIME NULL,
  INDEX idx_inc_status (status),
  INDEX idx_inc_attack (primary_attack_type),
  INDEX idx_inc_user_device (affected_user, affected_device, last_seen),
  CONSTRAINT fk_inc_analyst FOREIGN KEY (assigned_analyst_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS raw_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  source_id INT NULL,
  timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  actor_user VARCHAR(120) NOT NULL DEFAULT '',
  device_name VARCHAR(120) NOT NULL DEFAULT '',
  source_ip VARCHAR(64) NOT NULL DEFAULT '',
  dest_ip VARCHAR(64) NOT NULL DEFAULT '',
  event_type VARCHAR(80) NOT NULL DEFAULT 'system_log',
  log_level ENUM('INFO', 'WARN', 'ERROR', 'CRITICAL') NOT NULL DEFAULT 'INFO',
  message TEXT NOT NULL,
  payload_json JSON NULL,
  analyzed TINYINT(1) NOT NULL DEFAULT 1,
  INDEX idx_raw_ts (timestamp),
  INDEX idx_raw_actor_dev (actor_user, device_name),
  INDEX idx_raw_event_type (event_type),
  CONSTRAINT fk_raw_source FOREIGN KEY (source_id) REFERENCES log_sources(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  incident_id INT NULL,
  source_id INT NULL,
  raw_log_id INT NULL,
  module_name ENUM('phishing', 'intrusion', 'log_anomaly') NOT NULL,
  attack_type VARCHAR(80) NOT NULL,
  severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
  risk_score INT NOT NULL DEFAULT 0,
  confidence INT NOT NULL DEFAULT 0,
  title VARCHAR(200) NOT NULL,
  short_reason VARCHAR(500) NOT NULL,
  actor_user VARCHAR(120) NOT NULL DEFAULT '',
  device_name VARCHAR(120) NOT NULL DEFAULT '',
  source_ip VARCHAR(64) NOT NULL DEFAULT '',
  evidence_json JSON NOT NULL,
  status ENUM('open', 'correlated', 'resolved', 'false_positive') NOT NULL DEFAULT 'open',
  detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_alert_attack_type (attack_type),
  INDEX idx_alert_module (module_name),
  INDEX idx_alert_detected (detected_at),
  CONSTRAINT fk_alert_incident FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE SET NULL,
  CONSTRAINT fk_alert_source FOREIGN KEY (source_id) REFERENCES log_sources(id) ON DELETE SET NULL,
  CONSTRAINT fk_alert_raw FOREIGN KEY (raw_log_id) REFERENCES raw_logs(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS phishing_submissions (
  id INT AUTO_INCREMENT PRIMARY KEY,
  submitted_by_user_id INT NOT NULL,
  submission_type ENUM('email', 'url', 'domain') NOT NULL DEFAULT 'url',
  target_value VARCHAR(512) NOT NULL,
  email_subject VARCHAR(255) NOT NULL DEFAULT '',
  email_body TEXT NULL,
  verdict ENUM('safe', 'suspicious', 'dangerous') NOT NULL,
  risk_score INT NOT NULL DEFAULT 0,
  confidence INT NOT NULL DEFAULT 0,
  reasons_json JSON NOT NULL,
  linked_alert_id INT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_phish_user FOREIGN KEY (submitted_by_user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_phish_alert FOREIGN KEY (linked_alert_id) REFERENCES alerts(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  actor_user_id INT NULL,
  actor_username VARCHAR(64) NOT NULL,
  actor_role VARCHAR(32) NOT NULL,
  action VARCHAR(80) NOT NULL,
  resource_type VARCHAR(60) NOT NULL,
  resource_id VARCHAR(64) NOT NULL DEFAULT '',
  details VARCHAR(500) NOT NULL DEFAULT '',
  ip_address VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_audit_created (created_at),
  INDEX idx_audit_action (action),
  CONSTRAINT fk_audit_user FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_reports (
  id INT AUTO_INCREMENT PRIMARY KEY,
  report_title VARCHAR(180) NOT NULL,
  report_type VARCHAR(60) NOT NULL DEFAULT 'Executive Summary',
  generated_by_id INT NULL,
  period_days INT NOT NULL DEFAULT 7,
  summary_json JSON NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_report_user FOREIGN KEY (generated_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS website_file_baselines (
  id INT AUTO_INCREMENT PRIMARY KEY,
  rel_path VARCHAR(255) NOT NULL UNIQUE,
  sha256_hash VARCHAR(64) NOT NULL,
  file_size INT NOT NULL DEFAULT 0,
  status ENUM('baseline', 'modified', 'missing', 'untracked_script') NOT NULL DEFAULT 'baseline',
  last_checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_advisories (
  id INT AUTO_INCREMENT PRIMARY KEY,
  check_code VARCHAR(50) NOT NULL UNIQUE,
  category VARCHAR(60) NOT NULL DEFAULT 'Web Hardening',
  title VARCHAR(180) NOT NULL,
  severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
  status ENUM('fail', 'warn', 'pass', 'acknowledged') NOT NULL DEFAULT 'warn',
  current_value VARCHAR(255) NOT NULL DEFAULT '',
  recommendation TEXT NOT NULL,
  impact VARCHAR(300) NOT NULL DEFAULT '',
  auto_fix_hint TEXT NOT NULL,
  acknowledged_by_id INT NULL,
  acknowledged_at DATETIME NULL,
  last_checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_adv_user FOREIGN KEY (acknowledged_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS monitor_state (
  state_key VARCHAR(80) PRIMARY KEY,
  state_value JSON NOT NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;
