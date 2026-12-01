-- CyberShield AI MySQL Schema (cybershield_db)
CREATE DATABASE IF NOT EXISTS cybershield_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE cybershield_db;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(191) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    hashed_password VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'Security Analyst',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_username (username),
    INDEX idx_users_email (email)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS predictions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    prediction_type VARCHAR(48) NOT NULL,
    model_name VARCHAR(64) NOT NULL,
    target_identifier VARCHAR(255) NOT NULL,
    predicted_label VARCHAR(64) NOT NULL,
    attack_category VARCHAR(64) NOT NULL,
    confidence_score DOUBLE NULL,
    risk_severity VARCHAR(24) NOT NULL,
    data_source_type VARCHAR(32) NOT NULL DEFAULT 'user_input',
    details_json JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_predictions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_pred_type (prediction_type),
    INDEX idx_pred_cat (attack_category),
    INDEX idx_pred_created (created_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS network_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    batch_id VARCHAR(64) NOT NULL,
    src_ip VARCHAR(64) NOT NULL,
    dst_ip VARCHAR(64) NOT NULL,
    dst_port INT NOT NULL DEFAULT 0,
    protocol VARCHAR(24) NOT NULL DEFAULT 'TCP',
    duration DOUBLE NOT NULL DEFAULT 0,
    packet_count INT NOT NULL DEFAULT 0,
    byte_count INT NOT NULL DEFAULT 0,
    predicted_label VARCHAR(64) NOT NULL,
    attack_category VARCHAR(64) NOT NULL,
    confidence_score DOUBLE NULL,
    risk_severity VARCHAR(24) NOT NULL,
    model_used VARCHAR(64) NOT NULL,
    top_features_json JSON NULL,
    recommended_action TEXT NULL,
    data_source_type VARCHAR(32) NOT NULL DEFAULT 'uploaded_csv',
    event_timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_net_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_net_batch (batch_id),
    INDEX idx_net_src (src_ip),
    INDEX idx_net_cat (attack_category),
    INDEX idx_net_ts (event_timestamp)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    assigned_to INT NULL,
    prediction_id INT NULL,
    title VARCHAR(180) NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity VARCHAR(24) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'New',
    description TEXT NOT NULL,
    source_ip VARCHAR(64) NULL,
    target_asset VARCHAR(128) NULL,
    recommended_action TEXT NULL,
    analyst_notes TEXT NULL,
    data_source_type VARCHAR(32) NOT NULL DEFAULT 'uploaded_csv',
    resolved_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_alert_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_alert_assignee FOREIGN KEY (assigned_to) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_alert_pred FOREIGN KEY (prediction_id) REFERENCES predictions(id) ON DELETE SET NULL,
    INDEX idx_alert_sev (severity),
    INDEX idx_alert_status (status),
    INDEX idx_alert_created (created_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS phishing_scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    url TEXT NOT NULL,
    domain VARCHAR(255) NOT NULL,
    predicted_label VARCHAR(32) NOT NULL,
    confidence_score DOUBLE NOT NULL,
    risk_level VARCHAR(24) NOT NULL,
    risk_score DOUBLE NOT NULL,
    model_used VARCHAR(64) NOT NULL,
    features_json JSON NOT NULL,
    explanation_json JSON NOT NULL,
    recommendations_json JSON NOT NULL,
    uncertainty_notice TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_phish_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_phish_domain (domain),
    INDEX idx_phish_created (created_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS anomaly_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    batch_id VARCHAR(64) NOT NULL,
    source_ip VARCHAR(64) NOT NULL,
    destination_port INT NOT NULL DEFAULT 0,
    packet_rate DOUBLE NOT NULL DEFAULT 0,
    byte_volume DOUBLE NOT NULL DEFAULT 0,
    anomaly_score DOUBLE NOT NULL,
    is_anomaly BOOLEAN NOT NULL DEFAULT FALSE,
    risk_level VARCHAR(24) NOT NULL,
    explanation_json JSON NULL,
    data_source_type VARCHAR(32) NOT NULL DEFAULT 'uploaded_csv',
    event_timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_anom_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_anom_batch (batch_id),
    INDEX idx_anom_flag (is_anomaly),
    INDEX idx_anom_ts (event_timestamp)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS model_metrics (
    id INT AUTO_INCREMENT PRIMARY KEY,
    model_key VARCHAR(64) NOT NULL UNIQUE,
    model_name VARCHAR(120) NOT NULL,
    task_type VARCHAR(48) NOT NULL,
    dataset_name VARCHAR(120) NOT NULL,
    dataset_rows INT NOT NULL DEFAULT 0,
    accuracy DOUBLE NULL,
    precision_score DOUBLE NULL,
    recall_score DOUBLE NULL,
    f1_score DOUBLE NULL,
    roc_auc DOUBLE NULL,
    false_positive_rate DOUBLE NULL,
    training_time_sec DOUBLE NOT NULL DEFAULT 0,
    confusion_matrix_json JSON NULL,
    class_report_json JSON NULL,
    shap_importance_json JSON NULL,
    trained_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64) NULL,
    ip_address VARCHAR(64) NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'success',
    details_json JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_audit_action (action),
    INDEX idx_audit_created (created_at)
) ENGINE=InnoDB;
