CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    public_key VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL,
    student_id VARCHAR(32) NULL UNIQUE,
    demo_private_key TEXT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_role (role),
    INDEX idx_student_id (student_id)
);

CREATE TABLE IF NOT EXISTS attendance_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    student_id VARCHAR(32) NOT NULL,
    action VARCHAR(20) NOT NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    duration_seconds INT NULL,
    duration_readable VARCHAR(100) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_attendance_tx (student_id, action, tx_timestamp),
    INDEX idx_attendance_student (student_id),
    INDEX idx_attendance_time (readable_time)
);

CREATE TABLE IF NOT EXISTS leave_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    leave_id VARCHAR(64) NOT NULL UNIQUE,
    student_id VARCHAR(32) NOT NULL,
    reason TEXT NOT NULL,
    start_time DATETIME NOT NULL,
    end_time DATETIME NOT NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    approver VARCHAR(100) NULL,
    approver_id VARCHAR(64) NULL,
    approval_comment TEXT NULL,
    approval_time DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_leave_student (student_id),
    INDEX idx_leave_status (status),
    INDEX idx_leave_time (start_time, end_time)
);

CREATE TABLE IF NOT EXISTS research_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    file_hash VARCHAR(128) NOT NULL UNIQUE,
    author VARCHAR(100) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_size BIGINT NOT NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    approver VARCHAR(100) NULL,
    approval_comment TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_research_author (author),
    INDEX idx_research_status (status),
    INDEX idx_research_time (readable_time)
);
CREATE TABLE IF NOT EXISTS research_operation_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    log_id VARCHAR(64) NOT NULL UNIQUE,
    research_id VARCHAR(128) NOT NULL,
    file_hash VARCHAR(128) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    operation VARCHAR(32) NOT NULL,
    actor_name VARCHAR(100) NOT NULL,
    actor_role VARCHAR(20) NOT NULL,
    target_name VARCHAR(100) NULL,
    target_role VARCHAR(20) NULL,
    detail TEXT NULL,
    related_file_hash VARCHAR(128) NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_research_log_file (file_hash),
    INDEX idx_research_log_research (research_id),
    INDEX idx_research_log_actor (actor_name),
    INDEX idx_research_log_target (target_name),
    INDEX idx_research_log_time (tx_timestamp)
);

CREATE TABLE IF NOT EXISTS research_shares (
    id INT AUTO_INCREMENT PRIMARY KEY,
    file_hash VARCHAR(128) NOT NULL,
    research_id VARCHAR(128) NOT NULL,
    owner_name VARCHAR(100) NOT NULL,
    target_name VARCHAR(100) NOT NULL,
    target_role VARCHAR(20) NULL,
    detail TEXT NULL,
    shared_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_research_share (file_hash, target_name),
    INDEX idx_research_share_target (target_name),
    INDEX idx_research_share_owner (owner_name),
    INDEX idx_research_share_research (research_id),
    INDEX idx_research_share_time (tx_timestamp)
);
