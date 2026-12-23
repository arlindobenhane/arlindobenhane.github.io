-- FUSÃOTECHX INTELLIGENCE — esquema da base de dados
-- Compatível com MySQL 8.0+ e MariaDB 10.4+. Importado pelo instalador ou manualmente via phpMyAdmin.
SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(190) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin','investigator','viewer') NOT NULL DEFAULT 'investigator',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  session_version INT UNSIGNED NOT NULL DEFAULT 1,
  last_login_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS settings (
  name VARCHAR(80) PRIMARY KEY,
  value TEXT NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket CHAR(64) PRIMARY KEY,
  hits INT UNSIGNED NOT NULL,
  expires_at DATETIME NOT NULL,
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS investigations (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  reference VARCHAR(24) NOT NULL UNIQUE,
  user_id INT UNSIGNED NOT NULL,
  title VARCHAR(200) NOT NULL,
  objective TEXT NULL,
  legal_basis VARCHAR(255) NULL,
  kind VARCHAR(60) NOT NULL DEFAULT 'geral',
  status ENUM('pending','processing','completed','partial','failed','review') NOT NULL DEFAULT 'pending',
  progress TINYINT UNSIGNED NOT NULL DEFAULT 0,
  analysis LONGTEXT NULL,
  analysed_at DATETIME NULL,
  retention_until DATE NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  started_at DATETIME NULL,
  completed_at DATETIME NULL,
  KEY idx_user (user_id, created_at),
  KEY idx_status (status),
  CONSTRAINT fk_inv_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS files (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  kind ENUM('image','document','derivative') NOT NULL,
  original_name VARCHAR(255) NOT NULL,
  stored_path VARCHAR(255) NOT NULL,
  mime VARCHAR(120) NOT NULL,
  size INT UNSIGNED NOT NULL,
  sha256 CHAR(64) NOT NULL,
  sha1 CHAR(40) NOT NULL,
  md5 CHAR(32) NOT NULL,
  dhash CHAR(16) NULL,
  ahash CHAR(16) NULL,
  phash CHAR(16) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_inv (investigation_id),
  KEY idx_sha (sha256),
  CONSTRAINT fk_file_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS indicators (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  type VARCHAR(20) NOT NULL,
  value TEXT NOT NULL,
  value_hash CHAR(64) NOT NULL,
  origin ENUM('input','discovered','suggested') NOT NULL DEFAULT 'input',
  origin_note VARCHAR(255) NULL,
  depth TINYINT UNSIGNED NOT NULL DEFAULT 0,
  file_id INT UNSIGNED NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_indicator (investigation_id, type, value_hash),
  KEY idx_value (value_hash),
  CONSTRAINT fk_ind_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
  CONSTRAINT fk_ind_file FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Fila de tarefas: uma linha = um coletor aplicado a um indicador.
CREATE TABLE IF NOT EXISTS tasks (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  indicator_id INT UNSIGNED NOT NULL,
  collector VARCHAR(60) NOT NULL,
  module VARCHAR(30) NOT NULL,
  status ENUM('pending','processing','completed','partial','failed','review') NOT NULL DEFAULT 'pending',
  outcome VARCHAR(30) NULL,
  message VARCHAR(500) NULL,
  priority TINYINT UNSIGNED NOT NULL DEFAULT 50,
  attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
  available_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  locked_by CHAR(32) NULL,
  locked_at DATETIME NULL,
  started_at DATETIME NULL,
  finished_at DATETIME NULL,
  UNIQUE KEY uq_task (indicator_id, collector),
  KEY idx_queue (status, available_at, priority),
  KEY idx_lock (locked_by),
  KEY idx_inv (investigation_id, status),
  CONSTRAINT fk_task_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
  CONSTRAINT fk_task_ind FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS findings (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  task_id INT UNSIGNED NULL,
  indicator_id INT UNSIGNED NULL,
  module VARCHAR(30) NOT NULL,
  category VARCHAR(40) NOT NULL,
  title VARCHAR(255) NOT NULL,
  description TEXT NULL,
  data LONGTEXT NULL,
  source_name VARCHAR(120) NOT NULL,
  source_url TEXT NULL,
  image_url TEXT NULL,
  assertion ENUM('fact','indication','hypothesis','unverified') NOT NULL DEFAULT 'unverified',
  match_level VARCHAR(40) NULL,
  severity ENUM('none','low','medium','high') NOT NULL DEFAULT 'none',
  acknowledged_at DATETIME NULL,
  review ENUM('open','relevant','discarded') NOT NULL DEFAULT 'open',
  fingerprint CHAR(64) NOT NULL,
  queried_at DATETIME NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_finding (investigation_id, fingerprint),
  KEY idx_module (module, created_at),
  KEY idx_severity (severity, acknowledged_at),
  CONSTRAINT fk_find_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
  CONSTRAINT fk_find_task FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE SET NULL,
  CONSTRAINT fk_find_ind FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS entities (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  type VARCHAR(20) NOT NULL,
  label VARCHAR(500) NOT NULL,
  entity_key CHAR(64) NOT NULL,
  data TEXT NULL,
  is_input TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_entity (investigation_id, entity_key),
  KEY idx_key (entity_key),
  CONSTRAINT fk_ent_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS relations (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  from_id INT UNSIGNED NOT NULL,
  to_id INT UNSIGNED NOT NULL,
  type VARCHAR(60) NOT NULL,
  explanation VARCHAR(500) NOT NULL,
  source_name VARCHAR(120) NOT NULL,
  source_url TEXT NULL,
  assertion ENUM('fact','indication') NOT NULL DEFAULT 'fact',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_relation (from_id, to_id, type, source_name),
  KEY idx_inv (investigation_id),
  CONSTRAINT fk_rel_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
  CONSTRAINT fk_rel_from FOREIGN KEY (from_id) REFERENCES entities(id) ON DELETE CASCADE,
  CONSTRAINT fk_rel_to FOREIGN KEY (to_id) REFERENCES entities(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS evidence (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  uid VARCHAR(24) NOT NULL UNIQUE,
  investigation_id INT UNSIGNED NOT NULL,
  finding_id INT UNSIGNED NULL,
  file_id INT UNSIGNED NULL,
  type VARCHAR(40) NOT NULL,
  description TEXT NOT NULL,
  source_name VARCHAR(120) NOT NULL,
  source_url TEXT NULL,
  queried_at DATETIME NOT NULL,
  collected_at DATETIME NOT NULL,
  content LONGTEXT NULL,
  sha256 CHAR(64) NULL,
  notes TEXT NULL,
  created_by INT UNSIGNED NULL,
  UNIQUE KEY uq_ev_finding (finding_id),
  KEY idx_inv (investigation_id),
  CONSTRAINT fk_ev_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
  CONSTRAINT fk_ev_find FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL,
  CONSTRAINT fk_ev_file FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS evidence_history (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  evidence_id INT UNSIGNED NOT NULL,
  user_id INT UNSIGNED NULL,
  action VARCHAR(40) NOT NULL,
  old_value TEXT NULL,
  new_value TEXT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_ev (evidence_id),
  CONSTRAINT fk_hist_ev FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS integrations (
  slug VARCHAR(40) PRIMARY KEY,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  credentials TEXT NULL,
  daily_limit INT UNSIGNED NULL,
  used_today INT UNSIGNED NOT NULL DEFAULT 0,
  usage_date DATE NULL,
  last_test_at DATETIME NULL,
  last_test_ok TINYINT(1) NULL,
  last_test_message VARCHAR(255) NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS source_cache (
  cache_key CHAR(64) PRIMARY KEY,
  http_status SMALLINT UNSIGNED NOT NULL,
  headers TEXT NULL,
  body LONGBLOB NULL,
  fetched_at DATETIME NOT NULL,
  expires_at DATETIME NOT NULL,
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Todas as consultas a fontes, incluindo as que falharam ou não devolveram nada.
CREATE TABLE IF NOT EXISTS source_log (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  task_id INT UNSIGNED NULL,
  source_name VARCHAR(120) NOT NULL,
  target VARCHAR(500) NULL,
  outcome VARCHAR(30) NOT NULL,
  http_status SMALLINT UNSIGNED NULL,
  duration_ms INT UNSIGNED NULL,
  from_cache TINYINT(1) NOT NULL DEFAULT 0,
  message VARCHAR(500) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_inv (investigation_id),
  CONSTRAINT fk_slog_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reports (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  investigation_id INT UNSIGNED NOT NULL,
  user_id INT UNSIGNED NULL,
  filename VARCHAR(190) NOT NULL,
  size INT UNSIGNED NOT NULL,
  sha256 CHAR(64) NOT NULL,
  automatic TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_inv (investigation_id),
  CONSTRAINT fk_rep_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Cadeia de hashes: cada linha inclui o hash da anterior, tornando alterações detetáveis.
CREATE TABLE IF NOT EXISTS audit_logs (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NULL,
  user_email VARCHAR(190) NULL,
  action VARCHAR(60) NOT NULL,
  target VARCHAR(190) NULL,
  detail TEXT NULL,
  ip VARCHAR(45) NULL,
  user_agent VARCHAR(255) NULL,
  created_at DATETIME NOT NULL,
  prev_hash CHAR(64) NOT NULL,
  row_hash CHAR(64) NOT NULL,
  KEY idx_created (created_at),
  KEY idx_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 1;
