-- ============================================================
-- CYBERNEXUS XDR — PostgreSQL Schema
-- Version: 1.0.0
-- ============================================================

-- Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- ────────────────────────────────────────────────────────────
-- ENUMS
-- ────────────────────────────────────────────────────────────

CREATE TYPE user_role AS ENUM ('super_admin', 'security_analyst', 'incident_manager', 'compliance_auditor');
CREATE TYPE user_status AS ENUM ('active', 'inactive', 'suspended', 'pending');
CREATE TYPE mfa_method AS ENUM ('totp', 'email', 'sms');

CREATE TYPE asset_type AS ENUM ('server', 'workstation', 'domain', 'application', 'database', 'network_device', 'cloud_resource', 'iot_device');
CREATE TYPE asset_status AS ENUM ('active', 'inactive', 'decommissioned', 'under_maintenance');
CREATE TYPE asset_criticality AS ENUM ('critical', 'high', 'medium', 'low');
CREATE TYPE os_type AS ENUM ('windows', 'linux', 'macos', 'ios', 'android', 'other');

CREATE TYPE vuln_severity AS ENUM ('critical', 'high', 'medium', 'low', 'informational');
CREATE TYPE vuln_status AS ENUM ('open', 'in_remediation', 'resolved', 'accepted_risk', 'false_positive');
CREATE TYPE scan_status AS ENUM ('pending', 'running', 'completed', 'failed', 'cancelled');
CREATE TYPE scan_type AS ENUM ('port_scan', 'vulnerability_scan', 'web_scan', 'network_scan', 'full_scan');

CREATE TYPE threat_category AS ENUM ('malware', 'ransomware', 'phishing', 'ddos', 'apt', 'insider_threat', 'data_breach', 'brute_force', 'sql_injection', 'xss', 'zero_day', 'other');
CREATE TYPE threat_severity AS ENUM ('critical', 'high', 'medium', 'low');
CREATE TYPE threat_status AS ENUM ('active', 'investigating', 'contained', 'resolved', 'false_positive');
CREATE TYPE ioc_type AS ENUM ('ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'email', 'cve', 'other');

CREATE TYPE alert_priority AS ENUM ('critical', 'high', 'medium', 'low');
CREATE TYPE alert_status AS ENUM ('open', 'acknowledged', 'in_progress', 'resolved', 'false_positive', 'suppressed');
CREATE TYPE alert_source AS ENUM ('ai_detection', 'threat_intel', 'vulnerability_scan', 'manual', 'siem', 'endpoint');

CREATE TYPE incident_status AS ENUM ('open', 'investigating', 'contained', 'eradicated', 'recovered', 'closed');
CREATE TYPE incident_severity AS ENUM ('critical', 'high', 'medium', 'low');
CREATE TYPE incident_category AS ENUM ('data_breach', 'ransomware', 'ddos', 'insider_threat', 'phishing', 'malware', 'unauthorized_access', 'policy_violation', 'other');

CREATE TYPE evidence_type AS ENUM ('screenshot', 'log', 'document', 'report', 'network_capture', 'memory_dump', 'disk_image', 'other');
CREATE TYPE evidence_status AS ENUM ('pending_review', 'verified', 'rejected', 'archived');

CREATE TYPE compliance_standard AS ENUM ('iso_27001', 'nist_csf', 'gdpr', 'pci_dss', 'hipaa', 'soc2', 'cyber_essentials');
CREATE TYPE control_status AS ENUM ('compliant', 'non_compliant', 'partial', 'not_applicable', 'under_review');

CREATE TYPE audit_action AS ENUM (
  'login', 'logout', 'login_failed', 'password_change', 'mfa_enabled', 'mfa_disabled',
  'user_created', 'user_updated', 'user_deleted', 'role_assigned',
  'asset_created', 'asset_updated', 'asset_deleted',
  'scan_initiated', 'scan_completed',
  'alert_created', 'alert_updated', 'alert_resolved',
  'incident_created', 'incident_updated', 'incident_closed',
  'evidence_uploaded', 'evidence_accessed', 'evidence_deleted',
  'report_generated', 'compliance_updated',
  'blockchain_record_created', 'settings_changed', 'api_key_created', 'api_key_revoked'
);

-- ────────────────────────────────────────────────────────────
-- USERS & ROLES
-- ────────────────────────────────────────────────────────────

CREATE TABLE roles (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name        user_role NOT NULL UNIQUE,
  display_name VARCHAR(100) NOT NULL,
  description TEXT,
  permissions JSONB NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE users (
  id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  email               VARCHAR(255) NOT NULL UNIQUE,
  username            VARCHAR(100) NOT NULL UNIQUE,
  full_name           VARCHAR(255) NOT NULL,
  hashed_password     TEXT NOT NULL,
  role                user_role NOT NULL DEFAULT 'security_analyst',
  status              user_status NOT NULL DEFAULT 'active',
  department          VARCHAR(100),
  phone               VARCHAR(50),
  avatar_url          TEXT,
  mfa_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
  mfa_method          mfa_method,
  mfa_secret          TEXT,
  last_login          TIMESTAMPTZ,
  last_login_ip       INET,
  failed_login_count  INTEGER NOT NULL DEFAULT 0,
  locked_until        TIMESTAMPTZ,
  password_reset_token TEXT,
  password_reset_expires TIMESTAMPTZ,
  email_verified      BOOLEAN NOT NULL DEFAULT FALSE,
  email_verify_token  TEXT,
  preferences         JSONB NOT NULL DEFAULT '{}',
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE refresh_tokens (
  id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked    BOOLEAN NOT NULL DEFAULT FALSE,
  user_agent TEXT,
  ip_address INET,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE api_keys (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        VARCHAR(100) NOT NULL,
  key_hash    TEXT NOT NULL UNIQUE,
  key_prefix  CHAR(8) NOT NULL,
  permissions JSONB NOT NULL DEFAULT '{}',
  last_used   TIMESTAMPTZ,
  expires_at  TIMESTAMPTZ,
  revoked     BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- ASSET MANAGEMENT
-- ────────────────────────────────────────────────────────────

CREATE TABLE asset_groups (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name        VARCHAR(255) NOT NULL,
  description TEXT,
  parent_id   UUID REFERENCES asset_groups(id),
  color       VARCHAR(7) DEFAULT '#2563EB',
  created_by  UUID NOT NULL REFERENCES users(id),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE assets (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name            VARCHAR(255) NOT NULL,
  hostname        VARCHAR(255),
  ip_address      INET,
  mac_address     MACADDR,
  asset_type      asset_type NOT NULL,
  os_type         os_type,
  os_version      VARCHAR(100),
  status          asset_status NOT NULL DEFAULT 'active',
  criticality     asset_criticality NOT NULL DEFAULT 'medium',
  risk_score      DECIMAL(5,2) DEFAULT 0.00 CHECK (risk_score >= 0 AND risk_score <= 100),
  owner_id        UUID REFERENCES users(id),
  group_id        UUID REFERENCES asset_groups(id),
  location        VARCHAR(255),
  department      VARCHAR(100),
  description     TEXT,
  tags            TEXT[] DEFAULT '{}',
  metadata        JSONB NOT NULL DEFAULT '{}',
  last_seen       TIMESTAMPTZ,
  last_scan       TIMESTAMPTZ,
  created_by      UUID NOT NULL REFERENCES users(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- VULNERABILITY MANAGEMENT
-- ────────────────────────────────────────────────────────────

CREATE TABLE scans (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name            VARCHAR(255) NOT NULL,
  scan_type       scan_type NOT NULL,
  status          scan_status NOT NULL DEFAULT 'pending',
  target_assets   UUID[] NOT NULL DEFAULT '{}',
  target_ips      TEXT[] DEFAULT '{}',
  target_ranges   TEXT[] DEFAULT '{}',
  config          JSONB NOT NULL DEFAULT '{}',
  started_at      TIMESTAMPTZ,
  completed_at    TIMESTAMPTZ,
  duration_seconds INTEGER,
  total_hosts     INTEGER DEFAULT 0,
  total_ports     INTEGER DEFAULT 0,
  vuln_critical   INTEGER DEFAULT 0,
  vuln_high       INTEGER DEFAULT 0,
  vuln_medium     INTEGER DEFAULT 0,
  vuln_low        INTEGER DEFAULT 0,
  vuln_info       INTEGER DEFAULT 0,
  raw_output      TEXT,
  error_message   TEXT,
  scheduled_at    TIMESTAMPTZ,
  recurrence      VARCHAR(100),
  created_by      UUID NOT NULL REFERENCES users(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE vulnerabilities (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  scan_id         UUID REFERENCES scans(id) ON DELETE SET NULL,
  asset_id        UUID REFERENCES assets(id) ON DELETE SET NULL,
  cve_id          VARCHAR(50),
  title           VARCHAR(500) NOT NULL,
  description     TEXT NOT NULL,
  severity        vuln_severity NOT NULL,
  cvss_score      DECIMAL(4,1) CHECK (cvss_score >= 0 AND cvss_score <= 10),
  cvss_vector     VARCHAR(200),
  cvss_version    VARCHAR(10),
  cwe_id          VARCHAR(50),
  port            INTEGER CHECK (port >= 0 AND port <= 65535),
  protocol        VARCHAR(10),
  service         VARCHAR(100),
  affected_component VARCHAR(255),
  status          vuln_status NOT NULL DEFAULT 'open',
  proof_of_concept TEXT,
  vuln_references  TEXT[] DEFAULT '{}',
  fix_available   BOOLEAN DEFAULT FALSE,
  patch_available BOOLEAN DEFAULT FALSE,
  remediation     TEXT,
  remediation_due TIMESTAMPTZ,
  assigned_to     UUID REFERENCES users(id),
  false_positive  BOOLEAN DEFAULT FALSE,
  risk_accepted   BOOLEAN DEFAULT FALSE,
  risk_accept_reason TEXT,
  first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at     TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- THREAT INTELLIGENCE
-- ────────────────────────────────────────────────────────────

CREATE TABLE threat_feeds (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name        VARCHAR(255) NOT NULL,
  description TEXT,
  url         TEXT,
  feed_type   VARCHAR(50) NOT NULL,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  api_key     TEXT,
  last_updated TIMESTAMPTZ,
  update_interval_hours INTEGER DEFAULT 24,
  record_count INTEGER DEFAULT 0,
  config      JSONB NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE threats (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  title           VARCHAR(500) NOT NULL,
  description     TEXT,
  category        threat_category NOT NULL,
  severity        threat_severity NOT NULL,
  status          threat_status NOT NULL DEFAULT 'active',
  confidence      DECIMAL(5,2) DEFAULT 50.00 CHECK (confidence >= 0 AND confidence <= 100),
  ioc_type        ioc_type,
  ioc_value       TEXT,
  source          VARCHAR(255),
  feed_id         UUID REFERENCES threat_feeds(id) ON DELETE SET NULL,
  asset_id        UUID REFERENCES assets(id) ON DELETE SET NULL,
  country_code    CHAR(2),
  asn             VARCHAR(50),
  malware_family  VARCHAR(100),
  attack_vector   VARCHAR(100),
  mitre_tactic    VARCHAR(100),
  mitre_technique VARCHAR(100),
  tags            TEXT[] DEFAULT '{}',
  metadata        JSONB NOT NULL DEFAULT '{}',
  first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at      TIMESTAMPTZ,
  reported_by     UUID REFERENCES users(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE ioc_watchlist (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  ioc_type    ioc_type NOT NULL,
  value       TEXT NOT NULL,
  description TEXT,
  severity    threat_severity NOT NULL DEFAULT 'medium',
  tags        TEXT[] DEFAULT '{}',
  hit_count   INTEGER NOT NULL DEFAULT 0,
  last_hit    TIMESTAMPTZ,
  added_by    UUID NOT NULL REFERENCES users(id),
  expires_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(ioc_type, value)
);

-- ────────────────────────────────────────────────────────────
-- AI THREAT DETECTION
-- ────────────────────────────────────────────────────────────

CREATE TABLE detection_events (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  event_type      VARCHAR(100) NOT NULL,
  source_ip       INET,
  destination_ip  INET,
  source_port     INTEGER,
  destination_port INTEGER,
  protocol        VARCHAR(20),
  asset_id        UUID REFERENCES assets(id),
  user_id         UUID REFERENCES users(id),
  raw_event       JSONB NOT NULL DEFAULT '{}',
  ml_model        VARCHAR(100),
  anomaly_score   DECIMAL(5,4),
  confidence      DECIMAL(5,2),
  is_anomaly      BOOLEAN NOT NULL DEFAULT FALSE,
  features        JSONB NOT NULL DEFAULT '{}',
  timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- ALERTS
-- ────────────────────────────────────────────────────────────

CREATE TABLE alerts (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  title           VARCHAR(500) NOT NULL,
  description     TEXT NOT NULL,
  priority        alert_priority NOT NULL,
  status          alert_status NOT NULL DEFAULT 'open',
  source          alert_source NOT NULL DEFAULT 'manual',
  source_ref_id   UUID,
  asset_id        UUID REFERENCES assets(id) ON DELETE SET NULL,
  threat_id       UUID REFERENCES threats(id) ON DELETE SET NULL,
  vuln_id         UUID REFERENCES vulnerabilities(id) ON DELETE SET NULL,
  detection_event_id UUID REFERENCES detection_events(id) ON DELETE SET NULL,
  assigned_to     UUID REFERENCES users(id),
  escalated_to    UUID REFERENCES users(id),
  escalated_at    TIMESTAMPTZ,
  acknowledged_at TIMESTAMPTZ,
  acknowledged_by UUID REFERENCES users(id),
  resolved_at     TIMESTAMPTZ,
  resolved_by     UUID REFERENCES users(id),
  resolution_note TEXT,
  false_positive  BOOLEAN DEFAULT FALSE,
  suppressed_until TIMESTAMPTZ,
  tags            TEXT[] DEFAULT '{}',
  metadata        JSONB NOT NULL DEFAULT '{}',
  created_by      UUID REFERENCES users(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE alert_comments (
  id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  alert_id   UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  user_id    UUID NOT NULL REFERENCES users(id),
  comment    TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- INCIDENT RESPONSE
-- ────────────────────────────────────────────────────────────

CREATE TABLE incidents (
  id                UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  incident_number   VARCHAR(20) NOT NULL UNIQUE,
  title             VARCHAR(500) NOT NULL,
  description       TEXT NOT NULL,
  category          incident_category NOT NULL,
  severity          incident_severity NOT NULL,
  status            incident_status NOT NULL DEFAULT 'open',
  affected_assets   UUID[] DEFAULT '{}',
  affected_systems  TEXT[] DEFAULT '{}',
  alert_id          UUID REFERENCES alerts(id) ON DELETE SET NULL,
  assigned_to       UUID REFERENCES users(id),
  incident_manager  UUID REFERENCES users(id),
  team_members      UUID[] DEFAULT '{}',
  detection_time    TIMESTAMPTZ,
  containment_time  TIMESTAMPTZ,
  eradication_time  TIMESTAMPTZ,
  recovery_time     TIMESTAMPTZ,
  closure_time      TIMESTAMPTZ,
  executive_summary TEXT,
  root_cause        TEXT,
  attack_vector     TEXT,
  impact_assessment TEXT,
  lessons_learned   TEXT,
  ioc_list          JSONB DEFAULT '[]',
  tags              TEXT[] DEFAULT '{}',
  metadata          JSONB NOT NULL DEFAULT '{}',
  created_by        UUID NOT NULL REFERENCES users(id),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE incident_comments (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  user_id     UUID NOT NULL REFERENCES users(id),
  comment     TEXT NOT NULL,
  is_internal BOOLEAN NOT NULL DEFAULT TRUE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE incident_tasks (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  title       VARCHAR(255) NOT NULL,
  description TEXT,
  assigned_to UUID REFERENCES users(id),
  status      VARCHAR(50) NOT NULL DEFAULT 'pending',
  due_date    TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_by  UUID NOT NULL REFERENCES users(id),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- DIGITAL FORENSICS EVIDENCE VAULT
-- ────────────────────────────────────────────────────────────

CREATE TABLE evidence (
  id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  incident_id      UUID REFERENCES incidents(id) ON DELETE SET NULL,
  alert_id         UUID REFERENCES alerts(id) ON DELETE SET NULL,
  title            VARCHAR(500) NOT NULL,
  description      TEXT,
  evidence_type    evidence_type NOT NULL,
  status           evidence_status NOT NULL DEFAULT 'pending_review',
  file_name        VARCHAR(500),
  file_path        TEXT,
  file_size        BIGINT,
  mime_type        VARCHAR(100),
  sha256_hash      CHAR(64),
  md5_hash         CHAR(32),
  is_verified      BOOLEAN NOT NULL DEFAULT FALSE,
  verified_by      UUID REFERENCES users(id),
  verified_at      TIMESTAMPTZ,
  collected_by     UUID NOT NULL REFERENCES users(id),
  collected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  source_system    VARCHAR(255),
  source_ip        INET,
  chain_of_custody JSONB NOT NULL DEFAULT '[]',
  tags             TEXT[] DEFAULT '{}',
  metadata         JSONB NOT NULL DEFAULT '{}',
  retention_days   INTEGER DEFAULT 365,
  expires_at       TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE evidence_logs (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  evidence_id UUID NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  user_id     UUID NOT NULL REFERENCES users(id),
  action      VARCHAR(100) NOT NULL,
  description TEXT,
  ip_address  INET,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- BLOCKCHAIN INTEGRITY
-- ────────────────────────────────────────────────────────────

CREATE TABLE blockchain_records (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  record_type     VARCHAR(100) NOT NULL,
  reference_id    UUID NOT NULL,
  reference_table VARCHAR(100) NOT NULL,
  data_hash       CHAR(64) NOT NULL,
  previous_hash   CHAR(64),
  block_hash      CHAR(64) NOT NULL UNIQUE,
  block_number    BIGSERIAL,
  nonce           BIGINT NOT NULL DEFAULT 0,
  merkle_root     CHAR(64),
  is_valid        BOOLEAN NOT NULL DEFAULT TRUE,
  last_verified   TIMESTAMPTZ,
  tamper_detected BOOLEAN NOT NULL DEFAULT FALSE,
  metadata        JSONB NOT NULL DEFAULT '{}',
  created_by      UUID NOT NULL REFERENCES users(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- COMPLIANCE CENTER
-- ────────────────────────────────────────────────────────────

CREATE TABLE compliance_frameworks (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  standard    compliance_standard NOT NULL UNIQUE,
  name        VARCHAR(255) NOT NULL,
  version     VARCHAR(50),
  description TEXT,
  total_controls INTEGER DEFAULT 0,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE compliance_controls (
  id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  framework_id     UUID NOT NULL REFERENCES compliance_frameworks(id) ON DELETE CASCADE,
  control_id       VARCHAR(50) NOT NULL,
  title            VARCHAR(500) NOT NULL,
  description      TEXT NOT NULL,
  category         VARCHAR(100),
  subcategory      VARCHAR(100),
  status           control_status NOT NULL DEFAULT 'under_review',
  implementation_notes TEXT,
  evidence_refs    UUID[] DEFAULT '{}',
  assigned_to      UUID REFERENCES users(id),
  review_date      TIMESTAMPTZ,
  last_assessed    TIMESTAMPTZ,
  score            INTEGER DEFAULT 0 CHECK (score >= 0 AND score <= 100),
  weight           DECIMAL(5,2) DEFAULT 1.00,
  metadata         JSONB NOT NULL DEFAULT '{}',
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(framework_id, control_id)
);

CREATE TABLE compliance_reports (
  id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  framework_id     UUID NOT NULL REFERENCES compliance_frameworks(id),
  title            VARCHAR(255) NOT NULL,
  period_start     TIMESTAMPTZ NOT NULL,
  period_end       TIMESTAMPTZ NOT NULL,
  overall_score    DECIMAL(5,2),
  compliant_count  INTEGER DEFAULT 0,
  non_compliant_count INTEGER DEFAULT 0,
  partial_count    INTEGER DEFAULT 0,
  na_count         INTEGER DEFAULT 0,
  findings         JSONB NOT NULL DEFAULT '[]',
  recommendations  JSONB NOT NULL DEFAULT '[]',
  report_path      TEXT,
  generated_by     UUID NOT NULL REFERENCES users(id),
  approved_by      UUID REFERENCES users(id),
  approved_at      TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- AUDIT TRAIL (Immutable)
-- ────────────────────────────────────────────────────────────

CREATE TABLE audit_logs (
  id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id      UUID REFERENCES users(id) ON DELETE SET NULL,
  username     VARCHAR(100),
  user_role    user_role,
  action       audit_action NOT NULL,
  resource_type VARCHAR(100),
  resource_id  UUID,
  description  TEXT NOT NULL,
  ip_address   INET,
  user_agent   TEXT,
  session_id   TEXT,
  old_value    JSONB,
  new_value    JSONB,
  metadata     JSONB NOT NULL DEFAULT '{}',
  severity     VARCHAR(20) DEFAULT 'info',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Audit logs must never be updated or deleted (enforce via rules)
CREATE RULE no_update_audit_logs AS ON UPDATE TO audit_logs DO INSTEAD NOTHING;
CREATE RULE no_delete_audit_logs AS ON DELETE TO audit_logs DO INSTEAD NOTHING;

-- ────────────────────────────────────────────────────────────
-- NOTIFICATIONS
-- ────────────────────────────────────────────────────────────

CREATE TABLE notifications (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title       VARCHAR(255) NOT NULL,
  message     TEXT NOT NULL,
  type        VARCHAR(50) NOT NULL DEFAULT 'info',
  priority    VARCHAR(20) DEFAULT 'normal',
  read        BOOLEAN NOT NULL DEFAULT FALSE,
  read_at     TIMESTAMPTZ,
  action_url  TEXT,
  metadata    JSONB NOT NULL DEFAULT '{}',
  expires_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ────────────────────────────────────────────────────────────
-- REPORTS
-- ────────────────────────────────────────────────────────────

CREATE TABLE reports (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  title       VARCHAR(255) NOT NULL,
  report_type VARCHAR(100) NOT NULL,
  description TEXT,
  config      JSONB NOT NULL DEFAULT '{}',
  file_path   TEXT,
  file_size   BIGINT,
  format      VARCHAR(20) DEFAULT 'pdf',
  status      VARCHAR(50) NOT NULL DEFAULT 'pending',
  error       TEXT,
  generated_by UUID NOT NULL REFERENCES users(id),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

-- ────────────────────────────────────────────────────────────
-- INDEXES
-- ────────────────────────────────────────────────────────────

-- Users
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role ON users(role);
CREATE INDEX idx_users_status ON users(status);
CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_token_hash ON refresh_tokens(token_hash);

-- Assets
CREATE INDEX idx_assets_asset_type ON assets(asset_type);
CREATE INDEX idx_assets_status ON assets(status);
CREATE INDEX idx_assets_criticality ON assets(criticality);
CREATE INDEX idx_assets_ip_address ON assets(ip_address);
CREATE INDEX idx_assets_owner_id ON assets(owner_id);
CREATE INDEX idx_assets_group_id ON assets(group_id);
CREATE INDEX idx_assets_risk_score ON assets(risk_score DESC);

-- Vulnerabilities
CREATE INDEX idx_vulns_asset_id ON vulnerabilities(asset_id);
CREATE INDEX idx_vulns_scan_id ON vulnerabilities(scan_id);
CREATE INDEX idx_vulns_severity ON vulnerabilities(severity);
CREATE INDEX idx_vulns_status ON vulnerabilities(status);
CREATE INDEX idx_vulns_cvss_score ON vulnerabilities(cvss_score DESC);
CREATE INDEX idx_vulns_cve_id ON vulnerabilities(cve_id) WHERE cve_id IS NOT NULL;

-- Scans
CREATE INDEX idx_scans_status ON scans(status);
CREATE INDEX idx_scans_created_by ON scans(created_by);
CREATE INDEX idx_scans_created_at ON scans(created_at DESC);

-- Threats
CREATE INDEX idx_threats_category ON threats(category);
CREATE INDEX idx_threats_severity ON threats(severity);
CREATE INDEX idx_threats_status ON threats(status);
CREATE INDEX idx_threats_ioc_type_value ON threats(ioc_type, ioc_value) WHERE ioc_value IS NOT NULL;
CREATE INDEX idx_threats_created_at ON threats(created_at DESC);

-- Alerts
CREATE INDEX idx_alerts_priority ON alerts(priority);
CREATE INDEX idx_alerts_status ON alerts(status);
CREATE INDEX idx_alerts_asset_id ON alerts(asset_id);
CREATE INDEX idx_alerts_assigned_to ON alerts(assigned_to);
CREATE INDEX idx_alerts_created_at ON alerts(created_at DESC);

-- Incidents
CREATE INDEX idx_incidents_status ON incidents(status);
CREATE INDEX idx_incidents_severity ON incidents(severity);
CREATE INDEX idx_incidents_assigned_to ON incidents(assigned_to);
CREATE INDEX idx_incidents_created_at ON incidents(created_at DESC);
CREATE INDEX idx_incident_number ON incidents(incident_number);

-- Evidence
CREATE INDEX idx_evidence_incident_id ON evidence(incident_id);
CREATE INDEX idx_evidence_sha256 ON evidence(sha256_hash) WHERE sha256_hash IS NOT NULL;
CREATE INDEX idx_evidence_collected_by ON evidence(collected_by);

-- Blockchain
CREATE INDEX idx_blockchain_reference_id ON blockchain_records(reference_id);
CREATE INDEX idx_blockchain_block_number ON blockchain_records(block_number DESC);
CREATE INDEX idx_blockchain_created_at ON blockchain_records(created_at DESC);

-- Compliance
CREATE INDEX idx_compliance_controls_framework ON compliance_controls(framework_id);
CREATE INDEX idx_compliance_controls_status ON compliance_controls(status);
CREATE INDEX idx_compliance_controls_assigned ON compliance_controls(assigned_to);

-- Audit Logs
CREATE INDEX idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_action ON audit_logs(action);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX idx_audit_logs_resource ON audit_logs(resource_type, resource_id);

-- Notifications
CREATE INDEX idx_notifications_user_id ON notifications(user_id);
CREATE INDEX idx_notifications_read ON notifications(user_id, read);

-- Detection Events
CREATE INDEX idx_detection_events_asset ON detection_events(asset_id);
CREATE INDEX idx_detection_events_anomaly ON detection_events(is_anomaly) WHERE is_anomaly = TRUE;
CREATE INDEX idx_detection_events_timestamp ON detection_events(timestamp DESC);

-- ────────────────────────────────────────────────────────────
-- FUNCTIONS & TRIGGERS
-- ────────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply updated_at triggers
DO $$
DECLARE
  t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','assets','asset_groups','vulnerabilities','scans',
    'threats','alerts','incidents','incident_comments','evidence',
    'compliance_controls','reports']
  LOOP
    EXECUTE format('CREATE TRIGGER trg_%s_updated_at
      BEFORE UPDATE ON %s FOR EACH ROW EXECUTE FUNCTION update_updated_at()', t, t);
  END LOOP;
END;
$$;

-- Auto-generate incident number
CREATE OR REPLACE FUNCTION generate_incident_number()
RETURNS TRIGGER AS $$
BEGIN
  NEW.incident_number := 'INC-' || TO_CHAR(NOW(), 'YYYY') || '-' ||
    LPAD(NEXTVAL('incident_seq')::TEXT, 5, '0');
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE SEQUENCE IF NOT EXISTS incident_seq START 1;

CREATE TRIGGER trg_incident_number
  BEFORE INSERT ON incidents
  FOR EACH ROW WHEN (NEW.incident_number IS NULL OR NEW.incident_number = '')
  EXECUTE FUNCTION generate_incident_number();
