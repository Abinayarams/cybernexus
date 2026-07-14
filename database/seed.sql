-- ============================================================
-- CYBERNEXUS XDR — Seed Data
-- ============================================================

-- Roles
INSERT INTO roles (name, display_name, description, permissions) VALUES
('super_admin', 'Super Administrator', 'Full platform access with all permissions',
  '{"read":true,"write":true,"delete":true,"manage_users":true,"manage_system":true}'),
('security_analyst', 'Security Analyst', 'Threat detection and response analyst',
  '{"read":true,"write":true,"delete":false,"manage_users":false,"manage_system":false}'),
('incident_manager', 'Incident Manager', 'Manages incident response lifecycle',
  '{"read":true,"write":true,"delete":false,"manage_users":false,"manage_system":false}'),
('compliance_auditor', 'Compliance Auditor', 'Audits compliance and generates reports',
  '{"read":true,"write":false,"delete":false,"manage_users":false,"manage_system":false}')
ON CONFLICT (name) DO NOTHING;

-- Default Super Admin (password: Admin@CyberNexus2024!)
INSERT INTO users (email, username, full_name, hashed_password, role, status, department, email_verified)
VALUES (
  'admin@cybernexus.io',
  'admin',
  'System Administrator',
  crypt('Admin@CyberNexus2024!', gen_salt('bf', 12)),
  'super_admin',
  'active',
  'Information Security',
  true
) ON CONFLICT (email) DO NOTHING;

-- Compliance Frameworks
INSERT INTO compliance_frameworks (standard, name, version, description, total_controls) VALUES
('iso_27001', 'ISO/IEC 27001', '2022', 'Information Security Management System standard', 114),
('nist_csf', 'NIST Cybersecurity Framework', '2.0', 'Framework for improving critical infrastructure cybersecurity', 108),
('gdpr', 'General Data Protection Regulation', '2018', 'EU data protection and privacy regulation', 99),
('pci_dss', 'Payment Card Industry Data Security Standard', '4.0', 'Security standard for organizations handling payment cards', 264),
('soc2', 'SOC 2 Type II', '2022', 'Service Organization Control 2 audit framework', 64)
ON CONFLICT (standard) DO NOTHING;

-- Threat Feeds
INSERT INTO threat_feeds (name, description, feed_type, enabled, update_interval_hours) VALUES
('AlienVault OTX', 'Open Threat Exchange - Community threat intelligence', 'ioc', true, 6),
('Abuse.ch URLhaus', 'Malicious URLs used for malware distribution', 'url', true, 4),
('VirusTotal', 'File/URL/Domain reputation intelligence', 'reputation', true, 1),
('AbuseIPDB', 'IP address abuse and reputation database', 'ip_reputation', true, 2),
('CISA Known Exploited', 'CISA known exploited vulnerabilities catalog', 'cve', true, 24),
('EmergingThreats', 'Emerging threats network rules', 'network', true, 12);

-- Sample ISO 27001 Controls
INSERT INTO compliance_controls (framework_id, control_id, title, description, category, status)
SELECT f.id, ctrl.ctrl_id, ctrl.ctrl_title, ctrl.ctrl_desc, ctrl.ctrl_cat, 'under_review'::control_status
FROM compliance_frameworks f,
(VALUES
  ('A.5.1', 'Information security policies', 'Management direction for information security', 'Organizational'),
  ('A.5.2', 'Information security roles and responsibilities', 'Define security responsibilities', 'Organizational'),
  ('A.6.1', 'Screening', 'Background verification checks for personnel', 'People'),
  ('A.8.1', 'User endpoint devices', 'Protect information on user endpoint devices', 'Technology'),
  ('A.8.2', 'Privileged access rights', 'Restrict and manage privileged access rights', 'Technology'),
  ('A.8.3', 'Information access restriction', 'Restrict access to information and assets', 'Technology'),
  ('A.8.4', 'Access to source code', 'Appropriate access to source code', 'Technology'),
  ('A.8.5', 'Secure authentication', 'Implement secure authentication technologies', 'Technology'),
  ('A.8.15', 'Logging', 'Produce, store and protect logs', 'Technology'),
  ('A.8.16', 'Monitoring activities', 'Monitor networks, systems and applications', 'Technology')
) AS ctrl(ctrl_id, ctrl_title, ctrl_desc, ctrl_cat)
WHERE f.standard = 'iso_27001'
ON CONFLICT (framework_id, control_id) DO NOTHING;
