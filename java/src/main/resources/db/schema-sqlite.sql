-- Unified AIOps Platform SQLite schema (generated from the SQLAlchemy models).
-- Idempotent: safe to execute on every startup.

CREATE TABLE IF NOT EXISTS batch_rollouts (
	id INTEGER NOT NULL, 
	rollout_id VARCHAR(64) NOT NULL, 
	name VARCHAR(256) NOT NULL, 
	action VARCHAR(128) NOT NULL, 
	params JSON NOT NULL, 
	targets JSON NOT NULL, 
	batches JSON NOT NULL, 
	batch_size INTEGER NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	current_batch INTEGER NOT NULL, 
	failure_reason TEXT, 
	created_by VARCHAR(128) NOT NULL, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	finished_at DATETIME, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_batch_rollouts_rollout_id ON batch_rollouts (rollout_id);

CREATE INDEX IF NOT EXISTS ix_batch_rollouts_status ON batch_rollouts (status);

CREATE TABLE IF NOT EXISTS break_glass_grants (
	id INTEGER NOT NULL, 
	grant_id VARCHAR(64) NOT NULL, 
	machine_id VARCHAR(64), 
	action VARCHAR(128), 
	justification TEXT NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	requested_by VARCHAR(128) NOT NULL, 
	approved_by VARCHAR(128), 
	requested_at DATETIME NOT NULL, 
	decided_at DATETIME, 
	expires_at DATETIME NOT NULL, 
	used_at DATETIME, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_break_glass_grants_grant_id ON break_glass_grants (grant_id);

CREATE INDEX IF NOT EXISTS ix_break_glass_grants_status ON break_glass_grants (status);

CREATE TABLE IF NOT EXISTS callback_deliveries (
	id INTEGER NOT NULL, 
	action_id VARCHAR(128) NOT NULL, 
	decision VARCHAR(32) NOT NULL, 
	incident_id VARCHAR(64) NOT NULL, 
	request_hash VARCHAR(80) NOT NULL, 
	result_json JSON NOT NULL, 
	created_at DATETIME NOT NULL, 
	processed_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_callback_action_decision UNIQUE (action_id, decision)
);

CREATE TABLE IF NOT EXISTS change_records (
	id INTEGER NOT NULL, 
	change_id VARCHAR(64) NOT NULL, 
	source VARCHAR(64) NOT NULL, 
	machine_id VARCHAR(64), 
	service VARCHAR(256), 
	summary VARCHAR(500) NOT NULL, 
	details JSON NOT NULL, 
	external_id VARCHAR(128), 
	changed_at DATETIME NOT NULL, 
	created_by VARCHAR(128) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_change_records_change_id ON change_records (change_id);

CREATE INDEX IF NOT EXISTS ix_change_records_machine_time ON change_records (machine_id, changed_at);

CREATE INDEX IF NOT EXISTS ix_change_records_service_time ON change_records (service, changed_at);

CREATE TABLE IF NOT EXISTS feishu_message_receipts (
	message_id VARCHAR(128) NOT NULL, 
	event_id VARCHAR(128), 
	chat_id VARCHAR(128), 
	sender_open_id VARCHAR(128), 
	incident_id VARCHAR(64), 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (message_id)
);

CREATE TABLE IF NOT EXISTS idempotency_records (
	"key" VARCHAR(256) NOT NULL, 
	scope VARCHAR(64) NOT NULL, 
	request_hash VARCHAR(80) NOT NULL, 
	status_code INTEGER NOT NULL, 
	response_json JSON NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY ("key")
);

CREATE TABLE IF NOT EXISTS knowledge_entries (
	id INTEGER NOT NULL, 
	entry_id VARCHAR(64) NOT NULL, 
	kind VARCHAR(32) NOT NULL, 
	title VARCHAR(256) NOT NULL, 
	service VARCHAR(256), 
	alert_name VARCHAR(128), 
	action VARCHAR(128), 
	summary TEXT NOT NULL, 
	content JSON NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	source_incident_id VARCHAR(64), 
	created_by VARCHAR(128) NOT NULL, 
	approved_by VARCHAR(128), 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_knowledge_entries_entry_id ON knowledge_entries (entry_id);

CREATE INDEX IF NOT EXISTS ix_knowledge_entries_lookup ON knowledge_entries (service, alert_name, status);

CREATE TABLE IF NOT EXISTS machines (
	id INTEGER NOT NULL, 
	machine_id VARCHAR(64) NOT NULL, 
	name VARCHAR(256) NOT NULL, 
	address VARCHAR(256) NOT NULL, 
	transport VARCHAR(16) NOT NULL, 
	environment VARCHAR(64) NOT NULL, 
	tags JSON NOT NULL, 
	aliases JSON NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	description TEXT, 
	ssh_user VARCHAR(128), 
	ssh_port INTEGER, 
	ssh_key_env VARCHAR(128), 
	manifest_path TEXT, 
	registered_via VARCHAR(32) NOT NULL, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	last_seen_at DATETIME, 
	PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_machines_environment ON machines (environment);

CREATE UNIQUE INDEX IF NOT EXISTS ix_machines_machine_id ON machines (machine_id);

CREATE INDEX IF NOT EXISTS ix_machines_transport ON machines (transport);

CREATE TABLE IF NOT EXISTS maintenance_windows (
	id INTEGER NOT NULL, 
	window_id VARCHAR(64) NOT NULL, 
	name VARCHAR(256) NOT NULL, 
	machine_id VARCHAR(64), 
	service VARCHAR(256), 
	alert_name VARCHAR(128), 
	starts_at DATETIME NOT NULL, 
	ends_at DATETIME NOT NULL, 
	reason TEXT, 
	created_by VARCHAR(128) NOT NULL, 
	active BOOLEAN NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_maintenance_windows_active ON maintenance_windows (active, starts_at, ends_at);

CREATE UNIQUE INDEX IF NOT EXISTS ix_maintenance_windows_window_id ON maintenance_windows (window_id);

CREATE TABLE IF NOT EXISTS network_block_rules (
	id INTEGER NOT NULL, 
	rule_id VARCHAR(80) NOT NULL, 
	indicator VARCHAR(64) NOT NULL, 
	indicator_type VARCHAR(16) NOT NULL, 
	reason VARCHAR(500) NOT NULL, 
	source_event_id VARCHAR(80), 
	status VARCHAR(32) NOT NULL, 
	created_by VARCHAR(128) NOT NULL, 
	approved_by VARCHAR(128), 
	created_at DATETIME NOT NULL, 
	approved_at DATETIME, 
	expires_at DATETIME, 
	revoked_by VARCHAR(128), 
	revoked_at DATETIME, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_network_block_rules_indicator ON network_block_rules (indicator);

CREATE UNIQUE INDEX IF NOT EXISTS ix_network_block_rules_rule_id ON network_block_rules (rule_id);

CREATE INDEX IF NOT EXISTS ix_network_block_rules_status ON network_block_rules (status);

CREATE TABLE IF NOT EXISTS network_security_events (
	id INTEGER NOT NULL, 
	event_id VARCHAR(80) NOT NULL, 
	external_id VARCHAR(128), 
	fingerprint VARCHAR(64) NOT NULL, 
	source VARCHAR(32) NOT NULL, 
	sensor VARCHAR(64) NOT NULL, 
	event_type VARCHAR(128) NOT NULL, 
	severity VARCHAR(32) NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	action VARCHAR(32) NOT NULL, 
	src_ip VARCHAR(64), 
	dst_ip VARCHAR(64), 
	dst_port INTEGER, 
	protocol VARCHAR(16), 
	rule_id VARCHAR(128), 
	machine_id VARCHAR(64), 
	target VARCHAR(256), 
	details JSON NOT NULL, 
	occurred_at DATETIME NOT NULL, 
	first_seen_at DATETIME NOT NULL, 
	last_seen_at DATETIME NOT NULL, 
	occurrences INTEGER NOT NULL, 
	incident_id VARCHAR(64), 
	status_note TEXT, 
	created_by VARCHAR(128) NOT NULL, 
	acknowledged_by VARCHAR(128), 
	acknowledged_at DATETIME, 
	closed_at DATETIME, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_network_security_events_event_id ON network_security_events (event_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_network_security_events_fingerprint ON network_security_events (fingerprint);

CREATE INDEX IF NOT EXISTS ix_network_security_events_machine ON network_security_events (machine_id);

CREATE INDEX IF NOT EXISTS ix_network_security_events_severity ON network_security_events (severity);

CREATE INDEX IF NOT EXISTS ix_network_security_events_status_occurred ON network_security_events (status, occurred_at);

CREATE TABLE IF NOT EXISTS outbox_events (
	id INTEGER NOT NULL, 
	event_id VARCHAR(64) NOT NULL, 
	event_type VARCHAR(64) NOT NULL, 
	aggregate_type VARCHAR(64) NOT NULL, 
	aggregate_id VARCHAR(80) NOT NULL, 
	payload JSON NOT NULL, 
	created_at DATETIME NOT NULL, 
	published_at DATETIME, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_outbox_events_event_id ON outbox_events (event_id);

CREATE INDEX IF NOT EXISTS ix_outbox_events_type_created ON outbox_events (event_type, created_at);

CREATE TABLE IF NOT EXISTS platform_audit_events (
	id INTEGER NOT NULL, 
	actor VARCHAR(128) NOT NULL, 
	actor_role VARCHAR(32) NOT NULL, 
	action VARCHAR(64) NOT NULL, 
	resource_type VARCHAR(64) NOT NULL, 
	resource_id VARCHAR(128) NOT NULL, 
	details JSON, 
	request_id VARCHAR(128), 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_platform_audit_action ON platform_audit_events (action);

CREATE INDEX IF NOT EXISTS ix_platform_audit_actor ON platform_audit_events (actor);

CREATE INDEX IF NOT EXISTS ix_platform_audit_created_at ON platform_audit_events (created_at);

CREATE TABLE IF NOT EXISTS scheduled_ops (
	id INTEGER NOT NULL, 
	schedule_id VARCHAR(64) NOT NULL, 
	name VARCHAR(256) NOT NULL, 
	cron VARCHAR(128) NOT NULL, 
	action VARCHAR(128) NOT NULL, 
	target VARCHAR(256) NOT NULL, 
	params JSON NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	next_run_at DATETIME NOT NULL, 
	last_run_at DATETIME, 
	last_job_id VARCHAR(80), 
	created_by VARCHAR(128) NOT NULL, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_scheduled_ops_due ON scheduled_ops (enabled, next_run_at);

CREATE UNIQUE INDEX IF NOT EXISTS ix_scheduled_ops_schedule_id ON scheduled_ops (schedule_id);

CREATE TABLE IF NOT EXISTS secret_references (
	id INTEGER NOT NULL, 
	ref_id VARCHAR(64) NOT NULL, 
	name VARCHAR(256) NOT NULL, 
	backend VARCHAR(64) NOT NULL, 
	owner VARCHAR(128), 
	description TEXT, 
	expires_at DATETIME, 
	rotation_due_at DATETIME, 
	active BOOLEAN NOT NULL, 
	created_by VARCHAR(128) NOT NULL, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_secret_references_ref_id ON secret_references (ref_id);

CREATE TABLE IF NOT EXISTS users (
	id INTEGER NOT NULL, 
	user_id VARCHAR(64) NOT NULL, 
	username VARCHAR(128) NOT NULL, 
	display_name VARCHAR(256) NOT NULL, 
	role VARCHAR(32) NOT NULL, 
	active BOOLEAN NOT NULL, 
	machine_scope JSON NOT NULL, 
	password_hash VARCHAR(512), 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_users_role ON users (role);

CREATE UNIQUE INDEX IF NOT EXISTS ix_users_user_id ON users (user_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username ON users (username);

CREATE TABLE IF NOT EXISTS incidents (
	id INTEGER NOT NULL, 
	incident_id VARCHAR(64) NOT NULL, 
	source VARCHAR(64) NOT NULL, 
	fingerprint VARCHAR(256) NOT NULL, 
	service VARCHAR(256) NOT NULL, 
	target VARCHAR(256) NOT NULL, 
	severity VARCHAR(32) NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	alert JSON NOT NULL, 
	triage_guidance JSON, 
	ai_diagnosis JSON, 
	resolution JSON, 
	occurred_at DATETIME NOT NULL, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	closed_at DATETIME, 
	dedup_count INTEGER NOT NULL, 
	machine_id VARCHAR(64), 
	dsh_pi_permission_mode VARCHAR(32), 
	PRIMARY KEY (id), 
	FOREIGN KEY(machine_id) REFERENCES machines (machine_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_incidents_created_at ON incidents (created_at);

CREATE UNIQUE INDEX IF NOT EXISTS ix_incidents_incident_id ON incidents (incident_id);

CREATE INDEX IF NOT EXISTS ix_incidents_machine_id ON incidents (machine_id);

CREATE INDEX IF NOT EXISTS ix_incidents_service ON incidents (service);

CREATE INDEX IF NOT EXISTS ix_incidents_status ON incidents (status);

CREATE UNIQUE INDEX IF NOT EXISTS uq_incidents_active_source_fingerprint ON incidents (source, fingerprint) WHERE status NOT IN ('CLOSED', 'SUPPRESSED');

CREATE TABLE IF NOT EXISTS machine_inventories (
	id INTEGER NOT NULL, 
	machine_id VARCHAR(64) NOT NULL, 
	schema_version INTEGER NOT NULL, 
	generated_at VARCHAR(64), 
	ok BOOLEAN NOT NULL, 
	counts JSON NOT NULL, 
	policy_categories JSON NOT NULL, 
	policy TEXT, 
	policy_rule_count INTEGER NOT NULL, 
	report JSON NOT NULL, 
	uploaded_by VARCHAR(128) NOT NULL, 
	uploaded_at DATETIME NOT NULL, 
	received_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(machine_id) REFERENCES machines (machine_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_machine_inventories_machine_id ON machine_inventories (machine_id);

CREATE TABLE IF NOT EXISTS machine_inventory_snapshots (
	id INTEGER NOT NULL, 
	machine_id VARCHAR(64) NOT NULL, 
	generated_at VARCHAR(64), 
	ok BOOLEAN NOT NULL, 
	counts JSON NOT NULL, 
	policy_categories JSON NOT NULL, 
	uploaded_by VARCHAR(128) NOT NULL, 
	received_at DATETIME NOT NULL, 
	report JSON NOT NULL, 
	report_sha256 VARCHAR(64) NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(machine_id) REFERENCES machines (machine_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_machine_inventory_snapshots_machine_received ON machine_inventory_snapshots (machine_id, received_at);

CREATE TABLE IF NOT EXISTS machine_resource_snapshots (
	id INTEGER NOT NULL, 
	machine_id VARCHAR(64) NOT NULL, 
	collected_at DATETIME NOT NULL, 
	received_at DATETIME NOT NULL, 
	source VARCHAR(32) NOT NULL, 
	collected_by VARCHAR(128) NOT NULL, 
	hostname VARCHAR(256), 
	os VARCHAR(256), 
	kernel VARCHAR(256), 
	cpu_usage_percent FLOAT, 
	cpu_cores INTEGER, 
	cpu_load_1 FLOAT, 
	cpu_load_5 FLOAT, 
	cpu_load_15 FLOAT, 
	memory_total_bytes BIGINT, 
	memory_used_bytes BIGINT, 
	memory_usage_percent FLOAT, 
	swap_total_bytes BIGINT, 
	swap_used_bytes BIGINT, 
	disk_total_bytes BIGINT, 
	disk_used_bytes BIGINT, 
	disk_usage_percent FLOAT, 
	gpu_count INTEGER NOT NULL, 
	gpu_avg_utilization_percent FLOAT, 
	gpu_avg_memory_usage_percent FLOAT, 
	network_rx_bytes BIGINT, 
	network_tx_bytes BIGINT, 
	uptime_seconds FLOAT, 
	metrics JSON NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_machine_resource_snapshots_machine_collected UNIQUE (machine_id, collected_at), 
	FOREIGN KEY(machine_id) REFERENCES machines (machine_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_machine_resource_snapshots_machine_collected ON machine_resource_snapshots (machine_id, collected_at);

CREATE TABLE IF NOT EXISTS network_attack_daily_stats (
	id INTEGER NOT NULL, 
	machine_id VARCHAR(64) NOT NULL, 
	day DATE NOT NULL, 
	attempts INTEGER NOT NULL, 
	blocked INTEGER NOT NULL, 
	unique_sources INTEGER NOT NULL, 
	unique_blocked_sources INTEGER NOT NULL, 
	top_sources JSON NOT NULL, 
	source_ips JSON NOT NULL, 
	by_type JSON NOT NULL, 
	by_sensor JSON NOT NULL, 
	by_action JSON NOT NULL, 
	source VARCHAR(32) NOT NULL, 
	collected_by VARCHAR(128) NOT NULL, 
	collected_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_network_attack_daily_stats_machine_day UNIQUE (machine_id, day), 
	FOREIGN KEY(machine_id) REFERENCES machines (machine_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_network_attack_daily_stats_day ON network_attack_daily_stats (day);

CREATE INDEX IF NOT EXISTS ix_network_attack_daily_stats_machine ON network_attack_daily_stats (machine_id);

CREATE TABLE IF NOT EXISTS user_sessions (
	id INTEGER NOT NULL, 
	session_id VARCHAR(64) NOT NULL, 
	user_id VARCHAR(64) NOT NULL, 
	session_hash VARCHAR(64) NOT NULL, 
	created_at DATETIME NOT NULL, 
	expires_at DATETIME NOT NULL, 
	revoked_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_user_sessions_expires ON user_sessions (expires_at);

CREATE UNIQUE INDEX IF NOT EXISTS ix_user_sessions_session_hash ON user_sessions (session_hash);

CREATE UNIQUE INDEX IF NOT EXISTS ix_user_sessions_session_id ON user_sessions (session_id);

CREATE INDEX IF NOT EXISTS ix_user_sessions_user ON user_sessions (user_id);

CREATE TABLE IF NOT EXISTS user_tokens (
	id INTEGER NOT NULL, 
	token_id VARCHAR(64) NOT NULL, 
	user_id VARCHAR(64) NOT NULL, 
	label VARCHAR(128) NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	token_prefix VARCHAR(32) NOT NULL, 
	created_at DATETIME NOT NULL, 
	expires_at DATETIME, 
	revoked_at DATETIME, 
	last_used_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_user_tokens_token_hash ON user_tokens (token_hash);

CREATE UNIQUE INDEX IF NOT EXISTS ix_user_tokens_token_id ON user_tokens (token_id);

CREATE INDEX IF NOT EXISTS ix_user_tokens_user ON user_tokens (user_id);

CREATE TABLE IF NOT EXISTS dsh_pi_permission_requests (
	id INTEGER NOT NULL, 
	request_id VARCHAR(80) NOT NULL, 
	incident_id VARCHAR(64) NOT NULL, 
	session_id VARCHAR(128), 
	tool_name VARCHAR(128) NOT NULL, 
	call_id VARCHAR(128), 
	reason TEXT, 
	status VARCHAR(32) NOT NULL, 
	operator VARCHAR(128), 
	created_at DATETIME NOT NULL, 
	decided_at DATETIME, 
	expires_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_dsh_pi_permission_requests_incident ON dsh_pi_permission_requests (incident_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_dsh_pi_permission_requests_request_id ON dsh_pi_permission_requests (request_id);

CREATE INDEX IF NOT EXISTS ix_dsh_pi_permission_requests_status ON dsh_pi_permission_requests (status);

CREATE TABLE IF NOT EXISTS incident_approvals (
	id INTEGER NOT NULL, 
	approval_id VARCHAR(80) NOT NULL, 
	incident_id VARCHAR(64) NOT NULL, 
	action_kind VARCHAR(32) NOT NULL, 
	approved_action VARCHAR(128) NOT NULL, 
	approved_params_hash VARCHAR(80) NOT NULL, 
	approved_params JSON, 
	approved_by VARCHAR(128), 
	decision VARCHAR(32) NOT NULL, 
	expires_at DATETIME NOT NULL, 
	created_at DATETIME NOT NULL, 
	decided_at DATETIME, 
	reason TEXT, 
	notification_action_id VARCHAR(128), 
	reminded_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_incident_approvals_approval_id ON incident_approvals (approval_id);

CREATE INDEX IF NOT EXISTS ix_incident_approvals_decision ON incident_approvals (decision);

CREATE INDEX IF NOT EXISTS ix_incident_approvals_incident ON incident_approvals (incident_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_incident_approvals_notification_action_id ON incident_approvals (notification_action_id);

CREATE TABLE IF NOT EXISTS incident_events (
	id INTEGER NOT NULL, 
	incident_id VARCHAR(64) NOT NULL, 
	event_type VARCHAR(80) NOT NULL, 
	stage VARCHAR(40) NOT NULL, 
	input JSON, 
	output JSON, 
	operator VARCHAR(128) NOT NULL, 
	request_id VARCHAR(128), 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_incident_events_incident_created ON incident_events (incident_id, created_at);

CREATE TABLE IF NOT EXISTS jobs (
	id INTEGER NOT NULL, 
	job_id VARCHAR(80) NOT NULL, 
	incident_id VARCHAR(64), 
	machine_id VARCHAR(64), 
	source VARCHAR(32) NOT NULL, 
	action VARCHAR(128) NOT NULL, 
	target VARCHAR(256) NOT NULL, 
	params JSON NOT NULL, 
	params_hash VARCHAR(80) NOT NULL, 
	risk_level VARCHAR(32) NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	idempotency_key VARCHAR(256), 
	lease_token_hash VARCHAR(64), 
	lease_expires_at DATETIME, 
	lease_seconds INTEGER NOT NULL, 
	attempts INTEGER NOT NULL, 
	max_attempts INTEGER NOT NULL, 
	requested_by VARCHAR(128) NOT NULL, 
	result JSON, 
	error JSON, 
	exit_code INTEGER, 
	log_summary TEXT, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	claimed_at DATETIME, 
	started_at DATETIME, 
	finished_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE SET NULL, 
	FOREIGN KEY(machine_id) REFERENCES machines (machine_id) ON DELETE SET NULL, 
	UNIQUE (idempotency_key)
);

CREATE INDEX IF NOT EXISTS ix_jobs_incident_id ON jobs (incident_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_jobs_job_id ON jobs (job_id);

CREATE INDEX IF NOT EXISTS ix_jobs_machine_status ON jobs (machine_id, status);

CREATE INDEX IF NOT EXISTS ix_jobs_status_lease ON jobs (status, lease_expires_at);

CREATE TABLE IF NOT EXISTS job_logs (
	id INTEGER NOT NULL, 
	job_id VARCHAR(80) NOT NULL, 
	incident_id VARCHAR(64), 
	level VARCHAR(16) NOT NULL, 
	message TEXT NOT NULL, 
	data JSON, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(job_id) REFERENCES jobs (job_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_job_logs_incident_created ON job_logs (incident_id, created_at);

CREATE INDEX IF NOT EXISTS ix_job_logs_job_created ON job_logs (job_id, created_at);

CREATE INDEX IF NOT EXISTS ix_job_logs_job_id ON job_logs (job_id);
