ALTER TABLE trigger_subscriptions ADD COLUMN outside_github_watch INTEGER NOT NULL DEFAULT 0;
UPDATE trigger_subscriptions SET outside_github_watch=1 WHERE subscription_id IN
    (SELECT subscription_id FROM github_outside_watches);

CREATE TABLE fleet_watch_sync (
    id INTEGER PRIMARY KEY CHECK(id=1),
    applying INTEGER NOT NULL DEFAULT 0,
    seed_checked INTEGER NOT NULL DEFAULT 0
);
INSERT INTO fleet_watch_sync(id) VALUES(1);

CREATE TABLE fleet_watch_seen (
    key TEXT PRIMARY KEY,
    revision TEXT NOT NULL,
    body TEXT NOT NULL CHECK(json_valid(body))
);
CREATE TABLE fleet_watch_edits (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    seed INTEGER NOT NULL DEFAULT 0,
    seed_body TEXT CHECK(seed_body IS NULL OR json_valid(seed_body))
);
CREATE TABLE fleet_watch_cursors (
    key TEXT PRIMARY KEY,
    revision TEXT NOT NULL,
    body TEXT NOT NULL CHECK(json_valid(body))
);
CREATE TABLE fleet_relay_legs (
    source TEXT PRIMARY KEY,
    revision TEXT NOT NULL
);

CREATE VIEW fleet_watch_subscription_records AS
SELECT 's.' || s.subscription_id AS key, json_object(
    'kind','subscription', 'subscription_id',s.subscription_id, 'principal',s.principal,
    'connection_id',s.connection_id, 'action',s.action, 'cadence_s',s.cadence_s,
    'cursor_kind',s.cursor_kind, 'cursor_state',json(s.cursor_state), 'fixed_args',json(s.fixed_args),
    'schema_hash',s.schema_hash, 'status',s.status, 'suspended_reason',s.suspended_reason,
    'created_at_ms',s.created_at_ms, 'project_id',s.project_id, 'project_source',s.project_source,
    'actor_source_json',s.actor_source_json, 'deliver_to',s.deliver_to,
    'outside',json(iif(s.outside_github_watch=1,'true','false')),
    'last_success_at_ms',s.last_success_at_ms) AS body
FROM trigger_subscriptions s
WHERE s.cursor_kind<>'probe' AND EXISTS (
    SELECT 1 FROM connections c WHERE c.principal=s.principal AND c.connection_id=s.connection_id
    AND c.app_key IN ('github','github_actions','github_rest'));

CREATE VIEW fleet_watch_attachment_records AS
SELECT 'a.' || subscription_id || '.' || hex(flow_id) || '.' || number AS key, json_object(
    'kind','attachment', 'subscription_id',subscription_id, 'flow_id',flow_id,
    'agent_id',agent_id, 'repository',repository, 'item_kind',kind, 'number',number,
    'expires_at_ms',expires_at_ms, 'created_at_ms',created_at_ms,
    'last_public_check_at_ms',last_public_check_at_ms,
    'last_public_attempt_at_ms',last_public_attempt_at_ms, 'repo_id',repo_id) AS body
FROM github_outside_watches;

CREATE VIEW fleet_watch_relay_records AS
SELECT 'r.' || source AS key, json_object('kind','relay', 'source',source,
    'stream_id',stream_id, 'committed_seq',committed_seq) AS body FROM relay_cursor;

CREATE VIEW fleet_watch_records AS
SELECT key,body FROM fleet_watch_subscription_records
UNION ALL SELECT key,body FROM fleet_watch_attachment_records
UNION ALL SELECT key,body FROM fleet_watch_relay_records;

CREATE TRIGGER fleet_watch_subscription_insert AFTER INSERT ON trigger_subscriptions
WHEN (SELECT applying FROM fleet_watch_sync)=0
 AND EXISTS (SELECT 1 FROM fleet_watch_subscription_records WHERE key='s.' || NEW.subscription_id)
BEGIN
    DELETE FROM fleet_watch_edits WHERE key='s.' || NEW.subscription_id;
    INSERT INTO fleet_watch_edits(key) VALUES('s.' || NEW.subscription_id);
END;

CREATE TRIGGER fleet_watch_subscription_edit AFTER UPDATE ON trigger_subscriptions
WHEN (SELECT applying FROM fleet_watch_sync)=0 AND (
    OLD.cadence_s IS NOT NEW.cadence_s OR OLD.fixed_args IS NOT NEW.fixed_args
    OR OLD.project_id IS NOT NEW.project_id OR OLD.project_source IS NOT NEW.project_source
    OR OLD.deliver_to IS NOT NEW.deliver_to OR OLD.actor_source_json IS NOT NEW.actor_source_json
    OR OLD.schema_hash IS NOT NEW.schema_hash OR OLD.cursor_kind IS NOT NEW.cursor_kind
    OR OLD.connection_id IS NOT NEW.connection_id OR OLD.action IS NOT NEW.action
    OR (OLD.status IS NOT NEW.status AND (
        NEW.status='retired' OR (NEW.status='active' AND OLD.status<>'active')
        OR NEW.suspended_reason='operator_paused')))
 AND EXISTS (SELECT 1 FROM fleet_watch_subscription_records WHERE key='s.' || NEW.subscription_id)
BEGIN
    DELETE FROM fleet_watch_edits WHERE key='s.' || NEW.subscription_id;
    INSERT INTO fleet_watch_edits(key) VALUES('s.' || NEW.subscription_id);
END;

CREATE TRIGGER fleet_watch_subscription_delete BEFORE DELETE ON trigger_subscriptions
WHEN (SELECT applying FROM fleet_watch_sync)=0
 AND EXISTS (SELECT 1 FROM fleet_watch_subscription_records WHERE key='s.' || OLD.subscription_id)
BEGIN
    DELETE FROM fleet_watch_edits WHERE key='s.' || OLD.subscription_id;
    INSERT INTO fleet_watch_edits(key) VALUES('s.' || OLD.subscription_id);
END;

CREATE TRIGGER fleet_watch_attachment_insert AFTER INSERT ON github_outside_watches
WHEN (SELECT applying FROM fleet_watch_sync)=0
BEGIN
    DELETE FROM fleet_watch_edits WHERE key='a.' || NEW.subscription_id || '.' || hex(NEW.flow_id) || '.' || NEW.number;
    INSERT INTO fleet_watch_edits(key)
        VALUES('a.' || NEW.subscription_id || '.' || hex(NEW.flow_id) || '.' || NEW.number);
END;

CREATE TRIGGER fleet_watch_attachment_edit AFTER UPDATE ON github_outside_watches
WHEN (SELECT applying FROM fleet_watch_sync)=0
BEGIN
    DELETE FROM fleet_watch_edits WHERE key='a.' || OLD.subscription_id || '.' || hex(OLD.flow_id) || '.' || OLD.number;
    INSERT INTO fleet_watch_edits(key)
        VALUES('a.' || OLD.subscription_id || '.' || hex(OLD.flow_id) || '.' || OLD.number);
    DELETE FROM fleet_watch_edits WHERE key='a.' || NEW.subscription_id || '.' || hex(NEW.flow_id) || '.' || NEW.number;
    INSERT INTO fleet_watch_edits(key)
        VALUES('a.' || NEW.subscription_id || '.' || hex(NEW.flow_id) || '.' || NEW.number);
END;

CREATE TRIGGER fleet_watch_attachment_delete AFTER DELETE ON github_outside_watches
WHEN (SELECT applying FROM fleet_watch_sync)=0
BEGIN
    DELETE FROM fleet_watch_edits WHERE key='a.' || OLD.subscription_id || '.' || hex(OLD.flow_id) || '.' || OLD.number;
    INSERT INTO fleet_watch_edits(key)
        VALUES('a.' || OLD.subscription_id || '.' || hex(OLD.flow_id) || '.' || OLD.number);
END;
