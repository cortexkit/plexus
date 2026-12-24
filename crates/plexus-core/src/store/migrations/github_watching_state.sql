-- The hub the revisions of the shared watches came from. Another hub counts
-- from one again, so its revisions can't be compared with these.
ALTER TABLE fleet_watch_sync ADD COLUMN hub_id TEXT;

-- 1: another computer observed this event and the hub brought it here. Only the
-- computer that observed an event sends it again when the hub changes.
ALTER TABLE event_outbox ADD COLUMN from_hub INTEGER NOT NULL DEFAULT 0;

-- 1: the watch rests on the person's GitHub key alone, and ends when no project
-- has its repository any more. The shared record carries this, so whichever
-- computer watches can end it. It replaces the table github_key_watches, which
-- stays as it is for an older program on this store.
ALTER TABLE trigger_subscriptions ADD COLUMN made_for_key INTEGER NOT NULL DEFAULT 0;

-- Where the hourly pass last found a watched repository in its project: in a
-- folder on this computer, or only on another one. Another computer can be off
-- and unreported for a while, so its repository counts as gone only when it has
-- been missing for some days.
CREATE TABLE watched_repository_places (
    repository TEXT NOT NULL,
    project_id TEXT NOT NULL,
    elsewhere INTEGER NOT NULL CHECK(elsewhere IN (0, 1)),
    missing_since_ms INTEGER,
    PRIMARY KEY (repository, project_id)
);

DROP VIEW fleet_watch_records;
DROP VIEW fleet_watch_subscription_records;
CREATE VIEW fleet_watch_subscription_records AS
SELECT 's.' || s.subscription_id AS key, json_object(
    'kind','subscription', 'subscription_id',s.subscription_id, 'principal',s.principal,
    'connection_id',s.connection_id, 'action',s.action, 'cadence_s',s.cadence_s,
    'cursor_kind',s.cursor_kind, 'cursor_state',json(s.cursor_state), 'fixed_args',json(s.fixed_args),
    'schema_hash',s.schema_hash, 'status',s.status, 'suspended_reason',s.suspended_reason,
    'created_at_ms',s.created_at_ms, 'project_id',s.project_id, 'project_source',s.project_source,
    'actor_source_json',s.actor_source_json, 'deliver_to',s.deliver_to,
    'outside',json(iif(s.outside_github_watch=1,'true','false')),
    'made_for_key',json(iif(s.made_for_key=1,'true','false')),
    'last_success_at_ms',s.last_success_at_ms) AS body
FROM trigger_subscriptions s
WHERE s.cursor_kind<>'probe' AND EXISTS (
    SELECT 1 FROM connections c WHERE c.principal=s.principal AND c.connection_id=s.connection_id
    AND c.app_key IN ('github','github_actions','github_rest'));
CREATE VIEW fleet_watch_records AS
SELECT key,body FROM fleet_watch_subscription_records
UNION ALL SELECT key,body FROM fleet_watch_attachment_records
UNION ALL SELECT key,body FROM fleet_watch_relay_records;

DROP TRIGGER fleet_watch_subscription_edit;
CREATE TRIGGER fleet_watch_subscription_edit AFTER UPDATE ON trigger_subscriptions
WHEN (SELECT applying FROM fleet_watch_sync)=0 AND (
    OLD.cadence_s IS NOT NEW.cadence_s OR OLD.fixed_args IS NOT NEW.fixed_args
    OR OLD.project_id IS NOT NEW.project_id OR OLD.project_source IS NOT NEW.project_source
    OR OLD.deliver_to IS NOT NEW.deliver_to OR OLD.actor_source_json IS NOT NEW.actor_source_json
    OR OLD.schema_hash IS NOT NEW.schema_hash OR OLD.cursor_kind IS NOT NEW.cursor_kind
    OR OLD.connection_id IS NOT NEW.connection_id OR OLD.action IS NOT NEW.action
    OR OLD.made_for_key IS NOT NEW.made_for_key
    OR (OLD.status IS NOT NEW.status AND (
        NEW.status='retired' OR (NEW.status='active' AND OLD.status<>'active')
        OR NEW.suspended_reason='operator_paused')))
 AND EXISTS (SELECT 1 FROM fleet_watch_subscription_records WHERE key='s.' || NEW.subscription_id)
BEGIN
    DELETE FROM fleet_watch_edits WHERE key='s.' || NEW.subscription_id;
    INSERT INTO fleet_watch_edits(key) VALUES('s.' || NEW.subscription_id);
END;

-- After the trigger, so that the other computers learn it as well.
UPDATE trigger_subscriptions SET made_for_key=1
    WHERE subscription_id IN (SELECT subscription_id FROM github_key_watches);
