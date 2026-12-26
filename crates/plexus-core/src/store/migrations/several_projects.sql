-- The projects that a watch or an event belongs to beside the one on its label
-- (`project_id`, or `project` for an event): a sorted JSON list, or NULL when
-- there is none. The outbox has no CHECK, because adding one reads the whole
-- table, and that can be gigabytes.
ALTER TABLE trigger_subscriptions ADD COLUMN other_projects TEXT
    CHECK(other_projects IS NULL OR (json_valid(other_projects) AND json_type(other_projects)='array'));
ALTER TABLE github_app_watches ADD COLUMN other_projects TEXT
    CHECK(other_projects IS NULL OR (json_valid(other_projects) AND json_type(other_projects)='array'));
ALTER TABLE event_outbox ADD COLUMN other_projects TEXT;

-- Only Agents and Projects gives a watch several projects. A label that a person
-- set stands alone, and a watch without a label has no other projects either.
-- This is a trigger so that it also holds for what an older version writes.
CREATE TRIGGER subscription_label_alone AFTER UPDATE OF project_id, project_source ON trigger_subscriptions
WHEN NEW.other_projects IS NOT NULL AND NEW.project_source IS NOT 'entorhinal'
BEGIN
    UPDATE trigger_subscriptions SET other_projects=NULL WHERE subscription_id=NEW.subscription_id;
END;

DROP VIEW fleet_watch_records;
DROP VIEW fleet_watch_subscription_records;
CREATE VIEW fleet_watch_subscription_records AS
SELECT 's.' || s.subscription_id AS key, json_object(
    'kind','subscription', 'subscription_id',s.subscription_id, 'principal',s.principal,
    'connection_id',s.connection_id, 'action',s.action, 'cadence_s',s.cadence_s,
    'cursor_kind',s.cursor_kind, 'cursor_state',json(s.cursor_state), 'fixed_args',json(s.fixed_args),
    'schema_hash',s.schema_hash, 'status',s.status, 'suspended_reason',s.suspended_reason,
    'created_at_ms',s.created_at_ms, 'project_id',s.project_id, 'project_source',s.project_source,
    'other_projects',json(s.other_projects),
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
    OR OLD.other_projects IS NOT NEW.other_projects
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
