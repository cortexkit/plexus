CREATE TABLE agent_moves (
    cut_id TEXT PRIMARY KEY NOT NULL,
    agent_id TEXT,
    side TEXT CHECK(side IN ('source', 'receiver')),
    step TEXT NOT NULL CHECK(step IN ('freezing', 'prepared', 'exported', 'imported', 'activated', 'aborted', 'released')),
    refs TEXT NOT NULL,
    source_cut_id TEXT,
    staged BLOB,
    staged_digest TEXT,
    baseline TEXT,
    checkpoint_fingerprint TEXT,
    vault_loss INTEGER CHECK(vault_loss IN (0, 1)),
    app_handle_id TEXT,
    app_id INTEGER,
    holder TEXT,
    holder_box TEXT,
    archive_id TEXT,
    released_at_ms INTEGER
);
CREATE UNIQUE INDEX agent_moves_open_agent ON agent_moves(agent_id)
    WHERE step IN ('freezing', 'prepared', 'exported', 'imported');
-- Historical cut replies remain available after the active tombstone is cleared.
CREATE UNIQUE INDEX agent_moves_tombstone ON agent_moves(app_handle_id)
    WHERE step='released' AND app_handle_id IS NOT NULL;
CREATE INDEX agent_moves_released_agent ON agent_moves(agent_id)
    WHERE step='released' AND app_handle_id IS NOT NULL;

CREATE TABLE agent_move_replies (
    cut_id TEXT NOT NULL REFERENCES agent_moves(cut_id) ON DELETE CASCADE,
    op TEXT NOT NULL,
    request TEXT NOT NULL,
    reply TEXT NOT NULL,
    PRIMARY KEY (cut_id, op)
);

CREATE TABLE agent_move_repositories (
    repository TEXT PRIMARY KEY NOT NULL,
    cut_id TEXT NOT NULL REFERENCES agent_moves(cut_id) ON DELETE CASCADE
);
CREATE INDEX agent_move_repositories_cut ON agent_move_repositories(cut_id);

CREATE VIEW agent_move_frozen AS
    SELECT agent_id FROM agent_moves
    WHERE side='source' AND step IN ('freezing', 'prepared', 'exported');

CREATE VIEW agent_move_frozen_connection AS
    SELECT h.connection_principal, h.connection_id, h.agent_id
    FROM github_app_handle h JOIN agent_move_frozen f USING(agent_id);

CREATE TRIGGER agent_move_connection_update BEFORE UPDATE ON connections
WHEN EXISTS (SELECT 1 FROM agent_move_frozen_connection f WHERE
    (f.connection_principal=OLD.principal AND f.connection_id=OLD.connection_id)
    OR (f.connection_principal=NEW.principal AND f.connection_id=NEW.connection_id)) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;
CREATE TRIGGER agent_move_connection_delete BEFORE DELETE ON connections
WHEN EXISTS (SELECT 1 FROM agent_move_frozen_connection f
    WHERE f.connection_principal=OLD.principal AND f.connection_id=OLD.connection_id) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;

-- Policy application and inventory onboarding also write bindings. The store
-- fence applies even to those paths, which don't use the operator bind API.
CREATE TRIGGER agent_move_binding_insert BEFORE INSERT ON github_repo_binding BEGIN
    SELECT RAISE(ABORT, 'repository_reserved_by_move')
        WHERE NEW.repository IN (SELECT repository FROM agent_move_repositories);
    SELECT RAISE(ABORT, 'agent_moving') WHERE EXISTS (
        SELECT 1 FROM github_app_handle h JOIN agent_move_frozen f USING(agent_id)
        WHERE h.app_handle_id=NEW.app_handle_id);
END;
CREATE TRIGGER agent_move_binding_update BEFORE UPDATE ON github_repo_binding BEGIN
    SELECT RAISE(ABORT, 'repository_reserved_by_move')
        WHERE NEW.repository IN (SELECT repository FROM agent_move_repositories);
    SELECT RAISE(ABORT, 'agent_moving') WHERE EXISTS (
        SELECT 1 FROM github_app_handle h JOIN agent_move_frozen f USING(agent_id)
        WHERE h.app_handle_id IN (NEW.app_handle_id, OLD.app_handle_id));
END;
CREATE TRIGGER agent_move_binding_delete BEFORE DELETE ON github_repo_binding BEGIN
    SELECT RAISE(ABORT, 'agent_moving') WHERE EXISTS (
        SELECT 1 FROM github_app_handle h JOIN agent_move_frozen f USING(agent_id)
        WHERE h.app_handle_id=OLD.app_handle_id);
END;

CREATE TRIGGER agent_move_handle_insert BEFORE INSERT ON github_app_handle
WHEN NEW.agent_id IN (SELECT agent_id FROM agent_move_frozen) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;
CREATE TRIGGER agent_move_handle_update BEFORE UPDATE ON github_app_handle
WHEN NEW.agent_id IN (SELECT agent_id FROM agent_move_frozen)
    OR OLD.agent_id IN (SELECT agent_id FROM agent_move_frozen) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;
CREATE TRIGGER agent_move_handle_delete BEFORE DELETE ON github_app_handle
WHEN OLD.agent_id IN (SELECT agent_id FROM agent_move_frozen) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;

CREATE TRIGGER agent_move_grant_insert BEFORE INSERT ON grants
WHEN EXISTS (SELECT 1 FROM agent_move_frozen_connection f
    WHERE f.connection_principal=NEW.principal AND f.connection_id=NEW.connection_id) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;
CREATE TRIGGER agent_move_grant_update BEFORE UPDATE ON grants
WHEN EXISTS (SELECT 1 FROM agent_move_frozen_connection f WHERE
    (f.connection_principal=OLD.principal AND f.connection_id=OLD.connection_id)
    OR (f.connection_principal=NEW.principal AND f.connection_id=NEW.connection_id)) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;

CREATE TRIGGER agent_move_policy_insert BEFORE INSERT ON policies
WHEN EXISTS (SELECT 1 FROM agent_move_frozen_connection f
    WHERE NEW.principal IN (f.connection_principal,f.agent_id) AND f.connection_id=NEW.connection_id) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;
CREATE TRIGGER agent_move_policy_update BEFORE UPDATE ON policies
WHEN EXISTS (SELECT 1 FROM agent_move_frozen_connection f WHERE
    (OLD.principal IN (f.connection_principal,f.agent_id) AND f.connection_id=OLD.connection_id)
    OR (NEW.principal IN (f.connection_principal,f.agent_id) AND f.connection_id=NEW.connection_id)) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;
CREATE TRIGGER agent_move_policy_delete BEFORE DELETE ON policies
WHEN EXISTS (SELECT 1 FROM agent_move_frozen_connection f
    WHERE OLD.principal IN (f.connection_principal,f.agent_id) AND f.connection_id=OLD.connection_id) BEGIN
    SELECT RAISE(ABORT, 'agent_moving');
END;
