-- The session on whose route the request's card was filed. Approvals knows a card's owner by it,
-- and it stays the same while another call takes the request over. NULL is a card from before
-- this step, whose session is the request's own.
ALTER TABLE action_requests ADD COLUMN card_scope_owner TEXT;
ALTER TABLE action_requests ADD COLUMN card_scope_ref TEXT;
ALTER TABLE action_requests ADD COLUMN card_scope_epoch INTEGER;
-- Whether a call still waits for the card's answer: 'waits'; 'gone', when none does and Approvals
-- hasn't heard it yet; or 'detached', when it has.
ALTER TABLE action_requests ADD COLUMN card_caller TEXT NOT NULL DEFAULT 'waits'
    CHECK (card_caller IN ('waits','gone','detached'));

-- One row for each call of a code program that was answered with `held`. Its state is changed
-- only in the transaction that also decides about the request:
--   waiting    nothing was sent, and the call can still be taken back
--   sent       its approval was claimed, so the service may have the call
--   withdrawn  its program took it back before that
--   ended      it never ran, or its result is in `late_results`
CREATE TABLE held_program_calls (
    carrier TEXT NOT NULL,
    call_key TEXT NOT NULL,
    principal TEXT NOT NULL,
    request_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    scope_owner TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    scope_epoch INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    scope_owner_authorized INTEGER NOT NULL,
    run_id TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting'
        CHECK (state IN ('waiting','sent','withdrawn','ended')),
    -- The dispatch attempt that claimed the approval for this call.
    attempt TEXT,
    -- Why a call that has ended never ran. NULL for one with a result.
    reason TEXT,
    outcome TEXT,
    held_at_ms INTEGER NOT NULL,
    ended_at_ms INTEGER,
    PRIMARY KEY (carrier, call_key)
);
CREATE INDEX idx_held_program_calls_request ON held_program_calls(principal, request_id);
CREATE INDEX idx_held_program_calls_ended ON held_program_calls(ended_at_ms)
    WHERE ended_at_ms IS NOT NULL;

-- What the carrier of a held call reads with `late_results`. A result is the service's data. It
-- is here only until the carrier has acknowledged it, and for at most a day.
CREATE TABLE late_results (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    custodian TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('result','not_started','expired')),
    call_key TEXT NOT NULL,
    scope_owner TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    scope_epoch INTEGER NOT NULL,
    reason TEXT,
    result TEXT,
    outcome TEXT NOT NULL,
    settled_at_ms INTEGER NOT NULL,
    announced INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_late_results_custodian ON late_results(custodian, seq);
CREATE INDEX idx_late_results_unannounced ON late_results(seq) WHERE announced = 0;
CREATE TABLE late_result_acks (
    custodian TEXT PRIMARY KEY NOT NULL,
    through_seq INTEGER NOT NULL
);

-- Cards that Approvals still has to close, in a table of their own because the request can be
-- gone with its connection. `approved` is a card that the person said yes to: it can't be
-- withdrawn any more and says that nothing was done.
CREATE TABLE cards_to_close (
    elicitation_id TEXT PRIMARY KEY NOT NULL,
    scope_owner TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    scope_epoch INTEGER NOT NULL,
    approved INTEGER NOT NULL,
    try_at_ms INTEGER NOT NULL DEFAULT 0,
    -- When the card has run out by itself, so that nothing is left to close.
    ends_at_ms INTEGER NOT NULL
);

-- A request that ends without a send ends the calls that wait for it, in the same transaction,
-- whichever statement ended it.
CREATE TRIGGER held_program_calls_follow_request AFTER UPDATE OF status ON action_requests
WHEN NEW.status IN ('denied','expired','cancelled') AND OLD.status IN ('pending','approved')
BEGIN
    INSERT INTO late_results(custodian, event_id, kind, call_key, scope_owner, scope_ref,
                             scope_epoch, reason, outcome, settled_at_ms)
    SELECT carrier, 'held:' || carrier || ':' || call_key, 'not_started', call_key, scope_owner,
           scope_ref, scope_epoch,
           CASE NEW.status WHEN 'cancelled' THEN 'withdrawn' ELSE NEW.status END,
           CASE NEW.status WHEN 'cancelled' THEN 'withdrawn' ELSE NEW.status END,
           CAST(round(unixepoch('subsec')*1000) AS INTEGER)
    FROM held_program_calls
    WHERE principal = NEW.principal AND request_id = NEW.request_id AND state = 'waiting'
    ORDER BY held_at_ms
    ON CONFLICT(event_id) DO NOTHING;
    UPDATE held_program_calls
    SET state = 'ended',
        reason = CASE NEW.status WHEN 'cancelled' THEN 'withdrawn' ELSE NEW.status END,
        ended_at_ms = CAST(round(unixepoch('subsec')*1000) AS INTEGER)
    WHERE principal = NEW.principal AND request_id = NEW.request_id AND state = 'waiting';
END;

-- The same when the open request itself is deleted, with its connection. Its card has to be
-- closed as well, and only this table knows it afterwards.
CREATE TRIGGER open_request_deleted BEFORE DELETE ON action_requests
WHEN OLD.status IN ('pending','approved')
BEGIN
    INSERT INTO late_results(custodian, event_id, kind, call_key, scope_owner, scope_ref,
                             scope_epoch, reason, outcome, settled_at_ms)
    SELECT carrier, 'held:' || carrier || ':' || call_key, 'not_started', call_key, scope_owner,
           scope_ref, scope_epoch, 'withdrawn', 'withdrawn',
           CAST(round(unixepoch('subsec')*1000) AS INTEGER)
    FROM held_program_calls
    WHERE principal = OLD.principal AND request_id = OLD.request_id AND state = 'waiting'
    ORDER BY held_at_ms
    ON CONFLICT(event_id) DO NOTHING;
    UPDATE held_program_calls
    SET state = 'ended', reason = 'withdrawn',
        ended_at_ms = CAST(round(unixepoch('subsec')*1000) AS INTEGER)
    WHERE principal = OLD.principal AND request_id = OLD.request_id AND state = 'waiting';
    INSERT INTO cards_to_close(elicitation_id, scope_owner, scope_ref, scope_epoch, approved,
                               ends_at_ms)
    SELECT OLD.elicitation_id, COALESCE(OLD.card_scope_owner, OLD.scope_owner),
           COALESCE(OLD.card_scope_ref, OLD.scope_ref),
           COALESCE(OLD.card_scope_epoch, OLD.scope_epoch), OLD.status = 'approved',
           OLD.expires_at
    WHERE OLD.elicitation_id IS NOT NULL
      AND COALESCE(OLD.card_scope_owner, OLD.scope_owner) IS NOT NULL
    ON CONFLICT(elicitation_id) DO NOTHING;
END;
