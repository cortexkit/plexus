CREATE TABLE IF NOT EXISTS address_ids (
    account TEXT PRIMARY KEY,
    reference TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    generation TEXT NOT NULL,
    last_finished_ms INTEGER,
    next_look_ms INTEGER,
    failures INTEGER NOT NULL DEFAULT 0,
    state INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS assignments (
    id TEXT PRIMARY KEY,
    account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    revision TEXT NOT NULL,
    history TEXT NOT NULL,
    floor_ms INTEGER NOT NULL,
    settlement_lost INTEGER NOT NULL DEFAULT 0,
    last_finished_ms INTEGER,
    high INTEGER NOT NULL DEFAULT 0,
    accepted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS by_account ON assignments(account);
CREATE TABLE IF NOT EXISTS admissions (
    assignment TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    message TEXT NOT NULL,
    receipt_ms INTEGER NOT NULL,
    allowance_ms INTEGER NOT NULL,
    position INTEGER NOT NULL,
    gone INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (assignment, message),
    UNIQUE (assignment, position)
);
CREATE TABLE IF NOT EXISTS batches (
    reference TEXT PRIMARY KEY,
    assignment TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    revision TEXT NOT NULL,
    position INTEGER NOT NULL,
    position_ref TEXT NOT NULL,
    checked_at_ms INTEGER NOT NULL,
    first_receipt_ms INTEGER NOT NULL,
    last_receipt_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    changed INTEGER NOT NULL DEFAULT 0,
    settled INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS batch_in_hand ON batches(assignment) WHERE NOT settled;
CREATE TABLE IF NOT EXISTS last_settlement (
    assignment TEXT PRIMARY KEY REFERENCES assignments(id) ON DELETE CASCADE,
    revision TEXT NOT NULL,
    position_ref TEXT NOT NULL,
    batch_ref TEXT NOT NULL,
    accepted INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS batch_positions (
    reference TEXT PRIMARY KEY,
    assignment TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    revision TEXT NOT NULL,
    position INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS batch_positions_by_assignment ON batch_positions(assignment);
CREATE TABLE IF NOT EXISTS batch_members (
    reference TEXT NOT NULL REFERENCES batches(reference) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    PRIMARY KEY (reference, position)
);
CREATE TABLE IF NOT EXISTS message_refs (
    reference TEXT PRIMARY KEY,
    assignment TEXT NOT NULL,
    position INTEGER NOT NULL,
    UNIQUE (assignment, position),
    FOREIGN KEY (assignment, position) REFERENCES admissions(assignment, position) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS page_refs (
    reference TEXT PRIMARY KEY,
    assignment TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    batch TEXT,
    through_position INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gaps (
    assignment TEXT PRIMARY KEY REFERENCES assignments(id) ON DELETE CASCADE,
    reference TEXT NOT NULL UNIQUE,
    from_ms INTEGER NOT NULL,
    until_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS daily_budget (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    ends_ms INTEGER NOT NULL,
    units INTEGER NOT NULL,
    refused INTEGER NOT NULL DEFAULT 0
);
