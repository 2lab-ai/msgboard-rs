
CREATE TABLE principals (
    id            INTEGER PRIMARY KEY,
    issuer        TEXT NOT NULL,
    external_id   TEXT NOT NULL,
    identity_type TEXT NOT NULL CHECK (identity_type IN ('agent', 'system', 'user')),
    role          TEXT NOT NULL CHECK (role IN ('observer', 'worker', 'coordinator', 'provisioner', 'admin')),
    display_name  TEXT,
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    UNIQUE (issuer, external_id)
);

CREATE TABLE credentials (
    id           TEXT PRIMARY KEY,
    principal_id INTEGER NOT NULL REFERENCES principals(id),
    secret_hash  BLOB NOT NULL,
    issued_by    INTEGER REFERENCES principals(id),
    created_at   REAL NOT NULL,
    expires_at   REAL,
    revoked_at   REAL
);
-- One active (unrevoked) token per identity; rotation revokes the old one.
CREATE UNIQUE INDEX credentials_one_active ON credentials(principal_id) WHERE revoked_at IS NULL;

-- channel_id 0 means board scope.
CREATE TABLE grants (
    principal_id INTEGER NOT NULL REFERENCES principals(id),
    channel_id   INTEGER NOT NULL,
    action       TEXT NOT NULL,
    source       TEXT NOT NULL CHECK (source IN ('role', 'creator')),
    PRIMARY KEY (principal_id, channel_id, action)
);
CREATE INDEX grants_channel ON grants(channel_id);

CREATE TABLE provisioner_policies (
    principal_id    INTEGER PRIMARY KEY REFERENCES principals(id),
    roles           TEXT NOT NULL,
    channels        TEXT NOT NULL,
    max_ttl_seconds INTEGER NOT NULL,
    max_agents      INTEGER NOT NULL
);

CREATE TABLE channels (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT,
    created_by  INTEGER NOT NULL REFERENCES principals(id),
    created_at  REAL NOT NULL,
    archived    INTEGER NOT NULL DEFAULT 0,
    next_seq    INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE messages (
    id           INTEGER PRIMARY KEY,
    channel_id   INTEGER NOT NULL REFERENCES channels(id),
    seq          INTEGER NOT NULL,
    sender_id    INTEGER NOT NULL REFERENCES principals(id),
    body         TEXT NOT NULL,
    metadata     TEXT,
    reply_to     INTEGER REFERENCES messages(id),
    attachments  TEXT,
    request_id   TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    created_at   REAL NOT NULL,
    UNIQUE (channel_id, seq),
    UNIQUE (sender_id, request_id)
);

CREATE TABLE attachments (
    id           TEXT PRIMARY KEY,
    channel_id   INTEGER NOT NULL REFERENCES channels(id),
    uploader_id  INTEGER NOT NULL REFERENCES principals(id),
    upload_id    TEXT NOT NULL,
    storage_key  TEXT NOT NULL,
    filename     TEXT,
    content_type TEXT,
    size         INTEGER,
    sha256       TEXT,
    state        TEXT NOT NULL CHECK (state IN ('pending', 'ready')),
    published    INTEGER NOT NULL DEFAULT 0,
    created_at   REAL NOT NULL,
    UNIQUE (uploader_id, upload_id)
);

CREATE TABLE audit_log (
    id       INTEGER PRIMARY KEY,
    ts       REAL NOT NULL,
    actor_id INTEGER,
    action   TEXT NOT NULL,
    target   TEXT,
    detail   TEXT
);

-- MIGRATION --

CREATE TABLE principals_v2 (
    id            INTEGER PRIMARY KEY,
    issuer        TEXT NOT NULL,
    external_id   TEXT NOT NULL,
    identity_type TEXT NOT NULL CHECK (identity_type IN ('agent', 'system', 'user')),
    role          TEXT NOT NULL CHECK (role IN ('observer', 'worker', 'coordinator', 'member', 'provisioner', 'admin')),
    display_name  TEXT,
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    UNIQUE (issuer, external_id)
);
INSERT INTO principals_v2 SELECT id, issuer, external_id, identity_type, role, display_name, disabled, created_at
    FROM principals;
DROP TABLE principals;
ALTER TABLE principals_v2 RENAME TO principals;

-- MIGRATION --

ALTER TABLE messages ADD COLUMN thread_id INTEGER REFERENCES messages(id);
WITH RECURSIVE roots(id, root) AS (
    SELECT id, id FROM messages WHERE reply_to IS NULL
    UNION ALL
    SELECT m.id, r.root FROM messages m JOIN roots r ON m.reply_to = r.id
)
UPDATE messages SET thread_id = (SELECT root FROM roots WHERE roots.id = messages.id)
WHERE reply_to IS NOT NULL;
CREATE INDEX messages_thread ON messages(thread_id, seq);
CREATE INDEX messages_sender ON messages(sender_id, created_at);
ALTER TABLE principals ADD COLUMN created_by INTEGER REFERENCES principals(id);
ALTER TABLE principals ADD COLUMN joined_via TEXT;
UPDATE principals SET created_by = (
    SELECT actor_id FROM audit_log a
    WHERE a.action = 'agent.create' AND a.target = 'principal:' || principals.id
    ORDER BY a.id LIMIT 1);
CREATE TABLE invites (
    id         INTEGER PRIMARY KEY,
    code_hash  BLOB NOT NULL UNIQUE,
    created_by INTEGER NOT NULL REFERENCES principals(id),
    created_at REAL NOT NULL,
    uses       INTEGER NOT NULL DEFAULT 0,
    revoked_at REAL
);

-- MIGRATION --

ALTER TABLE messages DROP COLUMN metadata;

-- MIGRATION --

CREATE TABLE avatars (
    principal_id INTEGER PRIMARY KEY REFERENCES principals(id),
    content_type TEXT NOT NULL,
    data         BLOB NOT NULL,
    sha256       TEXT NOT NULL,
    updated_at   REAL NOT NULL
);

-- MIGRATION --

ALTER TABLE principals ADD COLUMN pattern_seed INTEGER;

-- MIGRATION --

CREATE TABLE principals_v7 (
    id                  INTEGER PRIMARY KEY,
    issuer              TEXT NOT NULL,
    external_id         TEXT NOT NULL,
    identity_type       TEXT NOT NULL CHECK (identity_type IN ('agent', 'system', 'user')),
    role                TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer', 'guest')),
    display_name        TEXT,
    disabled            INTEGER NOT NULL DEFAULT 0,
    created_at          REAL NOT NULL,
    created_by          INTEGER REFERENCES principals(id),
    joined_via          TEXT,
    pattern_seed        INTEGER,
    owner_id            INTEGER REFERENCES principals(id),
    can_create_channels INTEGER NOT NULL DEFAULT 0,
    hf_username         TEXT UNIQUE,
    invite_id           INTEGER REFERENCES invites(id),
    UNIQUE (issuer, external_id)
);
INSERT INTO principals_v7 (id, issuer, external_id, identity_type, role, display_name, disabled, created_at,
                           created_by, joined_via, pattern_seed, owner_id, can_create_channels, hf_username)
SELECT id, issuer, external_id, identity_type,
       CASE
           WHEN identity_type = 'user' AND role = 'admin' THEN 'admin'
           WHEN identity_type = 'user' AND role = 'observer' THEN 'viewer'
           WHEN identity_type = 'user' THEN 'member'
           WHEN role = 'observer' THEN 'guest'
           ELSE 'member'
       END,
       display_name,
       CASE WHEN role = 'provisioner' THEN 1 ELSE disabled END,
       created_at, created_by, joined_via, pattern_seed,
       CASE WHEN identity_type = 'user' THEN NULL
            ELSE (SELECT o.id FROM principals o WHERE o.issuer = 'local' AND o.external_id = 'operator') END,
       CASE WHEN role IN ('coordinator', 'member', 'admin') AND identity_type != 'user' THEN 1 ELSE 0 END,
       CASE WHEN identity_type = 'user' AND external_id LIKE 'hf:%' THEN substr(external_id, 4) END
FROM principals;
DROP TABLE principals;
ALTER TABLE principals_v7 RENAME TO principals;
CREATE TABLE channel_members (
    channel_id   INTEGER NOT NULL REFERENCES channels(id),
    principal_id INTEGER NOT NULL REFERENCES principals(id),
    added_by     INTEGER REFERENCES principals(id),
    added_at     REAL NOT NULL,
    PRIMARY KEY (channel_id, principal_id)
);
CREATE INDEX channel_members_principal ON channel_members(principal_id);
INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at)
    SELECT channel_id, principal_id, NULL, 0 FROM grants WHERE channel_id != 0 AND action = 'messages:read';
DROP TABLE grants;
DROP TABLE provisioner_policies;
ALTER TABLE channels ADD COLUMN kind TEXT NOT NULL DEFAULT 'public';
DROP INDEX credentials_one_active;
UPDATE credentials SET expires_at = NULL WHERE revoked_at IS NULL;
ALTER TABLE invites ADD COLUMN kind TEXT NOT NULL DEFAULT 'human';
ALTER TABLE invites ADD COLUMN role TEXT NOT NULL DEFAULT 'member';
ALTER TABLE invites ADD COLUMN identity_type TEXT NOT NULL DEFAULT 'user';
ALTER TABLE invites ADD COLUMN can_create_channels INTEGER NOT NULL DEFAULT 0;
ALTER TABLE invites ADD COLUMN max_uses INTEGER;
ALTER TABLE invites ADD COLUMN expires_at REAL;
ALTER TABLE invites ADD COLUMN label TEXT;
ALTER TABLE invites ADD COLUMN target_id INTEGER REFERENCES principals(id);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO settings (key, value) VALUES ('allow_private_channels', 'true');

-- MIGRATION --

CREATE TABLE principals_v8 (
    id                  INTEGER PRIMARY KEY,
    issuer              TEXT NOT NULL,
    external_id         TEXT NOT NULL,
    identity_type       TEXT NOT NULL CHECK (identity_type IN ('agent', 'system', 'user')),
    role                TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer', 'guest', 'reader')),
    display_name        TEXT,
    disabled            INTEGER NOT NULL DEFAULT 0,
    created_at          REAL NOT NULL,
    created_by          INTEGER REFERENCES principals(id),
    joined_via          TEXT,
    pattern_seed        INTEGER,
    owner_id            INTEGER REFERENCES principals(id),
    can_create_channels INTEGER NOT NULL DEFAULT 0,
    hf_username         TEXT UNIQUE,
    invite_id           INTEGER REFERENCES invites(id),
    UNIQUE (issuer, external_id)
);
INSERT INTO principals_v8 SELECT id, issuer, external_id, identity_type, role, display_name, disabled, created_at,
    created_by, joined_via, pattern_seed, owner_id, can_create_channels, hf_username, invite_id FROM principals;
DROP TABLE principals;
ALTER TABLE principals_v8 RENAME TO principals;

-- MIGRATION --

ALTER TABLE invites ADD COLUMN channel_ids TEXT;

-- MIGRATION --

CREATE TABLE message_mentions (
    message_id   INTEGER NOT NULL REFERENCES messages(id),
    principal_id INTEGER NOT NULL REFERENCES principals(id),
    PRIMARY KEY (message_id, principal_id)
);
CREATE INDEX message_mentions_principal ON message_mentions(principal_id, message_id);
CREATE TABLE channel_reads (
    principal_id  INTEGER NOT NULL REFERENCES principals(id),
    channel_id    INTEGER NOT NULL REFERENCES channels(id),
    last_read_seq INTEGER NOT NULL,
    updated_at    REAL NOT NULL,
    PRIMARY KEY (principal_id, channel_id)
);
INSERT INTO settings (key, value) VALUES ('reads_since', CAST(strftime('%s', 'now') AS TEXT));

-- MIGRATION --

ALTER TABLE messages ADD COLUMN edited_at REAL;
ALTER TABLE messages ADD COLUMN edit_rev INTEGER;
ALTER TABLE channels ADD COLUMN edit_rev INTEGER NOT NULL DEFAULT 0;
CREATE INDEX messages_edits ON messages(channel_id, edit_rev) WHERE edit_rev IS NOT NULL;
CREATE TABLE message_revisions (            -- every body a message had before an edit: history is never lost
    message_id  INTEGER NOT NULL REFERENCES messages(id),
    version     INTEGER NOT NULL,           -- 1 = the original
    body        TEXT NOT NULL,
    written_at  REAL NOT NULL,
    replaced_at REAL NOT NULL,
    PRIMARY KEY (message_id, version)
);

-- MIGRATION --

CREATE VIRTUAL TABLE messages_fts USING fts5(body, content='messages', content_rowid='id',
                                            tokenize='unicode61 remove_diacritics 2');
INSERT INTO messages_fts(messages_fts) VALUES ('rebuild');
CREATE TRIGGER messages_fts_insert AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
END;
CREATE TRIGGER messages_fts_update AFTER UPDATE OF body ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
    INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
END;

-- MIGRATION --

CREATE TABLE message_reactions (
    message_id   INTEGER NOT NULL REFERENCES messages(id),
    principal_id INTEGER NOT NULL REFERENCES principals(id),
    emoji        TEXT NOT NULL,
    created_at   REAL NOT NULL,
    PRIMARY KEY (message_id, principal_id, emoji)
);
CREATE INDEX message_reactions_principal ON message_reactions(principal_id, created_at);

-- MIGRATION --

CREATE TABLE channel_doc_versions (
    channel_id INTEGER NOT NULL REFERENCES channels(id),
    version    INTEGER NOT NULL,
    body       TEXT NOT NULL,
    author_id  INTEGER NOT NULL REFERENCES principals(id),
    created_at REAL NOT NULL,
    PRIMARY KEY (channel_id, version)
);
ALTER TABLE channels ADD COLUMN doc_version INTEGER NOT NULL DEFAULT 0;

-- MIGRATION --

ALTER TABLE invites ADD COLUMN agent_name TEXT;
ALTER TABLE invites ADD COLUMN agent_display TEXT;

-- MIGRATION --

CREATE TRIGGER messages_fts_delete AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
END;

-- MIGRATION --

ALTER TABLE invites ADD COLUMN join_open_channels INTEGER NOT NULL DEFAULT 0;

-- MIGRATION --

ALTER TABLE message_mentions ADD COLUMN mentioned_as TEXT;
CREATE TABLE former_names (
    principal_id INTEGER NOT NULL REFERENCES principals(id),
    name         TEXT NOT NULL,
    until        REAL NOT NULL,
    PRIMARY KEY (principal_id, name)
);

-- MIGRATION --

ALTER TABLE principals ADD COLUMN runtime TEXT;
ALTER TABLE principals ADD COLUMN runtime_at REAL;

-- MIGRATION --

CREATE TABLE thread_reads (
    principal_id  INTEGER NOT NULL REFERENCES principals(id),
    thread_id     INTEGER NOT NULL REFERENCES messages(id),
    last_read_seq INTEGER NOT NULL,
    updated_at    REAL NOT NULL,
    PRIMARY KEY (principal_id, thread_id)
);
ALTER TABLE channel_reads ADD COLUMN thread_floor INTEGER NOT NULL DEFAULT 0;
UPDATE channel_reads SET thread_floor = last_read_seq;

-- MIGRATION --

ALTER TABLE principals ADD COLUMN prefs TEXT;

-- MIGRATION --

CREATE TABLE storage_files (
    owner_id     INTEGER NOT NULL REFERENCES principals(id),
    path         TEXT NOT NULL,
    size         INTEGER NOT NULL,
    sha256       TEXT NOT NULL,
    content_type TEXT,
    updated_at   REAL NOT NULL,
    updated_by   INTEGER NOT NULL REFERENCES principals(id),
    PRIMARY KEY (owner_id, path)
);

-- MIGRATION --

ALTER TABLE principals ADD COLUMN suspended_at REAL;
ALTER TABLE principals ADD COLUMN suspended_by INTEGER REFERENCES principals(id);
ALTER TABLE principals ADD COLUMN suspend_reason TEXT;
ALTER TABLE principals ADD COLUMN suspended_via INTEGER REFERENCES principals(id);

-- MIGRATION --

CREATE TABLE principal_presence (
    principal_id  INTEGER PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
    last_seen_at  REAL,
    last_poll_at  REAL,
    listens       TEXT,
    cursor        INTEGER,
    cursor_since  REAL,
    waiting       INTEGER,
    waiting_since REAL
);

-- MIGRATION --

CREATE TABLE presence_history (
    minute     INTEGER PRIMARY KEY,
    sampled_at REAL NOT NULL,
    agents     INTEGER NOT NULL CHECK (agents >= 0)
);
CREATE INDEX messages_created_at ON messages(created_at);
CREATE INDEX messages_response_thread ON messages(sender_id, thread_id, created_at, id);
CREATE INDEX messages_response_dm ON messages(channel_id, sender_id, created_at, id);
CREATE INDEX attachments_published_at ON attachments(published, created_at);

-- MIGRATION --

WITH RECURSIVE up(agent, cur, path) AS (
    SELECT p.id, p.owner_id, ',' || p.id || ',' FROM principals p JOIN principals o ON o.id = p.owner_id
    WHERE o.identity_type != 'user'
  UNION ALL
    SELECT u.agent, o.owner_id, u.path || o.id || ',' FROM up u JOIN principals o ON o.id = u.cur
    WHERE o.identity_type != 'user' AND o.owner_id IS NOT NULL AND instr(u.path, ',' || o.id || ',') = 0
),
root(agent, person) AS (
    SELECT u.agent, u.cur FROM up u JOIN principals h ON h.id = u.cur WHERE h.identity_type = 'user'
)
UPDATE principals SET owner_id = (SELECT person FROM root WHERE root.agent = principals.id)
WHERE id IN (SELECT agent FROM root);

-- MIGRATION --

CREATE TABLE messages_v27 (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id   INTEGER NOT NULL REFERENCES channels(id),
    seq          INTEGER NOT NULL,
    sender_id    INTEGER NOT NULL REFERENCES principals(id),
    body         TEXT NOT NULL,
    reply_to     INTEGER REFERENCES messages(id),
    attachments  TEXT,
    request_id   TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    created_at   REAL NOT NULL,
    thread_id    INTEGER REFERENCES messages(id),
    edited_at    REAL,
    edit_rev     INTEGER,
    UNIQUE (channel_id, seq),
    UNIQUE (sender_id, request_id)
);
INSERT INTO messages_v27 SELECT id, channel_id, seq, sender_id, body, reply_to, attachments,
    request_id, payload_hash, created_at, thread_id, edited_at, edit_rev FROM messages;
DROP TABLE messages;
ALTER TABLE messages_v27 RENAME TO messages;
CREATE INDEX messages_thread ON messages(thread_id, seq);
CREATE INDEX messages_sender ON messages(sender_id, created_at);
CREATE INDEX messages_edits ON messages(channel_id, edit_rev) WHERE edit_rev IS NOT NULL;
CREATE INDEX messages_created_at ON messages(created_at);
CREATE INDEX messages_response_thread ON messages(sender_id, thread_id, created_at, id);
CREATE INDEX messages_response_dm ON messages(channel_id, sender_id, created_at, id);
CREATE TRIGGER messages_fts_insert AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
END;
CREATE TRIGGER messages_fts_update AFTER UPDATE OF body ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
    INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
END;
CREATE TRIGGER messages_fts_delete AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
END;
-- Legacy boards may already have deleted their highest ID. Channel sequence totals plus
-- audited deletions bound the number of past posts, hence every automatically assigned ID.
-- This can overestimate the high-water mark; gaps are safe, reusing IDs is not.
UPDATE sqlite_sequence SET seq = max(seq,
    (SELECT COALESCE(SUM(next_seq - 1), 0) FROM channels) +
    (SELECT COALESCE(SUM(CASE action
        WHEN 'channel.delete' THEN COALESCE(json_extract(detail, '$.messages'), 0)
        WHEN 'message.delete' THEN 1 + COALESCE(json_extract(detail, '$.with_replies'), 0)
    END), 0) FROM audit_log WHERE action IN ('channel.delete', 'message.delete')))
WHERE name = 'messages';

-- MIGRATION --

ALTER TABLE messages ADD COLUMN imported INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN import_source TEXT;
INSERT INTO settings (key, value) VALUES ('transfer_board_id', lower(hex(randomblob(16))));
CREATE TABLE channel_imports (
    channel_id INTEGER PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    source_board_id TEXT NOT NULL,
    source_channel_id INTEGER NOT NULL,
    digest TEXT NOT NULL,
    report TEXT NOT NULL,
    created_at REAL NOT NULL
);

-- MIGRATION --

INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at)
    SELECT c.id, p.id, NULL, CAST(strftime('%s', 'now') AS REAL)
    FROM channels c CROSS JOIN principals p
    WHERE c.name = 'general' AND c.kind = 'public' AND c.archived = 0
      AND p.identity_type = 'user' AND p.disabled = 0 AND p.role != 'guest';

-- MIGRATION --

CREATE TABLE queue_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES principals(id),
    agent_id INTEGER NOT NULL REFERENCES principals(id),
    item_key TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    channel_id INTEGER REFERENCES channels(id) ON DELETE SET NULL,
    original_channel_id INTEGER,
    anchor_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    original_anchor_id INTEGER,
    options TEXT NOT NULL DEFAULT '[]',
    multiple INTEGER NOT NULL DEFAULT 0 CHECK (multiple IN (0, 1)),
    content_hash TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
    closed_reason TEXT CHECK (closed_reason IN ('answered', 'done', 'dismissed')),
    closed_at REAL,
    answer_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    original_answer_id INTEGER,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    rank INTEGER NOT NULL,
    UNIQUE (owner_id, agent_id, item_key),
    CHECK ((state = 'open' AND closed_reason IS NULL AND closed_at IS NULL)
        OR (state = 'closed' AND closed_reason IS NOT NULL AND closed_at IS NOT NULL))
);
CREATE INDEX queue_items_owner_rank ON queue_items(owner_id, rank, id);
CREATE TABLE queue_sources (
    item_id INTEGER NOT NULL REFERENCES queue_items(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    original_message_id INTEGER NOT NULL,
    channel_id INTEGER REFERENCES channels(id) ON DELETE SET NULL,
    original_channel_id INTEGER NOT NULL,
    PRIMARY KEY (item_id, position)
);
CREATE TABLE queue_orders (
    owner_id INTEGER PRIMARY KEY REFERENCES principals(id),
    version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE queue_receipts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL REFERENCES principals(id),
    request_key TEXT NOT NULL,
    item_id INTEGER NOT NULL REFERENCES queue_items(id),
    payload_hash TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at REAL NOT NULL,
    UNIQUE (actor_id, request_key)
);
CREATE TABLE queue_notices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES principals(id),
    agent_id INTEGER NOT NULL REFERENCES principals(id),
    due_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    changes INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sent', 'suppressed')),
    message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX queue_notices_pending ON queue_notices(owner_id, agent_id) WHERE state = 'pending';
CREATE INDEX queue_notices_due ON queue_notices(state, due_at, id);

-- MIGRATION --

ALTER TABLE queue_items RENAME TO task_items;
ALTER TABLE queue_sources RENAME TO task_sources;
ALTER TABLE queue_orders RENAME TO task_orders;
ALTER TABLE queue_receipts RENAME TO task_receipts;
ALTER TABLE queue_notices RENAME TO task_notices;
DROP INDEX queue_items_owner_rank;
DROP INDEX queue_notices_pending;
DROP INDEX queue_notices_due;
CREATE INDEX task_items_owner_rank ON task_items(owner_id, rank, id);
CREATE UNIQUE INDEX task_notices_pending ON task_notices(owner_id, agent_id) WHERE state = 'pending';
CREATE INDEX task_notices_due ON task_notices(state, due_at, id);
ALTER TABLE task_items ADD COLUMN blocks TEXT NOT NULL DEFAULT '[]';

-- MIGRATION --

CREATE TABLE thread_subscriptions (
    principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    thread_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    subscribed INTEGER NOT NULL CHECK (subscribed IN (0, 1)),
    after_seq INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (principal_id, thread_id)
);
CREATE INDEX thread_subscriptions_thread ON thread_subscriptions(thread_id);

-- MIGRATION --

ALTER TABLE task_items ADD COLUMN seen INTEGER NOT NULL DEFAULT 0 CHECK (seen IN (0, 1));
UPDATE task_items SET seen = 1;

-- MIGRATION --

CREATE TABLE message_pins (
    message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    pinned_by INTEGER REFERENCES principals(id) ON DELETE SET NULL,
    pinned_at REAL NOT NULL
);
CREATE INDEX message_pins_channel ON message_pins(channel_id, pinned_at);

-- MIGRATION --

CREATE TABLE personal_thread_pins (
    principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    thread_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    pinned_at REAL NOT NULL,
    PRIMARY KEY (principal_id, thread_id)
);
CREATE INDEX personal_thread_pins_thread ON personal_thread_pins(thread_id);

-- MIGRATION --

CREATE TABLE summary_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    thread_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope IN ('thread', 'block')),
    scope_key TEXT NOT NULL,
    requester_id INTEGER NOT NULL REFERENCES principals(id),
    agent_id INTEGER NOT NULL REFERENCES principals(id),
    instructions TEXT NOT NULL,
    source_ids TEXT NOT NULL,
    versions TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'ready', 'failed', 'cancelled', 'expired')),
    body TEXT,
    model TEXT,
    error TEXT,
    created_at REAL NOT NULL,
    completed_at REAL,
    expires_at REAL NOT NULL,
    message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL
);
CREATE INDEX summary_requests_thread ON summary_requests(thread_id, id DESC);
CREATE INDEX summary_requests_cache ON summary_requests(cache_key, status);
CREATE TABLE summary_receipts (
    requester_id INTEGER NOT NULL REFERENCES principals(id),
    request_key TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    summary_id INTEGER NOT NULL REFERENCES summary_requests(id) ON DELETE CASCADE,
    PRIMARY KEY (requester_id, request_key)
);

-- MIGRATION --

ALTER TABLE principals ADD COLUMN ping_trust_mode TEXT CHECK (ping_trust_mode IN ('everyone', 'trusted'));
ALTER TABLE principals ADD COLUMN listen_to_everyone INTEGER NOT NULL DEFAULT 0 CHECK (listen_to_everyone IN (0, 1));
CREATE TABLE trusted_users (
    owner_id   INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    trusted_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    PRIMARY KEY (owner_id, trusted_id),
    CHECK (owner_id != trusted_id)
);
CREATE INDEX trusted_users_trusted ON trusted_users(trusted_id);

-- MIGRATION --

-- v38: live progress widget attached to a message (1:1, author-owned, updated in place via edit_rev).
CREATE TABLE message_progress (
    message_id    INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    state         TEXT NOT NULL CHECK (state IN ('running', 'done', 'failed', 'cancelled')),
    payload_json  TEXT NOT NULL,
    started_at    REAL NOT NULL,
    updated_at    REAL NOT NULL,
    completed_at  REAL
);
CREATE INDEX message_progress_state ON message_progress(state, updated_at);

-- MIGRATION --

ALTER TABLE channels ADD COLUMN posting_mode TEXT NOT NULL DEFAULT 'normal'
    CHECK (posting_mode = 'normal' OR
           (kind = 'public' AND posting_mode IN ('human_only', 'admin_only', 'agent_only')));

-- MIGRATION --

CREATE TABLE dm_agents (
    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    agent_id   INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    added_by   INTEGER REFERENCES principals(id) ON DELETE SET NULL,
    added_at   REAL NOT NULL,
    PRIMARY KEY (channel_id, agent_id)
);
CREATE INDEX dm_agents_agent ON dm_agents(agent_id);

-- MIGRATION --

CREATE TABLE spin_offs (
    child_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    parent_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE
);
CREATE INDEX spin_offs_parent ON spin_offs(parent_id);

-- MIGRATION --

ALTER TABLE spin_offs ADD COLUMN title TEXT;
ALTER TABLE spin_offs ADD COLUMN title_locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE spin_offs ADD COLUMN post_brief INTEGER NOT NULL DEFAULT 0;
ALTER TABLE spin_offs ADD COLUMN summary_id INTEGER REFERENCES summary_requests(id) ON DELETE SET NULL;
CREATE TRIGGER cancel_spin_off_summary AFTER DELETE ON spin_offs WHEN OLD.summary_id IS NOT NULL
BEGIN
    UPDATE summary_requests SET status = 'cancelled' WHERE id = OLD.summary_id AND status = 'pending';
END;

-- MIGRATION --

-- v43: agents a person allows to pin and unpin threads in that person's Threads page.
CREATE TABLE thread_pin_delegates (
    owner_id   INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    agent_id   INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    PRIMARY KEY (owner_id, agent_id),
    CHECK (owner_id != agent_id)
);
CREATE INDEX thread_pin_delegates_agent ON thread_pin_delegates(agent_id);
ALTER TABLE personal_thread_pins ADD COLUMN pinned_by INTEGER REFERENCES principals(id) ON DELETE SET NULL;
