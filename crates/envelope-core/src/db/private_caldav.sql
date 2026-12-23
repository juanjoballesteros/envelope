CREATE TABLE IF NOT EXISTS private_caldav (
    id              TEXT PRIMARY KEY,
    url             TEXT NOT NULL,
    username        TEXT NOT NULL COLLATE NOCASE,
    organizer_email TEXT,
    smtp            TEXT,
    UNIQUE (url, username)
);

CREATE TABLE IF NOT EXISTS private_caldav_invites (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    calendar_id INTEGER NOT NULL REFERENCES calendars(id) ON DELETE CASCADE,
    uid         TEXT NOT NULL,
    mime        BLOB NOT NULL,
    sender      TEXT NOT NULL,
    recipients  TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'pending',
    error       TEXT,
    created_at  INTEGER NOT NULL DEFAULT 0
);
