CREATE TABLE IF NOT EXISTS revisions (
  user_id TEXT NOT NULL,
  rev INTEGER NOT NULL CHECK (rev > 0),
  saved_at TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('save','restore','import')),
  body TEXT NOT NULL,
  PRIMARY KEY (user_id, rev)
);
