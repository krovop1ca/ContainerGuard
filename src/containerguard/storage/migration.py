"""Add audit metadata without rewriting existing decisions."""
MIGRATE_2 = """
ALTER TABLE checks ADD COLUMN subject INTEGER;
ALTER TABLE checks ADD COLUMN scope TEXT NOT NULL DEFAULT 'cg10';
ALTER TABLE engine_results ADD COLUMN evidence TEXT NOT NULL DEFAULT 'authz';
CREATE INDEX checks_period ON checks(source,op,ts);
CREATE INDEX checks_owner ON checks(subject,ts);
CREATE INDEX hits ON rule_results(code,violated);
CREATE TABLE policy_versions (
    version TEXT PRIMARY KEY, mode TEXT NOT NULL, uids TEXT, ts INTEGER NOT NULL
);
INSERT INTO policy_versions(version,mode,uids,ts)
SELECT version, mode, NULL, MIN(ts) FROM checks GROUP BY version,mode;
CREATE TABLE admin_events (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, uid INTEGER NOT NULL,
    operation TEXT NOT NULL, previous TEXT, proposed TEXT, before_mode TEXT,
    after_mode TEXT, outcome TEXT NOT NULL
);
CREATE TABLE runtime_events (
    source TEXT NOT NULL, scope TEXT NOT NULL, object_id TEXT NOT NULL,
    ts INTEGER NOT NULL, action TEXT NOT NULL, exit_code INTEGER,
    PRIMARY KEY (source,scope,object_id,ts,action)
);
CREATE INDEX events_period ON runtime_events(source,ts);
CREATE TABLE explanations (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, uid INTEGER NOT NULL,
    check_id TEXT REFERENCES checks(id), source TEXT NOT NULL, outcome TEXT NOT NULL
);
CREATE TABLE gaps (
    check_id TEXT, code TEXT, reason TEXT NOT NULL,
    PRIMARY KEY (check_id,code),
    FOREIGN KEY (check_id, code) REFERENCES rule_results(check_id,code)
);
PRAGMA user_version=2;
"""

VERIFIED_EXPLANATION_ANSWERS = """
CREATE TABLE IF NOT EXISTS verified_explanation_answers (
    explanation_id INTEGER PRIMARY KEY REFERENCES explanations(id),
    verified_at INTEGER NOT NULL,
    retention TEXT CHECK(retention IN ('temporary', 'persistent')),
    selected TEXT NOT NULL,
    model_text TEXT,
    model_command TEXT,
    command_review TEXT
)
"""
