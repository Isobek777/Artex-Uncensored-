-- Scheduler watermark indexes. The scheduler ticks every 5s
-- (server/scheduler.go) and scans exploration_nodes, tasks and activity
-- by monotonic id watermarks. These partial indexes turn those scans into
-- index-only scans instead of sequential scans on append-only tables.
--
-- Plain CREATE INDEX runs in a transaction at startup before the HTTP server
-- listens. Very large installs can pre-build them online with
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS before upgrading.

-- NewFindingsSince / MetGoals: exploration_nodes WHERE kind IN ('finding','goal') AND id > $1
CREATE INDEX IF NOT EXISTS idx_exploration_nodes_kind_id
    ON exploration_nodes(kind, id)
    WHERE kind IN ('finding', 'goal');

-- NewTasksSince / TimedOutTasks: tasks WHERE deleted_at IS NULL [AND status='timeout'] AND id > $1
CREATE INDEX IF NOT EXISTS idx_tasks_deleted_id
    ON tasks(id)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_tasks_status_deleted_id
    ON tasks(status, id)
    WHERE deleted_at IS NULL AND status = 'timeout';

-- NewToolCallsSince: activity WHERE kind='tool_result' AND id > $1, joined by exploration_id
CREATE INDEX IF NOT EXISTS idx_activity_kind_id
    ON activity(kind, id)
    WHERE kind = 'tool_result';

-- Join anchors for the same scheduler queries (tasks<->exploration_nodes via exploration_id)
CREATE INDEX IF NOT EXISTS idx_tasks_exploration_deleted
    ON tasks(exploration_id, deleted_at);
