-- Scheduler watermark scans seek an id range over one node kind, tool-result
-- rows, and live tasks. Without these, Postgres scans the whole table (or a
-- broad index) and filters the watermark predicate, which grows with every
-- finding, tool result and task ever created. The partial predicates match the
-- queries exactly, so the indexes stay proportional to the rows they serve
-- rather than the full tables.
CREATE INDEX IF NOT EXISTS idx_expnodes_finding_id
    ON exploration_nodes(id) WHERE kind = 'finding';

CREATE INDEX IF NOT EXISTS idx_activity_tool_result_id
    ON activity(id) WHERE kind = 'tool_result' AND tool <> '';

-- Live-task id order is the task-create watermark. The partial index keeps it
-- small because deleted tasks never participate in the scan.
CREATE INDEX IF NOT EXISTS idx_tasks_alive_id
    ON tasks(id) WHERE deleted_at IS NULL;