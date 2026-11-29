ALTER TABLE check_backlog ADD COLUMN work_order_json TEXT NOT NULL DEFAULT '';
ALTER TABLE check_backlog ADD COLUMN compatibility_json TEXT NOT NULL DEFAULT '';
ALTER TABLE check_backlog ADD COLUMN reserved_run TEXT NOT NULL DEFAULT '';
ALTER TABLE check_backlog ADD COLUMN accepted_job TEXT NOT NULL DEFAULT '';
ALTER TABLE check_backlog ADD COLUMN blocked_reason TEXT NOT NULL DEFAULT '';
