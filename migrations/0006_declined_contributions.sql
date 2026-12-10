ALTER TABLE contributions ADD COLUMN declined INTEGER NOT NULL DEFAULT 0 CHECK (declined IN (0, 1));

UPDATE contributions
SET declined = 1, removed = 0
WHERE removed = 1 AND verified = 0;

