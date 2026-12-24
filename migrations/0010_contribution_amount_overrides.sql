ALTER TABLE contributions ADD COLUMN amount_override_cents INTEGER CHECK (amount_override_cents IS NULL OR amount_override_cents > 0);
