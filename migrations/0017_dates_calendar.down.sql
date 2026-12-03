-- 0017_dates_calendar.down.sql
DROP TABLE IF EXISTS calendar_tokens;
ALTER TABLE vaults DROP COLUMN IF EXISTS book_settings;
