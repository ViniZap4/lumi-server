-- 0029_webhooks.down.sql — reverses 0029_webhooks.up.sql.
ALTER TABLE organizations DROP COLUMN IF EXISTS webhook_destinations;
DROP TABLE IF EXISTS webhook_deliveries;
DROP TABLE IF EXISTS webhook_subscriptions;
DROP TABLE IF EXISTS book_events;
ALTER TABLE vaults DROP COLUMN IF EXISTS events_log,
                   DROP COLUMN IF EXISTS events_enabled;
ALTER TABLE vault_heads DROP COLUMN IF EXISTS event_floor,
                        DROP COLUMN IF EXISTS event_seq;
