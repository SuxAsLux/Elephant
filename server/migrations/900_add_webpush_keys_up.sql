-- The keys an endpoint's messages are encrypted with (RFC 8291), sent by apps
-- that support Web Push. Empty for endpoints that take a plain ping.
-- Numbered from 900 so it can't clash with the migrations that follow 038.
ALTER TABLE push_endpoints ADD COLUMN IF NOT EXISTS p256dh TEXT NOT NULL DEFAULT '';
ALTER TABLE push_endpoints ADD COLUMN IF NOT EXISTS auth TEXT NOT NULL DEFAULT '';
