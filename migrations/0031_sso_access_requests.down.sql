-- 0031_sso_access_requests.down.sql
-- Links waiting for their user go too: without the requests nothing would
-- expire them.
DELETE FROM external_identities
 WHERE confirmed_at IS NULL
   AND id IN (SELECT link_identity_id FROM sso_access_requests WHERE link_identity_id IS NOT NULL);
DROP TABLE IF EXISTS sso_access_requests;
ALTER TABLE external_identities DROP COLUMN IF EXISTS admitted_domain;
DROP TABLE IF EXISTS sso_domain_rule_groups;
DROP TABLE IF EXISTS sso_domain_rules;
ALTER TABLE identity_providers
  DROP COLUMN IF EXISTS rules_unmatched,
  DROP COLUMN IF EXISTS access_requests;
