-- 0025_sso_mfa.up.sql — SSO sign-ins and lumi factors
-- (docs/SPEC-ENTERPRISE.md §13.3, T22).
--
-- An SSO login of an account the MFA policy requires to enrol (and that
-- the IdP's trusted MFA did not cover) yields an enrolment-only session:
-- the handoff code carries that restriction to the redeemed session.
-- The provider flag trust_idp_mfa already lives in
-- identity_providers.config (0021).
ALTER TABLE device_link_codes ADD COLUMN restricted TEXT
  CHECK (restricted IS NULL OR (restricted = 'mfa_enrolment' AND kind = 'sso'));
