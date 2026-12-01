-- These standalone scopes are ceilings on Bearer access, not substitutes for active membership.
ALTER TABLE tt.oauth_interaction
    DROP CONSTRAINT oauth_interaction_scope_check,
    ADD CONSTRAINT oauth_interaction_scope_check CHECK (scope IN (
        'profile','mfa:revoke','mfa:revoke profile','audit:read',
        'datasets:read','datasets:import','datasets:protect','iam:admin','iam:recovery',
        'recipients:manage','distributions:prepare','distributions:validate','copies:download'
    ));
