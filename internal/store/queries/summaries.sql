-- What the console's lists show beside each resource, one query a page. A
-- time that is not known is the epoch.

-- A person's direct groups, by name, and their latest sign-in still kept.
-- name: UserSummaries :many
SELECT u.id,
       ARRAY(SELECT g.id FROM group_members gm JOIN groups g ON g.id = gm.group_id
             WHERE gm.user_id = u.id ORDER BY g.name)::uuid[] AS group_ids,
       ARRAY(SELECT g.name::text FROM group_members gm JOIN groups g ON g.id = gm.group_id
             WHERE gm.user_id = u.id ORDER BY g.name)::text[] AS group_names,
       coalesce(s.auth_time, 'epoch')::timestamptz AS last_sign_in
FROM users u
LEFT JOIN (SELECT DISTINCT ON (user_id) user_id, auth_time FROM sessions
           WHERE user_id = ANY(@ids::uuid[]) ORDER BY user_id, auth_time DESC) s ON s.user_id = u.id
WHERE u.id = ANY(@ids::uuid[]);

-- A group's direct members, and what names it.
-- name: GroupSummaries :many
SELECT g.id,
       (SELECT count(*) FROM group_members gm WHERE gm.group_id = g.id) AS members,
       (SELECT count(DISTINCT r.policy_id) FROM access_policy_rule_subjects rs
        JOIN access_policy_rules r ON r.id = rs.rule_id WHERE rs.group_id = g.id) AS policies,
       (SELECT count(*) FROM link_groups lg WHERE lg.group_id = g.id) AS links,
       ARRAY(SELECT rb.role FROM role_bindings rb WHERE rb.group_id = g.id ORDER BY rb.role)::text[] AS roles
FROM groups g WHERE g.id = ANY(@ids::uuid[]);

-- name: AccessPolicySummaries :many
SELECT p.id, (SELECT count(*) FROM applications a WHERE a.access_policy_id = p.id) AS applications
FROM access_policies p WHERE p.id = ANY(@ids::uuid[]);

-- A service account's own roles, its keys that still work, and when one was last used.
-- name: ServiceAccountSummaries :many
SELECT sa.id,
       ARRAY(SELECT rb.role FROM role_bindings rb WHERE rb.service_account_id = sa.id ORDER BY rb.role)::text[] AS roles,
       (SELECT count(*) FROM client_keys k WHERE k.service_account_id = sa.id AND (k.expiry IS NULL OR k.expiry > now())) AS keys,
       coalesce(used.last_used, 'epoch')::timestamptz AS last_use
FROM service_accounts sa
LEFT JOIN (SELECT DISTINCT ON (service_account_id) service_account_id, last_used FROM client_keys
           WHERE service_account_id = ANY(@ids::uuid[]) AND last_used IS NOT NULL
           ORDER BY service_account_id, last_used DESC) used ON used.service_account_id = sa.id
WHERE sa.id = ANY(@ids::uuid[]);

-- The console's own application and policy are not counted.
-- name: Overview :one
SELECT (SELECT count(*) FROM users WHERE status = 'active') AS people_active,
       (SELECT count(*) FROM users WHERE status = 'invited') AS people_invited,
       (SELECT count(*) FROM users WHERE status = 'disabled') AS people_disabled,
       (SELECT count(*) FROM groups) AS groups,
       (SELECT count(*) FROM applications a WHERE a.id <> @console_id) AS applications,
       (SELECT count(*) FROM links) AS links,
       (SELECT count(*) FROM service_accounts) AS service_accounts;

-- What signs with what: every application by algorithm, and the people's
-- passkeys, for the post-quantum posture. @post_quantum are the passkey
-- algorithms that are.
-- name: SigningApplications :many
SELECT id, coalesce(nullif(display_name, ''), name)::text AS name, signing_algorithm FROM applications
WHERE NOT disabled ORDER BY lower(coalesce(nullif(display_name, ''), name)), id;

-- name: PasskeyAlgorithms :one
SELECT count(*) FILTER (WHERE p.algorithm = ANY(@post_quantum::int[])) AS post_quantum,
       count(*) FILTER (WHERE NOT p.algorithm = ANY(@post_quantum::int[])) AS classical
FROM passkeys p JOIN credentials c ON c.id = p.credential_id JOIN users u ON u.id = c.user_id
WHERE u.status = 'active';

-- name: ClassicalOnlyPeople :many
SELECT u.id, coalesce(nullif(u.display_name, ''), u.username)::text AS name
FROM users u JOIN credentials c ON c.user_id = u.id JOIN passkeys p ON p.credential_id = c.id
WHERE u.status = 'active'
GROUP BY u.id
HAVING NOT bool_or(p.algorithm = ANY(@post_quantum::int[]))
ORDER BY lower(coalesce(nullif(u.display_name, ''), u.username)), u.id LIMIT 200;

-- Who still authenticates with a classical public key.
-- name: ClassicalClientKeys :many
SELECT DISTINCT coalesce(k.application_id, k.service_account_id)::uuid AS owner_id,
       (k.application_id IS NOT NULL)::boolean AS is_application,
       coalesce(nullif(a.display_name, ''), a.name, s.name)::text AS owner_name,
       k.algorithm::text AS key_algorithm
FROM client_keys k
LEFT JOIN applications a ON a.id = k.application_id
LEFT JOIN service_accounts s ON s.id = k.service_account_id
WHERE k.kind = 'public_key' AND k.algorithm <> @post_quantum::text AND (k.expiry IS NULL OR k.expiry > @now::timestamptz)
ORDER BY owner_name, key_algorithm;
