INSERT INTO "public"."casbin_rule" ("p_type", "v0", "v1", "v2", "v3", "v4", "v5")
SELECT policy.p_type, policy.v0, policy.v1, policy.v2, policy.v3, policy.v4, policy.v5
FROM (
    VALUES
        ('p', 'role:super-read-only___', '*/*', 'get', '*/*/*', 'allow', ''),
        ('p', 'role:super-read-only___', 'helm-app', 'get', '*', 'allow', ''),
        ('p', 'role:super-read-only___', 'argo-app', 'get', '*', 'allow', ''),
        ('p', 'role:super-read-only___', 'flux-app', 'get', '*', 'allow', ''),
        ('p', 'role:super-read-only___', 'global-environment', 'get', '*', 'allow', ''),
        ('p', 'role:super-read-only___', 'team', 'get', '*', 'allow', '')
) AS policy(p_type, v0, v1, v2, v3, v4, v5)
WHERE NOT EXISTS (
    SELECT 1
    FROM "public"."casbin_rule" existing
    WHERE existing.p_type = policy.p_type
      AND existing.v0 = policy.v0
      AND existing.v1 = policy.v1
      AND existing.v2 = policy.v2
      AND existing.v3 = policy.v3
      AND existing.v4 = policy.v4
      AND existing.v5 = policy.v5
);
