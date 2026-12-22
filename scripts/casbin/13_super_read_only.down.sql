DELETE FROM "public"."casbin_rule"
WHERE p_type = 'g'
  AND v1 = 'role:super-read-only___';

DELETE FROM "public"."casbin_rule"
WHERE p_type = 'p'
  AND v0 = 'role:super-read-only___';
