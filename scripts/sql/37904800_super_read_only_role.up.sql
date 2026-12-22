INSERT INTO "public"."roles" ("role", "entity", "team", "entity_name", "environment", "action", "access_type", "cluster", "namespace", "group", "kind", "resource", "created_on", "created_by", "updated_on", "updated_by")
SELECT 'role:super-read-only___', NULL, NULL, NULL, NULL, 'super-read-only', NULL, NULL, NULL, NULL, NULL, NULL, NOW(), 1, NOW(), 1
WHERE NOT EXISTS (
    SELECT 1 FROM "public"."roles" WHERE "role" = 'role:super-read-only___'
);
