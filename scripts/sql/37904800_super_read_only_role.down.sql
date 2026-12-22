DELETE FROM "public"."user_roles"
WHERE "role_id" IN (
    SELECT "id" FROM "public"."roles" WHERE "role" = 'role:super-read-only___'
);

DELETE FROM "public"."roles"
WHERE "role" = 'role:super-read-only___';
