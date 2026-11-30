#!/usr/bin/env bash
# Run from the checkout root on a dedicated GitHub-hosted Ubuntu runner.
# Historical contract: Flyway 11.20.3 -> 13.13.0, migrations V1-V8.
set -Eeuo pipefail
set +x
umask 077
fail() { printf 'Flyway upgrade: %s\n' "$1" >&2; exit 1; }
stage=preflight
trap 'printf "Flyway upgrade: %s failed at line %s (exit %s)\n" "$stage" "$LINENO" "$?" >&2' ERR
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || fail 'GitHub-hosted runner required'
test "$(docker context inspect default --format '{{.Endpoints.docker.Host}}')" = unix:///var/run/docker.sock
project="tt-upgrade-$(openssl rand -hex 12)"
compose=(docker --context default compose -p "$project" -f ops/postgres/compose.yaml)
export TT_DATABASE=tupletrace_test TT_DB_PORT=0
POSTGRES_PASSWORD=$(openssl rand -hex 32)
TT_MIGRATION_PASSWORD=$(openssl rand -hex 32)
TT_APP_PASSWORD=$(openssl rand -hex 32)
for value in "$POSTGRES_PASSWORD" "$TT_MIGRATION_PASSWORD" "$TT_APP_PASSWORD"; do
    printf '::add-mask::%s\n' "$value"
done
unset value
export POSTGRES_PASSWORD TT_MIGRATION_PASSWORD TT_APP_PASSWORD
docker_local=(docker --context default)
label="label=com.docker.compose.project=$project"
for resource in container volume network; do
    if [[ $resource == container ]]; then
        existing=$("${docker_local[@]}" container ls -aq --filter "$label")
    else
        existing=$("${docker_local[@]}" "$resource" ls -q --filter "$label")
    fi
    test -z "$existing"
done
# Only this new random project's container, network and named volume.
tmp=$(mktemp -d "${RUNNER_TEMP:?}/tt-upgrade.XXXXXXXX")
cleanup() {
    local status=$?
    trap - EXIT ERR
    if ! "${compose[@]}" down --volumes; then
        printf 'Failed to clean up Compose project %s\n' "$project" >&2
        status=1
    fi
    if ! rm -rf -- "${tmp:?}"; then
        printf 'Failed to clean up private fixture directory\n' >&2
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Extract the tracked blobs verbatim (also works in a shallow checkout).
# The manifest pins the exact historical files reviewed at e9913d8.
historical="$tmp/historical"
mkdir "$historical"
while read -r expected name; do
    git show "HEAD:db/migration/$name" > "$historical/$name"
    actual=$(git hash-object "$historical/$name")
    [[ $actual == "$expected" ]] || fail "Changed historical migration: $name"
done <<'HISTORICAL'
a4f8adbc1849391264353a963ddd8d30ce38dca5 V1__organizations_users_roles.sql
efb3d906317da1c6dce70e839cf3a69862298907 V2__signing_key_versions.sql
b16e7b958708c38063e2a9a56744bfb12817fdfe V3__audit_chain.sql
2533d78dd8c7519e35f2930ce91f9e204cd61c03 V4__paseto_access_keys.sql
2ce35668c195223a8a7239e287fa358a7a9173cb V5__password_credentials.sql
a9056c4b6019b2ed9edafa5bcf05eb4ec76556fc V6__revoked_access_tokens.sql
77f867379937ab74d7eb2cd03416a33219ef44c9 V7__totp.sql
f485fc17c1ff139ea759b459e901e6c2c9ddc7ac V8__historical_audit_membership.sql
HISTORICAL
stage=postgres-startup
"${compose[@]}" up -d --wait --wait-timeout 120
binding=$("${compose[@]}" port db 5432)
[[ $binding =~ ^127\.0\.0\.1:([1-9][0-9]*)$ ]] || fail 'Expected an assigned IPv4 loopback port'
export TT_JDBC_URL="jdbc:postgresql://127.0.0.1:${BASH_REMATCH[1]}/$TT_DATABASE"
sql() {
    "${compose[@]}" exec -T db sh -ec '
        case "$1" in
            tt_migrator) PGPASSWORD=$TT_MIGRATION_PASSWORD ;;
            tt_app) PGPASSWORD=$TT_APP_PASSWORD ;;
            *) exit 2 ;;
        esac
        export PGPASSWORD
        exec psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$1" -d tupletrace_test
    ' sh "${1:-tt_migrator}"
}
actual=$(sql <<<"SELECT current_database(),current_user,current_setting('server_version_num')")
[[ $actual == 'tupletrace_test|tt_migrator|170012' ]] || fail 'Unexpected database, role or PostgreSQL version'
actual=$(sql <<<"SELECT count(*) FROM pg_tables WHERE schemaname='tt'")
[[ $actual == 0 ]] || fail 'Unexpected initial schema contents'

fw() {
    local version=$1 goal=$2
    local -a overrides=()
    if [[ $version == 11.20.3 ]]; then overrides+=("-Dflyway.version=$version"); fi
    sh ./mvnw -B -ntp -pl db "${overrides[@]}" "-Dflyway.locations=filesystem:$historical" "org.flywaydb:flyway-maven-plugin:$version:$goal"
}
# Check the actual plugin dependency resolution for each invocation mode.
for version in 11.20.3 13.13.0; do
    overrides=()
    if [[ $version == 11.20.3 ]]; then overrides+=("-Dflyway.version=$version"); fi
    sh ./mvnw -B -ntp -pl db "${overrides[@]}" dependency:resolve-plugins \
        -DincludeArtifactIds=flyway-maven-plugin "-DoutputFile=$tmp/$version.txt"
    for artifact in flyway-maven-plugin flyway-core flyway-database-postgresql; do
        grep -Eq "org.flywaydb:$artifact:jar:${version//./\\.}[[:space:]]*$" "$tmp/$version.txt"
    done
    grep -Eq 'org.postgresql:postgresql:jar:42\.7\.15[[:space:]]*$' "$tmp/$version.txt"
done
stage=historical-migration
fw 11.20.3 migrate
actual=$(sql <<<"SELECT count(*),bool_and(success AND checksum IS NOT NULL),string_agg(version,',' ORDER BY installed_rank) FROM tt.flyway_schema_history")
[[ $actual == '8|t|1,2,3,4,5,6,7,8' ]] || fail 'Unexpected V1-V8 history'
stage=historical-fixture
sql <<'SQL'
BEGIN;
INSERT INTO tt.organization(name,status) VALUES ('CI upgrade','ACTIVE') RETURNING id AS org \gset
INSERT INTO tt.app_user(organization_id,email,status) VALUES (:'org','upgrade@example.invalid','ACTIVE') RETURNING id AS actor \gset
INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (:'org', :'actor','AUDITEUR');
INSERT INTO tt.password_credential(user_id,salt,verifier) VALUES
(:'actor',decode('101112131415161718191a1b1c1d1e1f','hex'),decode('79d3c37210e0b7cee2cd4f4e9f86c1eebe76a7aac3b07547578cd588fa4667b5','hex'));
COMMIT;
SQL
append_sql="SELECT tt.append_audit_event(organization_id,id,'ACCESS_DENIED',gen_random_uuid(),NULL) FROM tt.app_user WHERE email='upgrade@example.invalid';"
sql tt_app <<<"$append_sql"
sql tt_app <<<"$append_sql"
# C collation and fixed PostgreSQL session formatting, one JSON record per row.
# Output includes every history field. cmp is byte-for-byte; no secrets printed.
snapshot() {
    sql <<'SQL'
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL DateStyle='ISO, YMD';
SELECT format('SELECT %L; SELECT to_jsonb(t)::text FROM tt.%I t ORDER BY to_jsonb(t)::text COLLATE "C"',tablename,tablename)
FROM pg_tables WHERE schemaname='tt' ORDER BY tablename COLLATE "C"
\gexec
COMMIT;
SQL
}
stage=candidate-validation
snapshot > "$tmp/before"
fw 13.13.0 validate
fw 13.13.0 migrate | tee "$tmp/migrate.log"
grep -Fq 'No migration necessary' "$tmp/migrate.log"
fw 13.13.0 validate
snapshot > "$tmp/after"
cmp -s "$tmp/before" "$tmp/after" || fail 'History or table contents changed during migration'
stage=iam-and-audit
actual=$(sql tt_app <<<"SELECT count(*) FROM tt.role_assignment r JOIN tt.app_user u ON (u.id,u.organization_id)=(r.user_id,r.organization_id) WHERE u.email='upgrade@example.invalid' AND r.role_name='AUDITEUR'")
[[ $actual == 1 ]] || fail 'Unexpected role assignment'
actual=$(sql tt_app <<<"SELECT has_table_privilege(current_user,'tt.password_credential','SELECT') OR has_table_privilege(current_user,'tt.audit_event','INSERT,UPDATE,DELETE,TRUNCATE')")
[[ $actual == f ]] || fail 'Unexpected application privileges'
actual=$(sql <<<"SELECT count(*) FROM tt.audit_event a JOIN tt.audit_event b ON b.previous_hash=a.event_hash WHERE a.sequence_no<b.sequence_no AND a.actor_id=b.actor_id AND a.organization_id=b.organization_id")
[[ $actual == 1 ]] || fail 'Unexpected audit chain'
# tt_app cannot read the journal. Its append privileges were exercised above.
# The fixture owner can inspect the uncommitted row on the writing connection.
stage=rollback
actual=$(sql <<'SQL'
BEGIN;
SELECT gen_random_uuid() AS correlation \gset
SELECT tt.append_audit_event(organization_id,id,'ACCESS_DENIED',:'correlation',NULL)
FROM tt.app_user WHERE email='upgrade@example.invalid' \g /dev/null
SELECT count(*),count(*) FILTER (WHERE correlation_id=:'correlation') FROM tt.audit_event;
ROLLBACK;
SQL
)
[[ $actual == '3|1' ]] || fail 'Third event missing inside rollback transaction'
snapshot > "$tmp/rolled-back"
cmp -s "$tmp/before" "$tmp/rolled-back" || fail 'Rollback did not restore the original two events and fixture'
echo 'Flyway upgrade verified: V1-V8, zero reapplications, identical history and data, IAM and audit checks passed.'
