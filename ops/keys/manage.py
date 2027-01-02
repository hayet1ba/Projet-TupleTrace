"""Gestion locale des clés PASETO avec keytool et psql. Le répertoire est un volume privé persistant."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid


def child_environment(*, database):
    # Preserve runtime paths and locale, but separate the operator and keystore credentials.
    common = {"PATH", "SYSTEMROOT", "WINDIR", "USERPROFILE", "HOME", "TEMP", "TMP", "TMPDIR",
              "LANG", "LC_ALL", "LC_CTYPE", "JAVA_HOME", "LD_LIBRARY_PATH", "APPDATA", "LOCALAPPDATA"}
    if database:
        common.update({"PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGSERVICE", "PGSERVICEFILE",
                       "PGCONNECT_TIMEOUT", "PGSSLMODE", "PGSSLROOTCERT", "PGSSLCERT", "PGSSLKEY",
                       "PGSSLCRL", "PGSSLCRLDIR", "PGSSLMINPROTOCOLVERSION", "PGSSLMAXPROTOCOLVERSION",
                       "PGCHANNELBINDING", "PGTARGETSESSIONATTRS", "PGREQUIREAUTH", "PGGSSENCMODE",
                       "PGREQUIRESSL", "PGSSLSNI", "PGSSLNEGOTIATION", "PGSSLCOMPRESSION", "PGSSLCERTMODE",
                       "PGGSSLIB", "PGKRBSRVNAME", "PGCLIENTENCODING", "PGSYSCONFDIR"})
    env = {name: value for name, value in os.environ.items() if name.upper() in common}
    credential = os.environ["TT_MIGRATION_PASSWORD" if database else "TT_KEYSTORE_PASSWORD"]
    if not credential.strip():
        raise ValueError("Missing operator credential")
    env["PGPASSWORD" if database else "TT_KEYSTORE_PASSWORD"] = credential
    return env


def database_call(operation, sql, **arguments):
    options = [f"--set={name}={value}" for name, value in arguments.items()]
    env = child_environment(database=True)
    correlation = str(uuid.uuid4())
    env["PGAPPNAME"] = "tupletrace-keys-" + correlation

    def record(outcome):
        print(json.dumps({"time": datetime.now(timezone.utc).isoformat(), "operation": operation,
                          "kid": str(arguments["kid"]), "correlation": correlation, "outcome": outcome}),
              file=sys.stderr, flush=True)

    record("requested")
    try:
        subprocess.run(["psql", "-X", "-w", "-U", "tt_migrator", "-v", "ON_ERROR_STOP=1", *options],
                       input=sql, text=True, check=True, stdout=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.CalledProcessError):
        record("unconfirmed")
        raise
    record("confirmed")


def rotate(expected):
    directory = Path(os.environ["TT_KEY_DIR"])
    if not directory.is_absolute() or not directory.is_dir():
        raise ValueError("TT_KEY_DIR doit désigner un volume privé existant avec un chemin absolu")
    if os.name == "posix" and directory.stat().st_mode & 0o077:
        raise ValueError("Accès au répertoire de clés trop large (mode attendu 0700)")
    os.umask(0o077)
    kid = uuid.uuid4()
    alias = f"paseto-{kid}"
    path = directory / f"{alias}.p12"
    if path.exists() or path.is_symlink():
        raise FileExistsError(path)
    common = ["-storetype", "PKCS12", "-keystore", str(path), "-alias", alias,
              "-storepass:env", "TT_KEYSTORE_PASSWORD"]
    env = child_environment(database=False)
    subprocess.run(["keytool", "-genkeypair", "-keyalg", "Ed25519", "-sigalg", "Ed25519",
                    "-dname", f"CN={alias}", "-validity", "3650", *common], check=True, env=env)
    subprocess.run(["keytool", "-list", *common], check=True, env=env, stdout=subprocess.DEVNULL)
    with path.open("rb+") as store:
        os.fsync(store.fileno())
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    # Un commit incertain peut avoir réussi. Garder le magasin pour permettre la reprise.
    database_call("rotate", "SELECT tt.rotate_access_key(NULLIF(:'expected','')::uuid, :'kid'::uuid);",
                  expected=expected or "", kid=kid)
    print(kid)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    activate = commands.add_parser("rotate")
    activate.add_argument("--expected", type=uuid.UUID, help="kid actif observé (omettre si aucun)")
    commands.add_parser("revoke").add_argument("kid", type=uuid.UUID)
    args = parser.parse_args()
    if args.operation == "rotate":
        rotate(args.expected)
    else:
        database_call("revoke", "SELECT tt.revoke_access_key(:'kid'::uuid);", kid=args.kid)
