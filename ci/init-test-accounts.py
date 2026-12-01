"""Provisionne les deux identités BASIC du serveur WildFly jetable, avant son démarrage."""
import base64
import secrets
import subprocess
import hashlib
import os
from pathlib import Path
import sys


def provision(directory):
    users = directory / "application-users.properties"
    roles = directory / "application-roles.properties"
    if "#$REALM_NAME=ApplicationRealm$" not in users.read_text(encoding="utf-8") or not roles.is_file():
        raise SystemExit("Configuration ApplicationRealm inattendue")

    verifiers = []
    memberships = []
    for role in ("AUDITEUR", "DESTINATAIRE"):
        user = "ci-" + role.lower()
        password = os.environ["TT_TEST_" + role]
        if not password:
            raise SystemExit("Mot de passe de test manquant")
        # Format HEX(MD5(user:realm:password)) du properties-realm livré avec WildFly 42.
        digest = hashlib.md5(f"{user}:ApplicationRealm:{password}".encode()).hexdigest()
        verifiers.append(f"{user}={digest}")
        memberships.append(f"{user}={role}")

    users.chmod(0o600)
    for path, entries in ((users, verifiers), (roles, memberships)):
        with path.open("a", encoding="ascii") as output:
            output.write("\n" + "\n".join(entries) + "\n")


if __name__ == "__main__":
    if sys.argv[1] == "--oauth-owner":
        # Ephemeral IAM credentials are supplied only to the disposable HTTPS test process.
        env = dict(os.environ, TT_OWNER_PASSWORD=secrets.token_urlsafe(32),
                   TT_OWNER_SEED=base64.b64encode(secrets.token_bytes(20)).decode("ascii"))
        subprocess.run(["java", "-cp", sys.argv[2], "tn.supcom.tupletrace.db.OAuthHttpsChecks",
                        sys.argv[3]], env=env, check=True)
    else:
        provision(Path(sys.argv[1]))
