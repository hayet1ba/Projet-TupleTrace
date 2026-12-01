"""Report fixed diagnostic flags without reading logs, environments or HTTP bodies."""
import argparse
import json
from pathlib import Path
import socket


def listening(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            return True
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wildfly", type=Path)
    args = parser.parse_args()
    root = args.wildfly / "standalone"
    print(json.dumps({
        "wildfly": {
            "http": listening(8080), "https": listening(8443), "management": listening(9990),
            "configuration_exists": (root / "configuration/standalone.xml").is_file(),
            "deployments": {
                artifact: {marker: (root / "deployments" / f"{artifact}.{marker}").is_file()
                           for marker in ("deployed", "failed", "isdeploying")}
                for artifact in ("postgresql.jar", "tupletrace.war")
            },
        },
    }))


if __name__ == "__main__":
    main()
