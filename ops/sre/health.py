"""TLS and liveness probe. It emits only fixed component labels and outcomes."""
import argparse
import http.client
import json
import ssl
import sys


def probe(host, port, ca):
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    try:
        connection.connect()
        if connection.sock.version() != "TLSv1.3":
            return False
        connection.request("GET", "/api/health", headers={"Cache-Control": "no-cache"})
        response = connection.getresponse()
        payload = response.read(1025)
        return response.status == 200 and len(payload) <= 1024 and json.loads(payload) == {"status": "UP"}
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("--port", default=8443, type=int)
    parser.add_argument("--ca", help="PEM CA bundle, or use Python's default trust")
    options = parser.parse_args()
    try:
        passed = probe(options.host, options.port, options.ca)
    except OSError:
        passed = False
    print(json.dumps({"component": "wildfly", "tls": "TLSv1_3", "ok": passed}))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
