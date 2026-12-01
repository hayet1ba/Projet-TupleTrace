"""TLS and liveness probe. It emits only fixed component labels and outcomes."""
import argparse
import http.client
import json
import ssl
import sys


def probe(host, port, ca, version):
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = context.maximum_version = version
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    try:
        connection.connect()
        if connection.sock.version() != version.name.replace("TLSv1_", "TLSv1."):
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
    ok = True
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        try:
            passed = probe(options.host, options.port, options.ca, version)
        except OSError:
            passed = False
        print(json.dumps({"component": "wildfly", "tls": version.name, "ok": passed}))
        ok &= passed
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
