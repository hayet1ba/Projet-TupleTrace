import ssl
import unittest
from unittest.mock import patch

import health


class HealthTests(unittest.TestCase):
    @patch("health.http.client.HTTPSConnection")
    def test_checks_tls_and_bounds_response(self, connection):
        client = connection.return_value
        client.sock.version.return_value = "TLSv1.3"
        response = client.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"status":"UP"}'
        self.assertTrue(health.probe("localhost", 8443, None, ssl.TLSVersion.TLSv1_3))
        context = connection.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(ssl.CERT_REQUIRED, context.verify_mode)
        self.assertEqual(ssl.TLSVersion.TLSv1_3, context.minimum_version)
        self.assertEqual(context.minimum_version, context.maximum_version)
        response.read.assert_called_with(1025)
        response.read.return_value = b" " * 1010 + b'{"status":"UP"}'
        self.assertFalse(health.probe("localhost", 8443, None, ssl.TLSVersion.TLSv1_3))

    @patch("health.http.client.HTTPSConnection")
    def test_refuses_certificate_errors(self, connection):
        connection.return_value.connect.side_effect = ssl.SSLCertVerificationError()
        self.assertFalse(health.probe("localhost", 8443, None, ssl.TLSVersion.TLSv1_2))
