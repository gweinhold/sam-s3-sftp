import base64
import sys
import types
import unittest
from unittest.mock import MagicMock


def _install_fake_deps():
    """Provide lightweight stubs for paramiko and boto3 when not installed locally."""
    if "paramiko" not in sys.modules:
        paramiko_mod = types.ModuleType("paramiko")

        class SSHException(Exception):
            pass

        paramiko_mod.SSHException = SSHException
        paramiko_mod.RSAKey = MagicMock()
        paramiko_mod.Transport = MagicMock()
        paramiko_mod.SFTPClient = MagicMock()
        sys.modules["paramiko"] = paramiko_mod

    if "boto3" not in sys.modules:
        boto3_mod = types.ModuleType("boto3")
        boto3_mod.client = MagicMock()
        boto3_mod.resource = MagicMock()
        sys.modules["boto3"] = boto3_mod

    if "botocore" not in sys.modules:
        botocore_mod = types.ModuleType("botocore")
        exc_mod = types.ModuleType("botocore.exceptions")

        class ClientError(Exception):
            pass

        exc_mod.ClientError = ClientError
        botocore_mod.exceptions = exc_mod
        sys.modules["botocore"] = botocore_mod
        sys.modules["botocore.exceptions"] = exc_mod


_install_fake_deps()

import paramiko  # noqa: E402
from src import app  # noqa: E402


VALID_KEY_B64 = base64.b64encode(b"expected-host-public-key-bytes").decode("ascii")
OTHER_KEY_B64 = base64.b64encode(b"attacker-host-public-key-bytes").decode("ascii")


class FakeRemoteKey:
    def __init__(self, key_type, key_b64):
        self._key_type = key_type
        self._key_b64 = key_b64

    def get_name(self):
        return self._key_type

    def get_base64(self):
        return self._key_b64


class TestHostKeyVerification(unittest.TestCase):
    def setUp(self):
        self.mock_transport = MagicMock()
        self.mock_sftp = MagicMock()
        self.orig_transport = app.paramiko.Transport
        self.orig_sftp_client = app.paramiko.SFTPClient
        self.orig_rsa_key = app.paramiko.RSAKey

        app.paramiko.Transport = MagicMock(return_value=self.mock_transport)
        app.paramiko.SFTPClient = MagicMock()
        app.paramiko.SFTPClient.from_transport.return_value = self.mock_sftp
        app.paramiko.RSAKey = MagicMock()
        app.paramiko.RSAKey.from_private_key.return_value = MagicMock()

    def tearDown(self):
        app.paramiko.Transport = self.orig_transport
        app.paramiko.SFTPClient = self.orig_sftp_client
        app.paramiko.RSAKey = self.orig_rsa_key

    def test_rejects_missing_host_key_without_connecting(self):
        with self.assertRaises(ValueError):
            app.copy_file_stream(
                "FAKE-PRIVATE-KEY",
                "ec2-user",
                "sftp.example.com",
                b"payload",
                "/remote/file.txt",
                expected_host_key=None,
            )

        app.paramiko.Transport.assert_not_called()

    def test_rejects_malformed_host_key_without_connecting(self):
        with self.assertRaises(ValueError):
            app.copy_file_stream(
                "FAKE-PRIVATE-KEY",
                "ec2-user",
                "sftp.example.com",
                b"payload",
                "/remote/file.txt",
                expected_host_key="not-a-valid-host-key",
            )

        app.paramiko.Transport.assert_not_called()

    def test_rejects_mismatched_host_key_before_authentication(self):
        self.mock_transport.get_remote_server_key.return_value = FakeRemoteKey(
            "ssh-ed25519", OTHER_KEY_B64
        )

        with self.assertRaises(paramiko.SSHException):
            app.copy_file_stream(
                "FAKE-PRIVATE-KEY",
                "ec2-user",
                "sftp.example.com",
                b"payload",
                "/remote/file.txt",
                expected_host_key=f"ssh-ed25519 {VALID_KEY_B64}",
            )

        self.mock_transport.start_client.assert_called_once()
        self.mock_transport.auth_publickey.assert_not_called()
        self.mock_sftp.putfo.assert_not_called()
        self.mock_transport.close.assert_called_once()

    def test_rejects_mismatched_key_type_before_authentication(self):
        self.mock_transport.get_remote_server_key.return_value = FakeRemoteKey(
            "ssh-rsa", VALID_KEY_B64
        )

        with self.assertRaises(paramiko.SSHException):
            app.copy_file_stream(
                "FAKE-PRIVATE-KEY",
                "ec2-user",
                "sftp.example.com",
                b"payload",
                "/remote/file.txt",
                expected_host_key=f"ssh-ed25519 {VALID_KEY_B64}",
            )

        self.mock_transport.auth_publickey.assert_not_called()
        self.mock_transport.close.assert_called_once()

    def test_accepts_matching_key_type_and_base64_and_uploads(self):
        self.mock_transport.get_remote_server_key.return_value = FakeRemoteKey(
            "ssh-ed25519", VALID_KEY_B64
        )

        app.copy_file_stream(
            "FAKE-PRIVATE-KEY",
            "ec2-user",
            "sftp.example.com",
            b"payload",
            "/remote/file.txt",
            expected_host_key=f"ssh-ed25519 {VALID_KEY_B64}",
        )

        app.paramiko.Transport.assert_called_once_with(("sftp.example.com", 22))
        self.mock_transport.start_client.assert_called_once()
        self.mock_transport.auth_publickey.assert_called_once()
        self.mock_sftp.putfo.assert_called_once()
        self.mock_sftp.close.assert_called_once()
        self.mock_transport.close.assert_called_once()

    def test_accepts_known_hosts_line_with_hostname_and_comment(self):
        self.mock_transport.get_remote_server_key.return_value = FakeRemoteKey(
            "ssh-ed25519", VALID_KEY_B64
        )

        app.copy_file_stream(
            "FAKE-PRIVATE-KEY",
            "ec2-user",
            "sftp.example.com",
            b"payload",
            "/remote/file.txt",
            expected_host_key=f"sftp.example.com ssh-ed25519 {VALID_KEY_B64} prod-sftp",
        )

        self.mock_transport.auth_publickey.assert_called_once()
        self.mock_sftp.putfo.assert_called_once()

    def test_closes_sftp_and_transport_when_upload_fails(self):
        self.mock_transport.get_remote_server_key.return_value = FakeRemoteKey(
            "ssh-ed25519", VALID_KEY_B64
        )
        self.mock_sftp.putfo.side_effect = OSError("network drop")

        with self.assertRaises(OSError):
            app.copy_file_stream(
                "FAKE-PRIVATE-KEY",
                "ec2-user",
                "sftp.example.com",
                b"payload",
                "/remote/file.txt",
                expected_host_key=f"ssh-ed25519 {VALID_KEY_B64}",
            )

        self.mock_sftp.close.assert_called_once()
        self.mock_transport.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
