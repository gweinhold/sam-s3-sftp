import os
import io
import sys
import json
import hmac
import binascii
import paramiko
import boto3
import base64
from botocore.exceptions import ClientError

region_name = os.getenv('AWS_REGION')
s3_bucket = os.getenv('S3_BUCKET_NAME')
s3_file_name = os.getenv('S3_FILE_NAME')
ssm_secret_name = os.getenv('SSM_SECRET_NAME')
target_hostname = os.getenv('TARGET_HOST_NAME')
target_username = os.getenv('TARGET_USER_NAME')
target_path = os.getenv('TARGET_PATH')
target_host_key = os.getenv('TARGET_HOST_KEY')

ALLOWED_KEY_TYPE_PREFIXES = ('ssh-', 'ecdsa-', 'sk-')

# Paramiko client configuration
UseGSSAPI = True  # enable GSS-API / SSPI authentication
DoGSSAPIKeyExchange = True
Port = 22

def get_private_key():
    client = boto3.client('secretsmanager', region_name=region_name)

    try:
        get_secret_value_response = client.get_secret_value(
            SecretId=ssm_secret_name
        )
    except ClientError as e:
        raise e

    else:
        #print(get_secret_value_response)
        secret = get_secret_value_response['SecretString']
        secret_dict = json.loads(secret)
        private_key = secret_dict['PrivateKey']
        
        #Key should be base64 encoded in SecretsManager
        return base64.b64decode(private_key).decode('utf-8')

def parse_expected_host_key(raw_host_key):
    """Parse an expected SSH host key from '<type> <base64>' or known_hosts format."""
    if not raw_host_key or not isinstance(raw_host_key, str):
        raise ValueError("TARGET_HOST_KEY must be configured to verify the remote SFTP server host key")

    parts = raw_host_key.strip().split()
    if len(parts) >= 2 and parts[0].startswith(ALLOWED_KEY_TYPE_PREFIXES):
        key_type, key_b64 = parts[0], parts[1]
    elif len(parts) >= 3 and parts[1].startswith(ALLOWED_KEY_TYPE_PREFIXES):
        key_type, key_b64 = parts[1], parts[2]
    else:
        raise ValueError(
            "Invalid TARGET_HOST_KEY format; expected '<key-type> <base64-key>' or a known_hosts line"
        )

    try:
        decoded = base64.b64decode(key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 encoding in TARGET_HOST_KEY") from exc

    if not decoded:
        raise ValueError("TARGET_HOST_KEY decoded to empty key material")

    return key_type, key_b64


def verify_host_key(remote_key, expected_host_key):
    expected_type, expected_b64 = parse_expected_host_key(expected_host_key)
    if remote_key is None:
        raise paramiko.SSHException("Remote SSH server did not present a host key")

    remote_type = remote_key.get_name() or ""
    remote_b64 = remote_key.get_base64() or ""
    if not (
        hmac.compare_digest(remote_type, expected_type)
        and hmac.compare_digest(remote_b64, expected_b64)
    ):
        raise paramiko.SSHException(
            f"SSH host key verification failed for remote server (presented {remote_type})"
        )


def copy_file_stream(private_key, user, ip, stream, remote_path, expected_host_key=None):
    # Fail closed before opening a network connection if expected host key is missing/invalid.
    parse_expected_host_key(expected_host_key)

    source_file = io.BytesIO(stream)
    private_key_str = io.StringIO()
    try:
        private_key_str.write(private_key)
        private_key_str.seek(0)
        key = paramiko.RSAKey.from_private_key(private_key_str)
    finally:
        private_key_str.close()

    trans = paramiko.Transport((ip, Port))
    sftp = None
    try:
        trans.start_client()
        verify_host_key(trans.get_remote_server_key(), expected_host_key)
        trans.auth_publickey(user, key)
        del key

        sftp = paramiko.SFTPClient.from_transport(trans)
        print('Copying stream to remote path {}'.format(remote_path))
        sftp.putfo(source_file, remote_path)
    finally:
        if sftp is not None:
            sftp.close()
        trans.close()

def get_s3_file(bucket_name, object_name):
    s3 = boto3.resource('s3')
    obj = s3.Object(bucket_name=bucket_name, key=object_name)
    response = obj.get()
    data = response['Body'].read()

    return data

def lambda_handler(event, context):
    target_private_key = get_private_key()
    stream = get_s3_file(s3_bucket, s3_file_name)
    expected_host_key = target_host_key or os.getenv('TARGET_HOST_KEY')
    copy_file_stream(
        target_private_key,
        target_username,
        target_hostname,
        stream,
        target_path,
        expected_host_key=expected_host_key,
    )

    private_key = '##############################################'
    del private_key

    json.dumps({
        "message": "hello world",
    })
