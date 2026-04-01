import pyotp
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import qrcode
import os
import json
import base64
import hashlib

class SecureStorage:
    def __init__(self, password, salt_file='salt.bin'):
        self.salt_file = salt_file
        self.salt = self.get_or_create_salt()
        self.key = self.derive_key(password)
        self.cipher = Fernet(self.key)
        self.file = 'secrets.enc'

    def get_or_create_salt(self):
        if os.path.exists(self.salt_file):
            with open(self.salt_file, 'rb') as f:
                return f.read()
        else:
            salt = os.urandom(16)
            with open(self.salt_file, 'wb') as f:
                f.write(salt)
            return salt

    def derive_key(self, password):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key

    def load_secrets(self):
        if not os.path.exists(self.file):
            return {}
        with open(self.file, 'rb') as f:
            data = f.read()
        decrypted = self.cipher.decrypt(data)
        return json.loads(decrypted.decode())

    def save_secrets(self, secrets):
        data = json.dumps(secrets).encode()
        encrypted = self.cipher.encrypt(data)
        with open(self.file, 'wb') as f:
            f.write(encrypted)

class Authenticator:
    def __init__(self, storage):
        self.storage = storage
        self.secrets = storage.load_secrets()

    def add_account(self, name, secret=None):
        if secret is None:
            secret = pyotp.random_base32()
        self.secrets[name] = secret
        self.storage.save_secrets(self.secrets)
        return secret

    def generate_otp(self, name):
        if name not in self.secrets:
            raise ValueError(f"Account '{name}' not found")
        totp = pyotp.TOTP(self.secrets[name])
        return totp.now()

    def verify_otp(self, name, otp):
        if name not in self.secrets:
            raise ValueError(f"Account '{name}' not found")
        totp = pyotp.TOTP(self.secrets[name])
        return totp.verify(otp)

    def get_provisioning_uri(self, name, issuer="SecureAuthenticator"):
        if name not in self.secrets:
            raise ValueError(f"Account '{name}' not found")
        totp = pyotp.TOTP(self.secrets[name])
        return totp.provisioning_uri(name=name, issuer_name=issuer)

class UserManager:
    def __init__(self, master_password="masterkey"):  # For demo, fixed master password
        self.storage = SecureStorage(master_password, salt_file='users_salt.bin')
        self.users_file = 'users.enc'
        self.users = self.load_users()

    def load_users(self):
        if not os.path.exists(self.users_file):
            return {}
        with open(self.users_file, 'rb') as f:
            data = f.read()
        decrypted = self.storage.cipher.decrypt(data)
        return json.loads(decrypted.decode())

    def save_users(self):
        data = json.dumps(self.users).encode()
        encrypted = self.storage.cipher.encrypt(data)
        with open(self.users_file, 'wb') as f:
            f.write(encrypted)

    def register_user(self, username, password):
        if username in self.users:
            raise ValueError("User already exists")
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        secret = pyotp.random_base32()
        self.users[username] = {
            'password_hash': password_hash,
            '2fa_secret': secret
        }
        self.save_users()
        return secret

    def authenticate_user(self, username, password):
        if username not in self.users:
            return False
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        return self.users[username]['password_hash'] == password_hash

    def get_user_secret(self, username):
        if username not in self.users:
            raise ValueError("User not found")
        return self.users[username]['2fa_secret']

    def verify_user_otp(self, username, otp):
        secret = self.get_user_secret(username)
        totp = pyotp.TOTP(secret)
        return totp.verify(otp)