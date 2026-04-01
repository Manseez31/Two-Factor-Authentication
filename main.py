import pyotp
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import qrcode
import os
import json
import base64
import getpass
import argparse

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
        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(name=name, issuer_name="SecureAuthenticator")
        qr = qrcode.QRCode()
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill='black', back_color='white')
        img.save(f'{name}_qr.png')
        print(f"Account '{name}' added. Secret: {secret}")
        print(f"QR code saved as {name}_qr.png")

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

def main():
    parser = argparse.ArgumentParser(description='Highly Secure 2FA Authenticator')
    parser.add_argument('command', choices=['add', 'generate', 'verify'], help='Command to execute')
    parser.add_argument('--name', required=True, help='Account name')
    parser.add_argument('--otp', help='OTP to verify (for verify command)')
    parser.add_argument('--secret', help='Custom secret for add command')

    args = parser.parse_args()

    password = getpass.getpass("Enter master password: ")
    storage = SecureStorage(password)
    auth = Authenticator(storage)

    try:
        if args.command == 'add':
            secret = args.secret if args.secret else None
            auth.add_account(args.name, secret)
        elif args.command == 'generate':
            otp = auth.generate_otp(args.name)
            print(f"Current OTP for '{args.name}': {otp}")
        elif args.command == 'verify':
            if not args.otp:
                print("Error: --otp required for verify command")
                return
            valid = auth.verify_otp(args.name, args.otp)
            print(f"OTP is {'valid' if valid else 'invalid'} for '{args.name}'")
    except ValueError as e:
        print(f"Error: {e}")

if __name__ == '__main__':
    main()