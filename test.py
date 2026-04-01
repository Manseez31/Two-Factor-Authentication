import unittest
from unittest.mock import patch, mock_open
import os
import json
import main  # Import the main module

class TestSecureStorage(unittest.TestCase):
    def setUp(self):
        self.password = "testpassword"
        self.storage = main.SecureStorage(self.password, salt_file='test_salt.bin')

    def tearDown(self):
        # Clean up test files
        for f in ['test_salt.bin', 'secrets.enc']:
            if os.path.exists(f):
                os.remove(f)

    def test_derive_key(self):
        key = self.storage.derive_key(self.password)
        self.assertIsInstance(key, bytes)
        self.assertEqual(len(key), 44)  # base64 encoded 32 bytes

    def test_save_and_load_secrets(self):
        secrets = {"account1": "secret1", "account2": "secret2"}
        self.storage.save_secrets(secrets)
        loaded = self.storage.load_secrets()
        self.assertEqual(loaded, secrets)

class TestAuthenticator(unittest.TestCase):
    def setUp(self):
        self.password = "testpassword"
        self.storage = main.SecureStorage(self.password, salt_file='test_salt.bin')
        self.auth = main.Authenticator(self.storage)

    def tearDown(self):
        for f in ['test_salt.bin', 'secrets.enc', 'test_qr.png']:
            if os.path.exists(f):
                os.remove(f)

    def test_add_account(self):
        with patch('qrcode.QRCode.make_image') as mock_img:
            mock_img.return_value.save = lambda x: None
            self.auth.add_account("testaccount")
            self.assertIn("testaccount", self.auth.secrets)

    def test_generate_otp(self):
        secret = "JBSWY3DPEHPK3PXP"  # Known test secret
        self.auth.secrets["test"] = secret
        self.storage.save_secrets(self.auth.secrets)
        otp = self.auth.generate_otp("test")
        self.assertIsInstance(otp, str)
        self.assertEqual(len(otp), 6)

    def test_verify_otp(self):
        secret = "JBSWY3DPEHPK3PXP"
        self.auth.secrets["test"] = secret
        self.storage.save_secrets(self.auth.secrets)
        # Generate a valid OTP
        import pyotp
        totp = pyotp.TOTP(secret)
        valid_otp = totp.now()
        self.assertTrue(self.auth.verify_otp("test", valid_otp))
        self.assertFalse(self.auth.verify_otp("test", "000000"))

    def test_account_not_found(self):
        with self.assertRaises(ValueError):
            self.auth.generate_otp("nonexistent")
        with self.assertRaises(ValueError):
            self.auth.verify_otp("nonexistent", "123456")

if __name__ == '__main__':
    unittest.main()