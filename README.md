# Secure 2FA Authenticator

A highly secure 2-factor authenticator with both CLI and web interface using TOTP (Time-based One-Time Passwords).

## Features

- Generates secure random secrets for accounts
- Encrypts stored secrets using PBKDF2-derived keys from a master password
- Generates QR codes for easy setup with authenticator apps
- Generates and verifies TOTP codes
- Uses industry-standard cryptography libraries

## Security Features

- Secrets are encrypted at rest using Fernet (AES 128)
- Master password is hashed with PBKDF2 (100,000 iterations)
- Random salt for key derivation
- Uses pyotp for RFC 6238 compliant TOTP

## Installation

1. Ensure Python 3.6+ is installed
2. Install dependencies:
   ```
   pip install pyotp cryptography qrcode[pil]
   ```

## Usage

### Add an Account

Generate a new secret and QR code for an account:

```
python main.py add --name "MyAccount"
```

Or use a custom secret:

```
python main.py add --name "MyAccount" --secret "JBSWY3DPEHPK3PXP"
```

This will create a QR code image file for scanning with your authenticator app.

### Generate OTP

Get the current OTP for an account:

```
python main.py generate --name "MyAccount"
```

### Verify OTP

Check if an OTP is valid:

```
python main.py verify --name "MyAccount" --otp "123456"
```

## Web App Usage

Run the Flask web application:

```
python app.py
```

Then open http://127.0.0.1:5000 in your browser.

### Registration
1. Go to /register
2. Enter username and password
3. Scan the generated QR code with your authenticator app
4. Proceed to login

### Login
1. Go to /login
2. Enter username and password
3. Enter the current 6-digit OTP from your app

## Security Notes

- Always use a strong master password
- Keep the `secrets.enc` and `salt.bin` files secure
- The QR codes contain the secret, so delete them after setup
- This is for educational purposes; for production use, consider additional security measures

## Dependencies

- pyotp: TOTP implementation
- cryptography: Encryption and key derivation
- qrcode[pil]: QR code generation
- flask: Web framework