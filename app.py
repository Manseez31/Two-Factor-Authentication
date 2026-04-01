from flask import Flask, request, session, render_template
import auth
import pyotp
import qrcode
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)  # Random secret key

user_manager = auth.UserManager()

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        try:
            secret = user_manager.register_user(username, password)
            totp = pyotp.TOTP(secret)
            uri = totp.provisioning_uri(name=username, issuer_name="SecureLogin")
            qr = qrcode.QRCode()
            qr.add_data(uri)
            qr.make(fit=True)
            img = qr.make_image(fill='black', back_color='white')
            img_path = f'/static/qr_{username}.png'
            full_path = os.path.join(app.root_path, 'static', f'qr_{username}.png')
            img.save(full_path)
            session['username'] = username
            return render_template('setup_2fa.html', qr_path=img_path, secret=secret)
        except ValueError as e:
            error = str(e)
    return render_template('register.html', error=error)

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        if user_manager.authenticate_user(username, password):
            session['username'] = username
            return render_template('verify_2fa.html')
        else:
            error = 'Invalid credentials'
    return render_template('login.html', error=error)

@app.route('/verify_2fa', methods=['POST'])
def verify_2fa():
    otp = request.form['otp']
    username = session.get('username')
    if username and user_manager.verify_user_otp(username, otp):
        session['authenticated'] = True
        return render_template('home.html')
    else:
        return render_template('verify_2fa.html', error='Invalid OTP')

@app.route('/logout')
def logout():
    session.clear()
    return render_template('home.html')

if __name__ == '__main__':
    app.run(debug=True)