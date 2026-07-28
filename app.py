 import os
import base64
from flask import Flask, render_template, redirect, url_for, request, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

app = Flask(__name__)

# Secret key configuration for production session security
app.secret_key = os.environ.get('SECRET_KEY', 'default-dev-key-change-in-production-12345')

# Dynamic Database URL setup
# Uses PostgreSQL if DATABASE_URL is present in environment, otherwise falls back to local SQLite
db_url = os.environ.get('DATABASE_URL', 'sqlite:///vault.db')

# Ensure PostgreSQL connection uses the modern psycopg v3 driver (compat with Python 3.14+)
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql+psycopg://", 1)
elif db_url.startswith("postgresql://"):
    db_url = db_url.replace("postgresql://", "postgresql+psycopg://", 1)

app.config['SQLALCHEMY_DATABASE_URI'] = db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# Flask-Login Configuration
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# --- Database Models ---

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    salt = db.Column(db.LargeBinary, nullable=False)
    credentials = db.relationship('Credential', backref='owner', lazy=True, cascade="all, delete-orphan")

class Credential(db.Model):
    __tablename__ = 'credentials'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    service_name = db.Column(db.String(120), nullable=False)
    service_username = db.Column(db.String(120), nullable=False)
    encrypted_password = db.Column(db.Text, nullable=False)

# Initialize database tables
with app.app_context():
    db.create_all()

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def derive_fernet_key(master_password: str, salt: bytes) -> bytes:
    """Derives a deterministic 32-byte AES key from the master password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

# --- Application Routes ---

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Both username and password are required.')
            return render_template('register.html')

        if User.query.filter_by(username=username).first():
            flash('Username already exists. Please pick another.')
            return render_template('register.html')

        # Generate unique 16-byte salt and hash master password
        salt = os.urandom(16)
        password_hash = generate_password_hash(password, method='scrypt')

        new_user = User(username=username, password_hash=password_hash, salt=salt)
        db.session.add(new_user)
        db.session.commit()

        flash('Registration successful! Please log in.')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            # Derive encryption key and store in temporary session memory
            session['enc_key'] = derive_fernet_key(password, user.salt).decode()
            return redirect(url_for('dashboard'))

        flash('Invalid username or master password.')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    session.clear()
    logout_user()
    flash('Logged out successfully.')
    return redirect(url_for('login'))

@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    enc_key = session.get('enc_key')
    if not enc_key:
        flash('Session expired. Please log in again.')
        return redirect(url_for('logout'))

    fernet = Fernet(enc_key.encode())

    # Handle adding new credentials
    if request.method == 'POST':
        service = request.form.get('service', '').strip()
        service_user = request.form.get('service_username', '').strip()
        service_pass = request.form.get('service_password', '')

        if service and service_user and service_pass:
            encrypted_pass = fernet.encrypt(service_pass.encode()).decode()
            new_cred = Credential(
                user_id=current_user.id,
                service_name=service,
                service_username=service_user,
                encrypted_password=encrypted_pass
            )
            db.session.add(new_cred)
            db.session.commit()
            flash('Credential encrypted and saved!')
            return redirect(url_for('dashboard'))

    # Fetch user's credentials
    user_credentials = Credential.query.filter_by(user_id=current_user.id).all()
    decrypted_credentials = []

    for item in user_credentials:
        try:
            dec_pass = fernet.decrypt(item.encrypted_password.encode()).decode()
        except Exception:
            dec_pass = "[Decryption Failed]"

        decrypted_credentials.append({
            'id': item.id,
            'service': item.service_name,
            'username': item.service_username,
            'password': dec_pass
        })

    return render_template('dashboard.html', credentials=decrypted_credentials)

@app.route('/delete/<int:cred_id>', methods=['POST'])
@login_required
def delete_credential(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    if cred.user_id == current_user.id:
        db.session.delete(cred)
        db.session.commit()
        flash('Credential removed successfully.')
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)