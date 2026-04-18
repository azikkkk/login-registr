import os
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_wtf import FlaskForm, RecaptchaField
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_session import Session
from pymongo import MongoClient, errors
import redis
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev_secret_key')
bcrypt = Bcrypt(app)

app.config['SESSION_TYPE'] = 'redis'
app.config['SESSION_PERMANENT'] = False
app.config['SESSION_USE_SIGNER'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = False

try:
    redis_connection = redis.Redis(
        host=os.getenv('REDIS_HOST', 'localhost'),
        port=int(os.getenv('REDIS_PORT', 6379)),
        db=0
    )
    redis_connection.ping()
    app.config['SESSION_REDIS'] = redis_connection
except redis.ConnectionError:
    print("Redis serverə qoşula bilmədi. Daimi sessiya anlamı istifadə ediləcək.")
    app.config['SESSION_TYPE'] = 'filesystem'

Session(app)

try:
    limiter = Limiter(
        key_func=get_remote_address,
        storage_uri=f"redis://{os.getenv('REDIS_HOST', 'localhost')}:{os.getenv('REDIS_PORT', 6379)}",
        default_limits=["200 per day", "50 per hour"]
    )
except:
    limiter = Limiter(key_func=get_remote_address)

limiter.init_app(app)

app.config['RECAPTCHA_PUBLIC_KEY'] = os.getenv('RECAPTCHA_PUBLIC_KEY', '6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI')
app.config['RECAPTCHA_PRIVATE_KEY'] = os.getenv('RECAPTCHA_PRIVATE_KEY', '6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe')

try:
    mongo_uri = os.getenv('MONGO_URI', 'mongodb://localhost:27017/').strip()
    client = MongoClient(mongo_uri)
    db = client['mydatabase']
    users_collection = db['users']
    
    existing_indexes = users_collection.index_information()
    if 'email_1' not in existing_indexes:
        users_collection.create_index("email", unique=True)
except errors.ConnectionFailure:
    print("MongoDB serverə qoşula bilmədi.")

class RegisterForm(FlaskForm):
    username = StringField('İstifadəçi adı', validators=[DataRequired(), Length(min=3, max=25)])
    email = StringField('E-mail', validators=[DataRequired(), Email()])
    password = PasswordField('Şifrə', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Şifrə təkrarı', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Qeydiyyat')

class LoginForm(FlaskForm):
    email = StringField('E-mail', validators=[DataRequired(), Email()])
    password = PasswordField('Şifrə', validators=[DataRequired()])
    recaptcha = RecaptchaField()
    submit = SubmitField('Giriş')

def log_rate_limited_ip(ip_address):
    try:
        redis_client = app.config.get('SESSION_REDIS')
        if redis_client:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            redis_client.lpush('rate_limited_ips', f"{ip_address} - {timestamp}")
            redis_client.ltrim('rate_limited_ips', 0, 99)
    except:
        print("Redis-ə qoşula bilmədi, IP loglanmadı.")

def get_rate_limited_ips():
    try:
        redis_client = app.config.get('SESSION_REDIS')
        if redis_client:
            ips = redis_client.lrange('rate_limited_ips', 0, -1)
            return [ip.decode('utf-8') for ip in ips]
        return []
    except:
        print("Redis-ə qoşula bilmədi, IP-lər oxunmadı.")
        return []

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/admin/rate_limits')
def admin_rate_limits():
    if 'user_id' not in session:
        flash("Əvvəlcə daxil olun!", "warning")
        return redirect(url_for('login'))
    
    if session.get('username') != 'admin':
        flash("Bu səhifəyə yalnız admin baxa bilər!", "danger")
        return redirect(url_for('dashboard'))
    
    rate_limited_ips = get_rate_limited_ips()
    return render_template('admin_rate_limits.html', ips=rate_limited_ips)

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        username = form.username.data
        email = form.email.data
        password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')

        try:
            users_collection.insert_one({
                "username": username,
                "email": email,
                "password": password
            })
            flash("Qeydiyyat uğurla tamamlandı!", "success")
            return redirect(url_for('login'))
        except errors.DuplicateKeyError:
            flash("Bu e-mail artıq istifadə olunur!", "danger")
        except Exception as e:
            flash(f"Xəta baş verdi: {str(e)}", "danger")
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data
        password = form.password.data

        user = users_collection.find_one({"email": email})
        if user and bcrypt.check_password_hash(user['password'], password):
            session['user_id'] = str(user['_id'])
            session['username'] = user['username']

            if 'SESSION_REDIS' in app.config:
                redis_client = app.config['SESSION_REDIS']
                redis_client.set(f"session:{session['user_id']}", session['username'], ex=3600)

            flash("Uğurla daxil oldunuz!", "success")
            return redirect(url_for('dashboard'))
        else:
            flash("E-mail və ya şifrə yanlışdır!", "danger")
    return render_template('login.html', form=form)

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash("Əvvəlcə daxil olun!", "warning")
        return redirect(url_for('login'))
    return render_template('dashboard.html', username=session['username'])

@app.route('/logout')
def logout():
    user_id = session.get('user_id')
    if user_id and 'SESSION_REDIS' in app.config:
        redis_client = app.config['SESSION_REDIS']
        redis_client.delete(f"session:{user_id}")
    session.clear()
    flash("Çıxış edildi!", "info")
    return redirect(url_for('login'))

@app.errorhandler(429)
def ratelimit_handler(e):
    ip_address = get_remote_address()
    log_rate_limited_ip(ip_address)
    flash("Çox tez-tez cəhd etdiniz! Bir az gözləyin.", "warning")
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)
