import os
import re
import csv
import io
import secrets
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, Response
from database import Database
from patterns.factory import TicketFactory
from patterns.observer import TicketManager, TicketNotification
from patterns.strategy import PriorityStrategyFactory
from patterns.decorator import TimestampDecorator
from patterns.adapter import FileLogger, FileLoggerAdapter

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=1800  # авто-выход через 30 минут неактивности
)

db = Database()
db.db_name = os.path.join(BASE_DIR, 'support.db')
db.initialize()

manager = TicketManager()
manager.attach(TimestampDecorator(TicketNotification()))
manager.attach(TimestampDecorator(
    FileLoggerAdapter(FileLogger(os.path.join(BASE_DIR, 'notifications.log')))
))

CATEGORIES = ('Network', 'Hardware', 'Software', 'Security Incident')
PRIORITIES = ('Low', 'Medium', 'High', 'Critical')
STATUSES = ('Open', 'In Progress', 'Resolved', 'Closed')


@app.before_request
def csrf_protect():
    session.permanent = True
    if 'csrf' not in session:
        session['csrf'] = secrets.token_hex(24)
    if request.method == 'POST' and not secrets.compare_digest(request.form.get('csrf', ''), session['csrf']):
        abort(400, 'Invalid CSRF token')


@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self';"
    )
    return response


@app.context_processor
def context():
    return {'csrf': session.get('csrf', ''), 'current_user': session.get('user')}


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapped


def role_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = session.get('user')
            if not user:
                return redirect(url_for('login'))
            if user.get('role') not in allowed_roles:
                db.log_security_event(
                    user.get('id'), 'UNAUTHORIZED_ACCESS',
                    request.remote_addr, f"Attempted access to {request.path}"
                )
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator


def is_strong_password(password: str) -> bool:
    if len(password) < 10:
        return False
    return all([
        re.search(r'[A-Z]', password),
        re.search(r'[a-z]', password),
        re.search(r'\d', password),
        re.search(r'[^A-Za-z0-9]', password),
    ])


@app.route('/', methods=['GET'])
def index():
    return redirect(url_for('dashboard' if 'user' in session else 'login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user, err = db.verify_user(username, password, request.remote_addr)
        if user:
            session.clear()
            session['user'] = user
            session['csrf'] = secrets.token_hex(24)
            return redirect(url_for('dashboard'))
        flash(err or 'Invalid username or password.', 'error')
    return render_template('login.html')


@app.post('/logout')
@login_required
def logout():
    user = session.get('user')
    if user:
        db.log_security_event(user['id'], 'LOGOUT', request.remote_addr, 'User logged out')
    session.clear()
    return redirect(url_for('login'))


@app.get('/dashboard')
@login_required
def dashboard():
    user = session['user']
    return render_template(
        'dashboard.html',
        stats=db.get_ticket_stats(user['id'], user['role']),
        recent=db.get_recent_tickets(user['id'], user['role'])
    )


@app.get('/tickets')
@login_required
def tickets():
    user = session['user']
    all_tickets = db.get_tickets(user['id'], user['role'])
    q = request.args.get('q', '').lower().strip()
    status = request.args.get('status', '')
    if q:
        all_tickets = [t for t in all_tickets if q in t[1].lower() or q in t[2].lower() or q in str(t[0])]
    if status in STATUSES:
        all_tickets = [t for t in all_tickets if t[5] == status]
    return render_template(
        'tickets.html',
        tickets=all_tickets,
        categories=CATEGORIES,
        priorities=PRIORITIES,
        statuses=STATUSES,
        selected_status=status,
        q=q
    )


@app.post('/tickets/create')
@login_required
def create_ticket():
    user = session['user']
    title = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()
    category = request.form.get('category', '')
    priority = request.form.get('priority', '')

    if not title or not description or len(title) > 150 or len(description) > 5000 or category not in CATEGORIES or priority not in PRIORITIES:
        flash('Please enter valid ticket details.', 'error')
        return redirect(url_for('tickets'))

    ticket = TicketFactory.create_ticket(category, title, description, priority, user['id'])
    db.create_ticket(ticket.title, ticket.description, category, ticket.priority, ticket.user_id)
    flash(PriorityStrategyFactory.get_strategy(priority).process(), 'success')
    return redirect(url_for('tickets'))


@app.get('/tickets/<int:ticket_id>')
@login_required
def ticket_detail(ticket_id):
    user = session['user']
    ticket = db.get_ticket(ticket_id)
    if not ticket:
        abort(404)
    is_staff = user['role'] in ('Admin', 'IT Support')
    if not is_staff and ticket[6] != user['id']:
        abort(403)

    comments = db.get_comments(ticket_id, include_internal=is_staff)
    history = db.get_ticket_history(ticket_id)
    return render_template('ticket_detail.html', ticket=ticket, comments=comments, history=history, statuses=STATUSES)


@app.post('/tickets/<int:ticket_id>/comment')
@login_required
def add_ticket_comment(ticket_id):
    user = session['user']
    ticket = db.get_ticket(ticket_id)
    if not ticket:
        abort(404)
    is_staff = user['role'] in ('Admin', 'IT Support')
    if not is_staff and ticket[6] != user['id']:
        abort(403)

    body = request.form.get('body', '').strip()
    is_internal = 1 if (is_staff and request.form.get('is_internal') == '1') else 0
    if not body or len(body) > 2000:
        flash('Comment must be between 1 and 2000 characters.', 'error')
        return redirect(url_for('ticket_detail', ticket_id=ticket_id))

    db.add_comment(ticket_id, user['id'], body, is_internal)
    flash('Comment added.', 'success')
    return redirect(url_for('ticket_detail', ticket_id=ticket_id))


@app.post('/tickets/<int:ticket_id>/assign')
@role_required('Admin', 'IT Support')
def assign_ticket(ticket_id):
    user = session['user']
    if not db.get_ticket(ticket_id):
        abort(404)
    db.assign_ticket(ticket_id, user['id'], user['id'])
    manager.notify(f"Ticket #{ticket_id} assigned to {user['username']}")
    flash(f'Ticket #{ticket_id} assigned to you.', 'success')
    return redirect(request.referrer or url_for('tickets'))


@app.post('/tickets/<int:ticket_id>/status')
@role_required('Admin', 'IT Support')
def update_status(ticket_id):
    status = request.form.get('status', '')
    if status not in STATUSES:
        abort(400)
    if not db.get_ticket(ticket_id):
        abort(404)
    db.update_ticket_status(ticket_id, status, session['user']['id'])
    manager.change_status(ticket_id, status)
    flash(f'Ticket #{ticket_id} updated.', 'success')
    return redirect(request.referrer or url_for('tickets'))


@app.post('/tickets/<int:ticket_id>/duplicate')
@login_required
def duplicate_ticket(ticket_id):
    user = session['user']
    row = db.get_ticket(ticket_id)
    if not row or (user['role'] not in ('Admin', 'IT Support') and row[6] != user['id']):
        abort(404)
    original = TicketFactory.create_ticket(row[3], row[1], row[2], row[4], row[6])
    copy = original.clone()
    copy.title = f'Copy of {original.title}'[:150]
    copy.user_id = user['id']
    db.create_ticket(copy.title, copy.description, copy.category, copy.priority, copy.user_id)
    flash(f'Ticket duplicated as "{copy.title}".', 'success')
    return redirect(url_for('tickets'))


@app.route('/admin/users', methods=['GET', 'POST'])
@role_required('Admin')
def admin_users():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'create':
            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip()
            password = request.form.get('password', '')
            role = request.form.get('role', 'User')
            if not is_strong_password(password):
                flash('Password must be 10+ chars with uppercase, lowercase, digit and special char.', 'error')
                return redirect(url_for('admin_users'))
            try:
                db.add_user(username, email, password, role)
                db.log_security_event(session['user']['id'], 'USER_CREATED', request.remote_addr, f"Created {username} ({role})")
                flash(f'User {username} created.', 'success')
            except Exception as exc:
                flash(f'Error creating user: {exc}', 'error')
        elif action == 'update':
            target_id = int(request.form.get('user_id', 0))
            new_role = request.form.get('role', 'User')
            is_active = request.form.get('is_active') == '1'
            db.update_user_access(target_id, new_role, is_active)
            db.log_security_event(session['user']['id'], 'USER_UPDATED', request.remote_addr, f"Updated user #{target_id}: role={new_role}, active={is_active}")
            flash('User permissions updated.', 'success')
        return redirect(url_for('admin_users'))

    return render_template('admin_users.html', users=db.get_all_users())


@app.get('/admin/security')
@role_required('Admin')
def admin_security():
    return render_template('admin_security.html', logs=db.get_security_logs(100))


@app.get('/reports/export')
@role_required('Admin', 'IT Support')
def export_csv():
    user = session['user']
    rows = db.get_tickets(user['id'], user['role'])
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Title', 'Description', 'Category', 'Priority', 'Status', 'Author ID', 'Author', 'Assigned To', 'SLA Due'])
    for r in rows:
        writer.writerow(r)
    db.log_security_event(user['id'], 'REPORT_EXPORTED', request.remote_addr, 'Exported tickets CSV')
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=nexus_tickets_report.csv'}
    )


if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', '0') == '1'
    app.run(debug=debug_mode)