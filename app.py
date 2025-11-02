from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
import sqlite3, hashlib, os
from functools import wraps

app = Flask(__name__)
app.secret_key = "super_secret_key"

DB_PATH = os.path.join("database", "library.db")

# ======================
#  PASSWORD HASHING
# ======================
def hash_password(password):
    """Return (salt_hex, salted_hash_hex)."""
    salt = os.urandom(16)  # 16 random bytes
    salted_hash = hashlib.sha256(salt + password.encode()).hexdigest()
    return salt.hex(), salted_hash


# ======================
#  DATABASE CONNECTION
# ======================
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn



# =========================
#        ROLE CHECK
# =========================
def role_required(allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'userID' not in session:
                return redirect(url_for('login'))
            with get_db() as conn:
                c = conn.cursor()
                c.execute("""
                    SELECT r.roleName FROM user_roles ur
                    JOIN roles r ON ur.roleID = r.roleID
                    WHERE ur.userID=?
                """, (session['userID'],))
                user_roles = [r[0].lower() for r in c.fetchall()]
            # deny if no overlap
            if not any(role.lower() in allowed_roles for role in user_roles):
                flash("Access denied: you do not have permission for this action.", "danger")
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# ======================
#  ROUTES
# ======================

@app.route('/')
def home():
    return redirect(url_for('login'))


# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        firstName = request.form['firstName']
        lastName = request.form['lastName']
        birthdate = request.form['birthdate']
        email = request.form['email']
        password = request.form['password']
        role_selected = request.form['role'].lower()

        # Create salted hash
        salt, salted_hash = hash_password(password)

        try:
            with get_db() as conn:
                c = conn.cursor()

                # Insert new user
                c.execute("""
                    INSERT INTO users (firstName, lastName, birthdate, email, passwordHash, salt, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (firstName, lastName, birthdate, email, salted_hash, salt, 'pending'))

                # Get roleID for selected role
                c.execute("SELECT roleID FROM roles WHERE lower(roleName)=?", (role_selected,))
                role = c.fetchone()

                if role:
                    c.execute("""
                        INSERT INTO user_roles (userID, roleID)
                        VALUES ((SELECT userID FROM users WHERE email=?), ?)
                    """, (email, role['roleID']))

            flash("Registration successful! Awaiting IT admin approval.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Email already registered.", "danger")

    return render_template('register.html')


# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        with get_db() as conn:
            c = conn.cursor()
            c.execute("""
                SELECT userID, firstName, lastName, passwordHash, salt, status
                FROM users
                WHERE email=?
            """, (email,))
            user = c.fetchone()

            # Invalid email
            if not user:
                flash("Invalid email or password", "danger")
                return redirect(url_for('login'))

            stored_hash = user['passwordHash']
            stored_salt = bytes.fromhex(user['salt'])
            recomputed_hash = hashlib.sha256(stored_salt + password.encode()).hexdigest()

            if recomputed_hash != stored_hash:
                flash("Invalid email or password", "danger")
                return redirect(url_for('login'))

            # Check approval status
            if user['status'] != 'approved':
                flash("Your account is pending IT Admin approval.", "warning")
                return redirect(url_for('login'))

            # ✅ Get the user's role name
            c.execute("""
                SELECT r.roleName
                FROM user_roles ur
                JOIN roles r ON ur.roleID = r.roleID
                WHERE ur.userID=?
            """, (user['userID'],))
            role = c.fetchone()
            
            # Successful login
            session['userID'] = user['userID']
            session['userName'] = f"{user['firstName']} {user['lastName']}"
            session['role'] = role['roleName'].lower() if role else None

            return redirect(url_for('dashboard'))

    return render_template('login.html')


# ---------------- DASHBOARD ----------------
@app.route('/dashboard')
def dashboard():
    if 'userID' not in session:
        return redirect(url_for('login'))

    with get_db() as conn:
        c = conn.cursor()
        c.execute("""
            SELECT roles.roleName
            FROM user_roles
            JOIN roles ON user_roles.roleID = roles.roleID
            WHERE user_roles.userID=?
        """, (session['userID'],))
        roles = [r['roleName'] for r in c.fetchall()]

    return render_template('dashboard.html', user=session['userName'], roles=roles)


# ------------CATALOG--------------------------
@app.route('/catalog')
@role_required(['visitor', 'student', 'faculty', 'librarian'])
def catalog():
    with get_db() as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM books ORDER BY title ASC")
        books = c.fetchall()
    return render_template('catalog.html', books=books, active_category='All Books')


@app.route('/catalog/<category>')
@role_required(['visitor', 'student', 'faculty', 'librarian'])
def catalog_category(category):
    with get_db() as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()

        # Normalize category string
        if category.lower() == 'all books':
            c.execute("SELECT * FROM books ORDER BY title ASC")
        else:
            c.execute("SELECT * FROM books WHERE lower(category)=?", (category.lower(),))

        books = c.fetchall()

    return render_template('catalog.html', books=books, active_category=category)


# ---------------- ADMIN PANEL ----------------
@app.route('/admin')
def admin_panel():
    if 'userID' not in session:
        return redirect(url_for('login'))

    with get_db() as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()

        # Check if user is IT Admin
        c.execute("""
            SELECT roles.roleName FROM user_roles 
            JOIN roles ON user_roles.roleID = roles.roleID 
            WHERE user_roles.userID=?
        """, (session['userID'],))
        roles = [r['roleName'].lower() for r in c.fetchall()]
        if 'it admin' not in roles:
            flash("Access denied: Admins only.", "danger")
            return redirect(url_for('dashboard'))

        # Fetch pending users
        c.execute("""
            SELECT u.*, r.roleName 
            FROM users u 
            LEFT JOIN user_roles ur ON u.userID = ur.userID
            LEFT JOIN roles r ON ur.roleID = r.roleID
            WHERE u.status='pending'
        """)
        pending_users = c.fetchall()

        # Fetch approved users (for de-provisioning)
        c.execute("""
            SELECT u.*, r.roleName 
            FROM users u 
            LEFT JOIN user_roles ur ON u.userID = ur.userID
            LEFT JOIN roles r ON ur.roleID = r.roleID
            WHERE u.status='approved'
        """)
        approved_users = c.fetchall()

    return render_template('admin.html', pending_users=pending_users, approved_users=approved_users)

#-----------BOOK DETAILS-----------------
# accessible to anyone who can view books
@app.route('/book/<int:book_id>')
@role_required(['visitor', 'student', 'faculty', 'librarian'])
def book_detail(book_id):
    with get_db() as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM books WHERE bookID=?", (book_id,))
        book = c.fetchone()

        if not book:
            flash("Book not found.", "danger")
            return redirect(url_for('catalog'))

        # Determine availability and queue length
        is_available = book['available_copies'] > 0
        c.execute("SELECT COUNT(*) FROM reservations WHERE bookID=? AND status='pending'", (book_id,))
        queue_length = c.fetchone()[0]

    return render_template(
        'book_detail.html',
        book=book,
        is_available=is_available,
        queue_length=queue_length
    )

# -------------------RESERVATION ROUTE----------------
@app.post('/reserve/<int:book_id>')
@role_required(['student', 'faculty', 'librarian'])
def reserve_book(book_id):
    user_id = session['userID']
    with get_db() as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()

        # Prevent duplicate reservations
        c.execute("SELECT * FROM reservations WHERE userID=? AND bookID=? AND status='pending'", (user_id, book_id))
        existing = c.fetchone()
        if existing:
            flash("You already have a reservation for this book.", "info")
            return redirect(url_for('book_detail', book_id=book_id))

        # Get queue position
        c.execute("SELECT COUNT(*) FROM reservations WHERE bookID=? AND status='pending'", (book_id,))
        queue_pos = c.fetchone()[0] + 1

        # Create reservation
        c.execute("""
            INSERT INTO reservations (userID, bookID, queue_position)
            VALUES (?, ?, ?)
        """, (user_id, book_id, queue_pos))
        conn.commit()

    flash(f"Reservation successful! Your queue position is #{queue_pos}.", "success")
    return redirect(url_for('book_detail', book_id=book_id))

# ----------------RESERVATION MANAGEMENT---------------------
@app.route('/reservations')
@role_required(['librarian'])
def manage_reservations():
    with get_db() as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("""
            SELECT r.reservationID, u.firstName || ' ' || u.lastName AS userName,
                   b.title, r.status, r.queue_position, r.created_at
            FROM reservations r
            JOIN users u ON r.userID = u.userID
            JOIN books b ON r.bookID = b.bookID
            ORDER BY b.title, r.queue_position
        """)
        reservations = c.fetchall()

    return render_template('reservations.html', reservations=reservations)

# ---------------- APPROVE / REJECT USERS ----------------
@app.post('/approve_user/<int:user_id>')
def approve_user(user_id):
    with get_db() as conn:
        c = conn.cursor()
        c.execute("UPDATE users SET status='approved' WHERE userID=?", (user_id,))
        conn.commit()
    flash("User approved successfully!", "success")
    return redirect(url_for('admin_panel'))


@app.post('/reject_user/<int:user_id>')
def reject_user(user_id):
    with get_db() as conn:
        c = conn.cursor()
        c.execute("UPDATE users SET status='rejected' WHERE userID=?", (user_id,))
        conn.commit()
    flash("User rejected.", "info")
    return redirect(url_for('admin_panel'))

#----------------------DELETE USER---------------------------
@app.post('/delete_user/<int:user_id>')
def delete_user(user_id):
    with get_db() as conn:
        c = conn.cursor()
        # Remove role links first (foreign key constraint)
        c.execute("DELETE FROM user_roles WHERE userID=?", (user_id,))
        # Then remove the user
        c.execute("DELETE FROM users WHERE userID=?", (user_id,))
        conn.commit()
    flash("User has been de-provisioned (deleted).", "info")
    return redirect(url_for('admin_panel'))

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for('login'))


# ---------------- RUN ----------------
if __name__ == '__main__':
    app.run(debug=True)