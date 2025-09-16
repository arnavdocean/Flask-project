from flask import (
    Flask, request, render_template, redirect, url_for,
    flash, session
)
from werkzeug.security import generate_password_hash, check_password_hash
import mysql.connector
import re

# ---------------------------
# App & DB Setup
# ---------------------------
app = Flask(__name__)
app.secret_key = "Key1"

db = mysql.connector.connect(
    host="localhost",
    user="root",
    password="root",
    database="flaskdb"
)
cursor = db.cursor()

# ---------------------------
# Helper: Protect routes
# ---------------------------
def login_required(f):
    from functools import wraps
    @wraps(f)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapped
# ---------------------------
# 1. Register
# ---------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')

    username = request.form.get('username')
    password = request.form.get('password')
    confirm = request.form.get('confirm_password')

    # Password format check
    if not re.match(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,16}$", password):
        flash("Password must be 8–16 characters, with at least 1 uppercase, 1 lowercase, 1 number, and 1 special character", "danger")
        return redirect(url_for('register'))

    # Passwords must match
    if password != confirm:
        flash("Passwords do not match", "danger")
        return render_template('register.html')

    # Username must be unique
    cursor.execute("SELECT * FROM logins WHERE username = %s", (username,))
    if cursor.fetchone():
        flash("Username already taken", "danger")
        return render_template('register.html')

    # Hash password and insert into logins
    hashed_pw = generate_password_hash(password)
    cursor.execute(
        "INSERT INTO logins (username, password) VALUES (%s, %s)",
        (username, hashed_pw)
    )
    db.commit()

    new_login_id = cursor.lastrowid  # ID of the new login

    # Create empty profile for this login in users table
    cursor.execute(
        "INSERT INTO users (user_id, name, email, phone) VALUES (%s, %s, %s, %s)",
        (new_login_id, username, '', '')
    )
    db.commit()

    flash("Account created! Please add contact info.", "success")
    return redirect(url_for('add_contact_info', user_id=new_login_id))


# ---------------------------
# Add Contact Info (Step 2)
# ---------------------------
@app.route('/add-contact-info/<int:user_id>', methods=['GET', 'POST'])
@login_required
def add_contact_info(user_id):
    if request.method == 'GET':
        return render_template('add_contact_info.html', user_id=user_id)

    email = request.form.get('email')
    phone = request.form.get('phone')

    # Validate email
    if not re.match(r"^[\w\.-]+@[\w\.-]+\.\w+", email):
        flash("Valid email required", "danger")
        return redirect(url_for('add_contact_info', user_id=user_id))

    # Validate phone
    if not re.match(r"^\+?\d{10,15}$", phone):
        flash("Valid phone required", "danger")
        return redirect(url_for('add_contact_info', user_id=user_id))

    # Update user's record
    cursor.execute(
        "UPDATE users SET email=%s, phone=%s WHERE user_id=%s",
        (email, phone, user_id)
    )
    db.commit()

    flash("Contact info added successfully!", "success")
    return redirect(url_for('index'))




# ---------------------------
# 2. Login
# ---------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html')

    username = request.form.get('username')
    password = request.form.get('password')

    cursor.execute(
        "SELECT login_id, username, password FROM logins WHERE username = %s",
        (username,)
    )
    user = cursor.fetchone()
    if user and check_password_hash(user[2], password):
        session['user_id'] = user[0]
        session['username'] = user[1]

        # Check if user has email and phone filled
        cursor.execute("SELECT email, phone FROM users WHERE user_id = %s", (user[0],))
        contact_info = cursor.fetchone()
        if not contact_info or not contact_info[0] or not contact_info[1]:
            # Redirect to add contact info page
            return redirect(url_for('add_contact_info', user_id=user[0]))

        return redirect(url_for('index'))

    flash("Invalid username or password", "danger")
    return render_template('login.html')




# ---------------------------
# 3. Logout
# ---------------------------
@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for('login'))

# ---------------------------
# 4. Home Page
# ---------------------------
@app.route('/')
@login_required
def index():
    sort_by = request.args.get("sort", "user_id")
    if sort_by not in ["user_id", "name", "email", "phone"]:
        sort_by = "user_id"

    page = int(request.args.get('page', 1))
    per_page = 10
    offset = (page - 1) * per_page

    cursor.execute("SELECT COUNT(*) FROM users")
    total = cursor.fetchone()[0]

    cursor.execute(
        f"SELECT user_id, name, email, phone FROM users ORDER BY {sort_by} LIMIT %s OFFSET %s",
        (per_page, offset)
    )
    users = cursor.fetchall()

    return render_template(
        'index.html',
        users=users,
        username=session.get('username'),
        total_users=total,
        per_page=per_page,
        page=page,
        sort_by=sort_by
    )

# ---------------------------
# 5. Create User
# ---------------------------
@app.route('/create_user', methods=['GET', 'POST'])
@app.route('/create', methods=['GET', 'POST'])
@login_required
def create_user():
    if request.method == 'GET':
        return render_template('create_user.html')

    name = request.form.get('name')
    email = request.form.get('email')
    phone = request.form.get('phone')

    if not re.match(r"^[\w\.-]+@[\w\.-]+\.\w+", email):
        flash("Valid email required", "danger")
        return redirect(url_for('create_user'))

    if not re.match(r"^\+?\d{10,15}$", phone):
        flash("Valid phone required", "danger")
        return redirect(url_for('create_user'))

    cursor.execute(
        "INSERT INTO users (name, email, phone) VALUES (%s, %s, %s)",
        (name, email, phone)
    )
    db.commit()
    flash("User created successfully!", "success")
    return redirect(url_for('index'))

# ---------------------------
# 6. Edit User
# ---------------------------
@app.route('/edit/<int:user_id>', methods=['GET', 'POST'])
@app.route('/update-user/<int:user_id>', methods=['GET', 'POST'])
@login_required
def edit_user(user_id):
    if request.method == 'GET':
        cursor.execute(
            "SELECT user_id, name, email, phone FROM users WHERE user_id = %s", (user_id,)
        )
        user = cursor.fetchone()
        return render_template('edit_user.html', user=user)

    name = request.form.get('name')
    email = request.form.get('email')
    phone = request.form.get('phone')

    if not re.match(r"^[\w\.-]+@[\w\.-]+\.\w+", email):
        flash("Valid email required", "danger")
        return redirect(url_for('edit_user', user_id=user_id))

    if not re.match(r"^\+?\d{10,15}$", phone):
        flash("Valid phone required", "danger")
        return redirect(url_for('edit_user', user_id=user_id))

    cursor.execute(
        "UPDATE users SET name=%s, email=%s, phone=%s WHERE user_id = %s",
        (name, email, phone, user_id)
    )
    db.commit()
    flash("User updated successfully!", "success")
    return redirect(url_for('index'))



# ---------------------------
# 7. Delete User
# ---------------------------
@app.route('/delete-user/<int:user_id>')
@login_required
def delete_user(user_id):
    cursor.execute("DELETE FROM users WHERE user_id = %s", (user_id,))
    db.commit()
    flash("User deleted successfully!", "info")
    return redirect(url_for('index'))

# ---------------------------
# 8. Search
# ---------------------------
@app.route('/search')
@login_required
def search():
    query = request.args.get('query')
    if not query:
        return redirect(url_for('index'))

    cursor.execute(
        "SELECT user_id, name, email, phone FROM users WHERE name LIKE %s OR email LIKE %s OR phone LIKE %s",
        (f"%{query}%", f"%{query}%", f"%{query}%")
    )
    users = cursor.fetchall()

    return render_template('index.html', users=users, username=session.get('username'))

# ---------------------------
# 9. Change Password
# ---------------------------
@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'GET':
        return render_template('change_password.html')

    old_pw = request.form.get('old_password')
    new_pw = request.form.get('new_password')
    confirm = request.form.get('confirm_password')

    if new_pw != confirm:
        flash("New passwords must match", "danger")
        return redirect(url_for('change_password'))

    user_id = session['user_id']
    cursor.execute(
        "SELECT password FROM logins WHERE login_id = %s",
        (user_id,)
    )
    current_hash = cursor.fetchone()[0]

    if not check_password_hash(current_hash, old_pw):
        flash("Old password is incorrect", "danger")
        return render_template('change_password.html')

    new_hash = generate_password_hash(new_pw)
    cursor.execute(
        "UPDATE logins SET password=%s WHERE login_id = %s",
        (new_hash, user_id)
    )
    db.commit()
    flash("Password updated!", "success")
    return redirect(url_for('index'))

# ---------------------------
# 10. Dashboard
# ---------------------------
@app.route('/dashboard')
@login_required
def dashboard():
    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM logins")
    total_accounts = cursor.fetchone()[0]

    return render_template(
        'dashboard.html',
        total_users=total_users,
        total_accounts=total_accounts,
        username=session.get('username')
    )

# ---------------------------
# 11. Profile Page
# ---------------------------
@app.route('/profile')
@login_required
def profile():
    user_id = session['user_id']
    cursor.execute(
        """
        SELECT l.username, u.name, u.email, u.phone
        FROM logins l
        JOIN users u ON l.login_id = u.user_id
        WHERE l.login_id = %s
        """, (user_id,)
    )
    user_info = cursor.fetchone()
    return render_template('profile.html', user=user_info)

# ---------------------------
# 12. Edit Profile
# ---------------------------
@app.route('/edit-profile', methods=['GET', 'POST'])
@login_required
def edit_profile():
    user_id = session['user_id']

    if request.method == 'GET':
        # Fetch current user's details
        cursor.execute(
            "SELECT name, email, phone FROM users WHERE user_id = %s",
            (user_id,)
        )
        user = cursor.fetchone()
        return render_template('edit_profile.html', user=user)

    # Get form data
    name = request.form.get('name')
    email = request.form.get('email')
    phone = request.form.get('phone')

    # Email validation
    if not re.match(r"^[\w\.-]+@[\w\.-]+\.\w+", email):
        flash("Valid email required", "danger")
        return redirect(url_for('edit_profile'))

    # Phone validation
    if not re.match(r"^\+?\d{10,15}$", phone):
        flash("Valid phone required", "danger")
        return redirect(url_for('edit_profile'))

    # Update the user's record
    cursor.execute(
        "UPDATE users SET name=%s, email=%s, phone=%s WHERE user_id = %s",
        (name, email, phone, user_id)
    )
    db.commit()

    flash("Profile updated successfully!", "success")
    return redirect(url_for('profile'))

# ---------------------------
# Create Post
# ---------------------------
@app.route('/create-post', methods=['GET', 'POST'])
@login_required
def create_post():
    if request.method == 'GET':
        return render_template('create_post.html')

    title = request.form.get('title')
    content = request.form.get('content')

    if not title or not content:
        flash("Title and content are required.", "danger")
        return redirect(url_for('create_post'))

    cursor.execute(
        "INSERT INTO posts (user_id, title, content) VALUES (%s, %s, %s)",
        (session['user_id'], title, content)
    )
    db.commit()

    flash("Post created successfully!", "success")
    return redirect(url_for('view_posts'))

# ---------------------------
# View All Posts
# ---------------------------
@app.route('/posts')
@login_required
def view_posts():
    user_id = request.args.get('user_id')
    if user_id:
        cursor.execute("""
            SELECT p.post_id, p.title, p.content, p.created_at, u.name
            FROM posts p
            JOIN users u ON p.user_id = u.user_id
            WHERE p.user_id = %s
            ORDER BY p.created_at DESC
        """, (user_id,))
    else:
        cursor.execute("""
            SELECT p.post_id, p.title, p.content, p.created_at, u.name
            FROM posts p
            JOIN users u ON p.user_id = u.user_id
            ORDER BY p.created_at DESC
        """)
    posts = cursor.fetchall()
    return render_template('posts.html', posts=posts)


# ---------------------------
# View Single Post + Replies
# ---------------------------
@app.route('/post/<int:post_id>', methods=['GET', 'POST'])
@login_required
def view_post(post_id):
    if request.method == 'POST':
        reply_text = request.form.get('reply_text')
        if reply_text:
            cursor.execute(
                "INSERT INTO replies (post_id, user_id, reply_text) VALUES (%s, %s, %s)",
                (post_id, session['user_id'], reply_text)
            )
            db.commit()
            flash("Reply added!", "success")
        return redirect(url_for('view_post', post_id=post_id))

    # Get the post
    cursor.execute("""
        SELECT p.title, p.content, p.created_at, u.name
        FROM posts p
        JOIN users u ON p.user_id = u.user_id
        WHERE p.post_id = %s
    """, (post_id,))
    post = cursor.fetchone()

    # Get replies
    cursor.execute("""
        SELECT r.reply_text, r.created_at, u.name
        FROM replies r
        JOIN users u ON r.user_id = u.user_id
        WHERE r.post_id = %s
        ORDER BY r.created_at ASC
    """, (post_id,))
    replies = cursor.fetchall()

    return render_template('view_post.html', post=post, replies=replies, post_id=post_id)

@app.route('/create-post/<int:user_id>', methods=['GET', 'POST'])
@login_required
def create_post_for_user(user_id):
    if request.method == 'GET':
        return render_template('create_post.html', user_id=user_id)

    title = request.form.get('title')
    content = request.form.get('content')

    if not title or not content:
        flash("Title and content are required.", "danger")
        return redirect(url_for('create_post_for_user', user_id=user_id))

    # Save post for that user_id instead of session user_id
    cursor.execute(
        "INSERT INTO posts (user_id, title, content) VALUES (%s, %s, %s)",
        (user_id, title, content)
    )
    db.commit()

    flash("Post created successfully for that user!", "success")
    return redirect(url_for('view_posts'))


# ---------------------------
# Run the App
# ---------------------------
if __name__ == '__main__':
    app.run(debug=True)
