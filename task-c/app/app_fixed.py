# app_fixed.py
# Hardened version of the Week 2 shop app.
#
# Fixes compared with app.py:
#   - All SQL uses parameterised queries (no f-string SQL -> no SQL injection)
#   - HTML is rendered with Jinja templates, which auto-escape user data (no XSS)
#   - Login state is stored in a signed Flask session, not a plain "username" cookie
#   - Passwords are hashed (werkzeug) instead of stored in plaintext
#   - SECRET_KEY comes from the environment, not hardcoded in source
#   - debug mode is off by default
#   - Session cookie is HttpOnly + SameSite (+ Secure when SESSION_COOKIE_SECURE=1)
#   - Edit/delete require the product's owner or an admin
#   - Delete is POST-only (a GET link could be triggered by another site)

import os
import sqlite3
from markupsafe import Markup
from flask import (Flask, request, redirect, url_for, flash, session,
                   render_template_string, get_flashed_messages)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Set SECRET_KEY in the environment for real use. The random fallback keeps the
# source free of secrets, but sessions reset whenever the app restarts.
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
)


def get_db_connection():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn


def get_current_user(conn):
    """Return the logged-in user row, or None."""
    username = session.get('username')
    if not username:
        return None
    return conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()


def can_manage(user, product):
    return bool(user) and (user['is_admin'] or user['username'] == product['seller_name'])


# ---------------------------------------------------------------- templates
LAYOUT = """
<!DOCTYPE html>
<html>
<head>
    <title>{{ title }}</title>
    <link rel="stylesheet" href="{{ url_for('static', filename='css/style.css') }}">
</head>
<body>
    <nav>
        <a href="{{ url_for('home') }}">Home</a> |
        <a href="{{ url_for('about') }}">About</a>
        {% if user %}
            | <a href="{{ url_for('logout') }}">Logout</a>
            {% if user['is_admin'] %}| <a href="{{ url_for('admin_panel') }}">Admin Panel</a>{% endif %}
            {% if user['is_seller'] or user['is_admin'] %}
                | <a href="{{ url_for('add_product') }}">Add a Product</a>
            {% else %}
                | <a href="{{ url_for('become_seller') }}">Become a Seller</a>
            {% endif %}
        {% else %}
            | <a href="{{ url_for('login') }}">Login</a>
            | <a href="{{ url_for('register') }}">Register</a>
        {% endif %}
    </nav>
    {% for message in flashes %}<p><em>{{ message }}</em></p>{% endfor %}
    <hr>
    {{ body }}
</body>
</html>
"""


def page(title, body_template, user=None, **ctx):
    # The body is rendered first with auto-escaping on, then dropped into the layout.
    body = Markup(render_template_string(body_template, user=user, **ctx))
    return render_template_string(
        LAYOUT, title=title, body=body, user=user,
        flashes=get_flashed_messages())


# ------------------------------------------------------------------- routes
@app.route('/')
def home():
    conn = get_db_connection()
    user = get_current_user(conn)
    products = conn.execute('SELECT * FROM products').fetchall()
    conn.close()

    return page("My Shop", """
        <h1>Welcome to My Shop{% if user %}, {{ user['username'] }}{% endif %}!</h1>
        <h2>Products</h2>
        {% for p in products %}
        <div>
            <h2><a href="{{ url_for('product_page', product_id=p['id']) }}">{{ p['name'] }}</a></h2>
            <p><strong>Price:</strong> £{{ p['price'] }} | <strong>Seller:</strong> {{ p['seller_name'] }}</p>
            <p>{{ p['description'] }}</p>
        </div>
        <hr>
        {% endfor %}
    """, user=user, products=products)


@app.route('/about')
def about():
    conn = get_db_connection()
    user = get_current_user(conn)
    conn.close()
    return page("About Us", """
        <h1>About Our Shop</h1>
        <p>This is the page where we talk about ourselves.</p>
        <a href="{{ url_for('home') }}">Go back home</a>
    """, user=user)


@app.route('/register', methods=('GET', 'POST'))
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for('register'))

        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, generate_password_hash(password)))
            conn.commit()
        except sqlite3.IntegrityError:
            flash("Username already exists. Please choose another.")
            return redirect(url_for('register'))
        finally:
            conn.close()

        flash("Registration successful! Please log in.")
        return redirect(url_for('login'))

    return page("Register", """
        <h1>Register for an Account</h1>
        <form method="post">
            <label for="username">Username</label>
            <input type="text" name="username" id="username" required><br>
            <label for="password">Password</label>
            <input type="password" name="password" id="password" required><br>
            <button type="submit">Register</button>
        </form>
    """)


@app.route('/login', methods=('GET', 'POST'))
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user['password'], password):
            session.clear()
            session['username'] = user['username']
            return redirect(url_for('home'))

        flash('Incorrect username or password.')
        return redirect(url_for('login'))

    return page("Login", """
        <h1>Login</h1>
        <form method="post">
            <label for="username">Username</label>
            <input type="text" name="username" id="username" required><br>
            <label for="password">Password</label>
            <input type="password" name="password" id="password" required><br>
            <button type="submit">Login</button>
        </form>
    """)


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.')
    return redirect(url_for('login'))


@app.route('/become_seller', methods=('GET', 'POST'))
def become_seller():
    conn = get_db_connection()
    user = get_current_user(conn)
    if not user:
        conn.close()
        flash("You must be logged in to do this.")
        return redirect(url_for('login'))

    if request.method == 'POST':
        conn.execute("UPDATE users SET is_seller = 1 WHERE username = ?",
                     (user['username'],))
        conn.commit()
        conn.close()
        flash("Congratulations, you are now a seller!")
        return redirect(url_for('home'))

    conn.close()
    return page("Become a Seller", """
        <h1>Become a Seller</h1>
        <p>Click the button below to upgrade your account to a seller account.</p>
        <form method="post"><button type="submit">Become a Seller</button></form>
        <br><a href="{{ url_for('home') }}">Go back</a>
    """, user=user)


@app.route('/add', methods=('GET', 'POST'))
def add_product():
    conn = get_db_connection()
    user = get_current_user(conn)
    if not user:
        conn.close()
        flash("You need to be logged in.")
        return redirect(url_for('login'))

    if not (user['is_seller'] or user['is_admin']):
        conn.close()
        flash("You must be a seller or admin to add products.")
        return redirect(url_for('home'))

    if request.method == 'POST':
        name = request.form['name']
        description = request.form['description']
        try:
            price = float(request.form['price'])
        except ValueError:
            conn.close()
            flash("Price must be a number.")
            return redirect(url_for('add_product'))

        conn.execute(
            "INSERT INTO products (name, price, description, seller_name) "
            "VALUES (?, ?, ?, ?)",
            (name, price, description, user['username']))
        conn.commit()
        conn.close()
        flash("Product listed successfully!")
        return redirect(url_for('home'))

    conn.close()
    return page("List a Product", """
        <h1>List a New Product</h1>
        <form method="post">
            <label for="name">Product Name</label>
            <input type="text" name="name" id="name" required><br>
            <label for="price">Price</label>
            <input type="number" step="0.01" name="price" id="price" required><br>
            <label for="description">Description</label>
            <textarea name="description" id="description" required></textarea><br>
            <button type="submit">List Product</button>
        </form>
        <br><a href="{{ url_for('home') }}">Cancel</a>
    """, user=user)


@app.route('/edit/<int:product_id>', methods=('GET', 'POST'))
def edit_product(product_id):
    conn = get_db_connection()
    user = get_current_user(conn)
    if not user:
        conn.close()
        flash("You need to be logged in.")
        return redirect(url_for('login'))

    product = conn.execute(
        "SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        conn.close()
        flash("Product not found.")
        return redirect(url_for('home'))

    if not can_manage(user, product):
        conn.close()
        flash("You can only manage your own products.")
        return redirect(url_for('home'))

    if request.method == 'POST':
        name = request.form['name']
        description = request.form['description']
        try:
            price = float(request.form['price'])
        except ValueError:
            conn.close()
            flash("Price must be a number.")
            return redirect(url_for('edit_product', product_id=product_id))

        conn.execute(
            "UPDATE products SET name = ?, price = ?, description = ? WHERE id = ?",
            (name, price, description, product_id))
        conn.commit()
        conn.close()
        flash("Product updated successfully!")
        return redirect(url_for('home'))

    conn.close()
    return page("Edit Product", """
        <h1>Edit Product: {{ product['name'] }}</h1>
        <form method="post">
            <label for="name">Product Name</label>
            <input type="text" name="name" id="name" value="{{ product['name'] }}" required><br>
            <label for="price">Price</label>
            <input type="number" step="0.01" name="price" id="price" value="{{ product['price'] }}" required><br>
            <label for="description">Description</label>
            <textarea name="description" id="description" required>{{ product['description'] }}</textarea><br>
            <button type="submit">Save Changes</button>
        </form>
        <br><a href="{{ url_for('home') }}">Cancel</a>
    """, user=user, product=product)


@app.route('/delete/<int:product_id>', methods=('POST',))
def delete_product(product_id):
    conn = get_db_connection()
    user = get_current_user(conn)
    if not user:
        conn.close()
        flash("You need to be logged in.")
        return redirect(url_for('login'))

    product = conn.execute(
        "SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product or not can_manage(user, product):
        conn.close()
        flash("You can only delete your own products.")
        return redirect(url_for('home'))

    conn.execute("DELETE FROM products WHERE id = ?", (product_id,))
    conn.commit()
    conn.close()
    flash("Product deleted successfully.")
    return redirect(url_for('home'))


@app.route('/product/<int:product_id>', methods=('GET', 'POST'))
def product_page(product_id):
    conn = get_db_connection()
    user = get_current_user(conn)

    if request.method == 'POST':
        if not user:
            conn.close()
            flash("You must be logged in to leave a review.")
            return redirect(url_for('login'))

        conn.execute(
            "INSERT INTO reviews (product_id, author_name, comment) VALUES (?, ?, ?)",
            (product_id, user['username'], request.form['comment']))
        conn.commit()
        conn.close()
        flash("Your review has been submitted!")
        return redirect(url_for('product_page', product_id=product_id))

    product = conn.execute(
        "SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    reviews = conn.execute(
        "SELECT * FROM reviews WHERE product_id = ?", (product_id,)).fetchall()
    conn.close()

    if not product:
        flash("Product not found.")
        return redirect(url_for('home'))

    return page(product['name'], """
        <h1>{{ product['name'] }}</h1>
        <p><strong>Price:</strong> £{{ product['price'] }}</p>
        <p><strong>Seller:</strong> {{ product['seller_name'] }}</p>
        <p>{{ product['description'] }}</p>

        {% if can_edit %}
        <p>
            <a href="{{ url_for('edit_product', product_id=product['id']) }}">Edit Product</a>
        </p>
        <form method="post" action="{{ url_for('delete_product', product_id=product['id']) }}">
            <button type="submit">Delete Product</button>
        </form>
        {% endif %}

        <hr>
        <h2>Reviews</h2>
        {% for r in reviews %}
            <p><strong>{{ r['author_name'] }}:</strong> {{ r['comment'] }}</p>
        {% else %}
            <p>No reviews yet.</p>
        {% endfor %}

        {% if user %}
        <h3>Leave a Review</h3>
        <form method="post">
            <textarea name="comment" required></textarea><br>
            <button type="submit">Submit Review</button>
        </form>
        {% endif %}
        <br><a href="{{ url_for('home') }}">Back to Home</a>
    """, user=user, product=product, reviews=reviews,
        can_edit=can_manage(user, product))


@app.route('/admin')
def admin_panel():
    conn = get_db_connection()
    user = get_current_user(conn)
    if not user:
        conn.close()
        flash("You must be logged in to view this page.")
        return redirect(url_for('login'))

    if not user['is_admin']:
        conn.close()
        flash("You are not authorised to view this page.")
        return redirect(url_for('home'))

    users = conn.execute('SELECT id, username FROM users').fetchall()
    products = conn.execute('SELECT id, name FROM products').fetchall()
    conn.close()

    return page("Admin Panel", """
        <h1>Admin Panel - Welcome, {{ user['username'] }}</h1>
        <h2>Users</h2>
        <ul>{% for u in users %}<li>{{ u['username'] }}</li>{% endfor %}</ul>
        <h2>All Products</h2>
        <ul>
        {% for p in products %}
            <li>{{ p['name'] }}
                <form method="post" action="{{ url_for('delete_product', product_id=p['id']) }}" style="display:inline">
                    <button type="submit">Delete</button>
                </form>
            </li>
        {% endfor %}
        </ul>
        <br><a href="{{ url_for('home') }}">Back to Home</a>
    """, user=user, users=users, products=products)


if __name__ == '__main__':
    # Debug mode exposes an interactive debugger, so it is opt-in only.
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")