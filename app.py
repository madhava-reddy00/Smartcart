from flask import (
    Flask,
    render_template,
    request,
    redirect,
    session,
    flash,
    make_response
)
from flask_mail import Mail, Message
import mysql.connector
import bcrypt
import random
import config
import time
import os
import traceback
import razorpay

from werkzeug.utils import secure_filename
from utils.pdf_generator import generate_pdf
from xhtml2pdf import pisa


app = Flask(__name__)
app.secret_key = config.secret_key


# =========================================================
# EMAIL CONFIGURATION
# =========================================================

app.config['MAIL_SERVER'] = config.MAIL_SERVER
app.config['MAIL_PORT'] = config.MAIL_PORT
app.config['MAIL_USE_TLS'] = config.MAIL_USE_TLS
app.config['MAIL_USERNAME'] = config.MAIL_USERNAME
app.config['MAIL_PASSWORD'] = config.MAIL_PASSWORD

mail = Mail(app)


# =========================================================
# DATABASE CONNECTION
# =========================================================

def get_db_connection():
    return mysql.connector.connect(
        host=config.host,
        user=config.user,
        password=config.password,
        database=config.db
    )


# =========================================================
# PRODUCT IMAGE UPLOAD CONFIGURATION
# =========================================================

UPLOAD_FOLDER = 'static/uploads/product_images'

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

os.makedirs(
    os.path.join(app.root_path, UPLOAD_FOLDER),
    exist_ok=True
)


# =========================================================
# ADMIN PROFILE IMAGE UPLOAD CONFIGURATION
# =========================================================

ADMIN_UPLOAD_FOLDER = 'static/uploads/admin_profiles'

app.config['ADMIN_UPLOAD_FOLDER'] = ADMIN_UPLOAD_FOLDER

os.makedirs(
    os.path.join(app.root_path, ADMIN_UPLOAD_FOLDER),
    exist_ok=True
)


# =========================================================
# RAZORPAY
# =========================================================

razorpay_client = razorpay.Client(
    auth=(
        config.RAZORPAY_KEY_ID,
        config.RAZORPAY_KEY_SECRET
    )
)


# =========================================================
# ROUTE 1: ADMIN SIGNUP
# =========================================================

@app.route('/admin-signup', methods=['GET', 'POST'])
def admin_signup():

    if request.method == "GET":
        return render_template("admin/admin_signup.html")

    name = request.form.get(
        'name',
        ''
    ).strip()

    email = request.form.get(
        'email',
        ''
    ).strip()

    if not name or not email:
        flash(
            "Please enter name and email.",
            "danger"
        )
        return redirect('/admin-signup')

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT admin_id
            FROM admin
            WHERE email = %s
            """,
            (email,)
        )

        existing_admin = cursor.fetchone()

        if existing_admin:

            flash(
                "This email is already registered. Please login instead.",
                "danger"
            )

            return redirect('/admin-signup')

        session['signup_name'] = name
        session['signup_email'] = email

        otp = random.randint(
            100000,
            999999
        )

        session['otp'] = otp

        message = Message(
            subject="SmartCart Admin OTP",
            sender=config.MAIL_USERNAME,
            recipients=[email]
        )

        message.body = (
            f"Your OTP for SmartCart Admin Registration is: {otp}"
        )

        mail.send(message)

        flash(
            "OTP sent to your email!",
            "success"
        )

        return redirect('/verify-otp')

    except Exception as e:

        app.logger.error(
            "Admin signup error: %s",
            str(e)
        )

        flash(
            "Unable to send OTP. Please try again.",
            "danger"
        )

        return redirect('/admin-signup')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# ROUTE 2: ADMIN OTP PAGE
# =========================================================

@app.route('/verify-otp', methods=['GET'])
def verify_otp_get():

    return render_template(
        "admin/verify_otp.html"
    )


# =========================================================
# ROUTE 3: VERIFY ADMIN OTP
# =========================================================

@app.route('/verify-otp', methods=['POST'])
def verify_otp_post():

    user_otp = request.form.get(
        'otp',
        ''
    ).strip()

    password = request.form.get(
        'password',
        ''
    )

    if str(
        session.get('otp')
    ) != str(user_otp):

        flash(
            "Invalid OTP. Try again!",
            "danger"
        )

        return redirect('/verify-otp')

    if not session.get(
        'signup_name'
    ) or not session.get(
        'signup_email'
    ):

        flash(
            "Signup session expired. Please register again.",
            "danger"
        )

        return redirect('/admin-signup')

    hashed_password = bcrypt.hashpw(
        password.encode('utf-8'),
        bcrypt.gensalt()
    )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO admin (
                name,
                email,
                password
            )
            VALUES (%s, %s, %s)
            """,
            (
                session['signup_name'],
                session['signup_email'],
                hashed_password
            )
        )

        conn.commit()

        session.pop(
            'otp',
            None
        )

        session.pop(
            'signup_name',
            None
        )

        session.pop(
            'signup_email',
            None
        )

        flash(
            "Admin Registered Successfully! Please login.",
            "success"
        )

        return redirect('/admin-login')

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "Admin registration error: %s",
            str(e)
        )

        flash(
            "Unable to complete registration. Please try again.",
            "danger"
        )

        return redirect('/verify-otp')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# ROUTE 4: ADMIN LOGIN
# =========================================================

@app.route(
    '/admin-login',
    methods=['GET', 'POST']
)
def admin_login():

    if request.method == "GET":

        return render_template(
            "admin/admin_login.html"
        )

    email = request.form.get(
        'email',
        ''
    ).strip()

    password = request.form.get(
        'password',
        ''
    )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                admin_id,
                name,
                email,
                password
            FROM admin
            WHERE email = %s
            """,
            (email,)
        )

        admin = cursor.fetchone()

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()

    if not admin:

        flash(
            "Invalid email or password.",
            "danger"
        )

        return redirect('/admin-login')

    stored_password = admin['password']

    if isinstance(
        stored_password,
        str
    ):

        stored_password = stored_password.encode(
            'utf-8'
        )

    if not bcrypt.checkpw(
        password.encode('utf-8'),
        stored_password
    ):

        flash(
            "Invalid email or password.",
            "danger"
        )

        return redirect('/admin-login')

    session['admin_logged_in'] = True
    session['admin_id'] = admin['admin_id']
    session['admin_name'] = admin['name']
    session['admin_email'] = admin['email']

    return redirect('/admin-dashboard')


# =========================================================
# ROUTE 5: ADMIN DASHBOARD
# =========================================================

@app.route('/admin-dashboard')
def admin_dashboard():

    if not session.get(
        'admin_logged_in'
    ):

        flash(
            "Please login first.",
            "warning"
        )

        return redirect('/admin-login')

    return render_template(
        "admin/admin_dashboard.html",
        admin_name=session.get(
            'admin_name'
        ),
        admin_email=session.get(
            'admin_email'
        )
    )


# =========================================================
# ROUTE 6: ADMIN LOGOUT
# =========================================================

@app.route('/admin-logout')
def admin_logout():

    session.pop(
        'admin_logged_in',
        None
    )

    session.pop(
        'admin_id',
        None
    )

    session.pop(
        'admin_name',
        None
    )

    session.pop(
        'admin_email',
        None
    )

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect('/admin-login')


# =========================================================
# ROUTE 7: ADD ITEM PAGE
# =========================================================

@app.route(
    '/admin/add-item',
    methods=['GET']
)
def add_item_page():

    if 'admin_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/admin-login')

    return render_template(
        "admin/add_item.html"
    )


# =========================================================
# ROUTE 8: ADD PRODUCT
# =========================================================

@app.route(
    '/admin/add-item',
    methods=['POST']
)
def add_item():

    if 'admin_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/admin-login')

    name = request.form.get(
        'name',
        ''
    ).strip()

    description = request.form.get(
        'description',
        ''
    ).strip()

    category = request.form.get(
        'category',
        ''
    ).strip()

    price = request.form.get(
        'price',
        ''
    )

    image_file = request.files.get(
        'image'
    )

    if not image_file or image_file.filename == "":

        flash(
            "Please upload a product image!",
            "danger"
        )

        return redirect('/admin/add-item')

    filename = secure_filename(
        image_file.filename
    )

    image_path = os.path.join(
        app.config['UPLOAD_FOLDER'],
        filename
    )

    image_file.save(
        image_path
    )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO products (
                name,
                description,
                category,
                price,
                image
            )
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                name,
                description,
                category,
                price,
                filename
            )
        )

        conn.commit()

        flash(
            "Product added successfully!",
            "success"
        )

        return redirect('/admin/add-item')

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "Add product error: %s",
            str(e)
        )

        flash(
            "Unable to add product.",
            "danger"
        )

        return redirect('/admin/add-item')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# ROUTE 10: VIEW PRODUCT
# =========================================================

@app.route(
    '/admin/view-item/<int:item_id>'
)
def view_item(item_id):

    if 'admin_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/admin-login')

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM products
        WHERE product_id = %s
        """,
        (item_id,)
    )

    product = cursor.fetchone()

    cursor.close()
    conn.close()

    if not product:

        flash(
            "Product not found!",
            "danger"
        )

        return redirect('/admin/item-list')

    return render_template(
        "admin/view_item.html",
        product=product
    )


# =========================================================
# ROUTE 11: UPDATE PRODUCT PAGE
# =========================================================

@app.route(
    '/admin/update-item/<int:item_id>',
    methods=['GET']
)
def update_item_page(item_id):

    if 'admin_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/admin-login')

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM products
        WHERE product_id = %s
        """,
        (item_id,)
    )

    product = cursor.fetchone()

    cursor.close()
    conn.close()

    if not product:

        flash(
            "Product not found!",
            "danger"
        )

        return redirect('/admin/item-list')

    return render_template(
        "admin/update_item.html",
        product=product
    )


# =========================================================
# ROUTE 12: UPDATE PRODUCT
# =========================================================

# =================================================================
# ROUTE 12: UPDATE PRODUCT
# =================================================================

@app.route('/admin/update-item/<int:item_id>', methods=['POST'])
def update_item(item_id):

    # -------------------------------------------------------------
    # CHECK ADMIN LOGIN
    # -------------------------------------------------------------
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = None
    cursor = None

    try:

        # ---------------------------------------------------------
        # GET FORM DATA
        # ---------------------------------------------------------
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        category = request.form.get('category', '').strip()
        price = request.form.get('price', '').strip()

        # Uploaded image
        new_image = request.files.get('image')

        # ---------------------------------------------------------
        # BASIC VALIDATION
        # ---------------------------------------------------------
        if not name:
            flash("Product name is required.", "danger")
            return redirect(f'/admin/update-item/{item_id}')

        if not description:
            flash("Product description is required.", "danger")
            return redirect(f'/admin/update-item/{item_id}')

        if not category:
            flash("Product category is required.", "danger")
            return redirect(f'/admin/update-item/{item_id}')

        if not price:
            flash("Product price is required.", "danger")
            return redirect(f'/admin/update-item/{item_id}')

        try:
            price_value = float(price)

            if price_value < 0:
                flash("Product price cannot be negative.", "danger")
                return redirect(f'/admin/update-item/{item_id}')

        except ValueError:
            flash("Please enter a valid product price.", "danger")
            return redirect(f'/admin/update-item/{item_id}')

        # ---------------------------------------------------------
        # DATABASE CONNECTION
        # ---------------------------------------------------------
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # ---------------------------------------------------------
        # GET CURRENT PRODUCT
        # ---------------------------------------------------------
        cursor.execute(
            """
            SELECT product_id, name, description, category, price, image
            FROM products
            WHERE product_id = %s
            """,
            (item_id,)
        )

        product = cursor.fetchone()

        if not product:
            flash("Product not found.", "danger")
            return redirect('/admin/item-list')

        old_image_name = product.get('image')

        # ---------------------------------------------------------
        # DEFAULT = KEEP OLD IMAGE
        # ---------------------------------------------------------
        final_image_name = old_image_name
        new_image_path = None

        # ---------------------------------------------------------
        # PROCESS NEW IMAGE
        # ---------------------------------------------------------
        if new_image and new_image.filename:

            from werkzeug.utils import secure_filename
            import uuid
            import os

            original_filename = secure_filename(new_image.filename)

            if not original_filename:
                flash("Invalid image filename.", "danger")
                return redirect(f'/admin/update-item/{item_id}')

            # Get extension
            file_extension = os.path.splitext(original_filename)[1].lower()

            # Allowed extensions
            allowed_extensions = {
                '.jpg',
                '.jpeg',
                '.png',
                '.gif',
                '.webp'
            }

            if file_extension not in allowed_extensions:
                flash(
                    "Invalid image format. Use JPG, JPEG, PNG, GIF or WEBP.",
                    "danger"
                )
                return redirect(f'/admin/update-item/{item_id}')

            # -----------------------------------------------------
            # GENERATE UNIQUE FILENAME
            # -----------------------------------------------------
            unique_filename = (
                f"product_{item_id}_"
                f"{uuid.uuid4().hex}"
                f"{file_extension}"
            )

            # -----------------------------------------------------
            # MAKE SURE UPLOAD DIRECTORY EXISTS
            # -----------------------------------------------------
            upload_folder = os.path.join(
                app.root_path,
                app.config['UPLOAD_FOLDER']
            )

            os.makedirs(upload_folder, exist_ok=True)

            # -----------------------------------------------------
            # NEW IMAGE FULL PATH
            # -----------------------------------------------------
            new_image_path = os.path.join(
                upload_folder,
                unique_filename
            )

            # -----------------------------------------------------
            # SAVE NEW IMAGE
            # -----------------------------------------------------
            new_image.save(new_image_path)

            # Database stores filename only
            final_image_name = unique_filename

        # ---------------------------------------------------------
        # UPDATE DATABASE
        # ---------------------------------------------------------
        cursor.execute(
            """
            UPDATE products
            SET
                name = %s,
                description = %s,
                category = %s,
                price = %s,
                image = %s
            WHERE product_id = %s
            """,
            (
                name,
                description,
                category,
                price_value,
                final_image_name,
                item_id
            )
        )

        # Check if database changed
        if cursor.rowcount == 0:

            # Delete newly uploaded image because DB update failed
            if new_image_path and os.path.exists(new_image_path):
                try:
                    os.remove(new_image_path)
                except OSError:
                    pass

            conn.rollback()

            flash(
                "No changes were made to the product.",
                "warning"
            )

            return redirect(
                f'/admin/update-item/{item_id}'
            )

        # ---------------------------------------------------------
        # COMMIT DATABASE
        # ---------------------------------------------------------
        conn.commit()

        # ---------------------------------------------------------
        # DELETE OLD IMAGE ONLY AFTER SUCCESSFUL DB UPDATE
        # ---------------------------------------------------------
        if new_image_path and old_image_name:

            old_image_path = os.path.join(
                app.root_path,
                app.config['UPLOAD_FOLDER'],
                old_image_name
            )

            if os.path.exists(old_image_path):

                try:
                    os.remove(old_image_path)

                except OSError as image_error:

                    app.logger.warning(
                        "Old product image could not be deleted: %s",
                        image_error
                    )

        # ---------------------------------------------------------
        # SUCCESS
        # ---------------------------------------------------------
        flash(
            "Product updated successfully!",
            "success"
        )

        return redirect('/admin/item-list')

    except Exception as e:

        # ---------------------------------------------------------
        # ROLLBACK
        # ---------------------------------------------------------
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass

        # ---------------------------------------------------------
        # LOG ERROR
        # ---------------------------------------------------------
        app.logger.exception(
            "Error updating product %s: %s",
            item_id,
            e
        )

        flash(
            "Unable to update product. Please try again.",
            "danger"
        )

        return redirect(
            f'/admin/update-item/{item_id}'
        )

    finally:

        # ---------------------------------------------------------
        # CLOSE CURSOR
        # ---------------------------------------------------------
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass

        # ---------------------------------------------------------
        # CLOSE DATABASE
        # ---------------------------------------------------------
        if conn:
            try:
                conn.close()
            except Exception:
                pass

# =========================================================
# ROUTE 13: DELETE PRODUCT
# =========================================================

# =================================================================
# ROUTE: DELETE PRODUCT
# Safe delete:
# - Product with no order history -> delete completely
# - Product already used in an order -> do not delete
# - Image is deleted only after DB deletion succeeds
# =================================================================

@app.route('/admin/delete-item/<int:item_id>')
def delete_item(item_id):

    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = None
    cursor = None

    try:

        # ---------------------------------------------------------
        # 1. Database connection
        # ---------------------------------------------------------

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)


        # ---------------------------------------------------------
        # 2. Get product
        # ---------------------------------------------------------

        cursor.execute(
            """
            SELECT product_id, name, image
            FROM products
            WHERE product_id = %s
            """,
            (item_id,)
        )

        product = cursor.fetchone()


        if not product:

            flash(
                "Product not found.",
                "danger"
            )

            return redirect('/admin/item-list')


        image_name = product.get('image')
        product_name = product.get('name', 'this product')


        # ---------------------------------------------------------
        # 3. Check whether this product is already used in orders
        # ---------------------------------------------------------

        cursor.execute(
            """
            SELECT COUNT(*) AS order_count
            FROM order_items
            WHERE product_id = %s
            """,
            (item_id,)
        )

        order_reference = cursor.fetchone()

        order_count = int(
            order_reference['order_count']
        )


        # ---------------------------------------------------------
        # 4. Do NOT delete product if order history exists
        # ---------------------------------------------------------

        if order_count > 0:

            flash(
                f'Cannot delete "{product_name}" because it is already '
                f'linked to {order_count} order item(s). '
                f'Keeping it protects existing orders and invoices.',
                "warning"
            )

            return redirect('/admin/item-list')


        # ---------------------------------------------------------
        # 5. Delete product from database
        # ---------------------------------------------------------

        cursor.execute(
            """
            DELETE FROM products
            WHERE product_id = %s
            """,
            (item_id,)
        )


        # ---------------------------------------------------------
        # 6. Check whether database actually deleted the row
        # ---------------------------------------------------------

        if cursor.rowcount == 0:

            conn.rollback()

            flash(
                "Product could not be deleted.",
                "danger"
            )

            return redirect('/admin/item-list')


        # ---------------------------------------------------------
        # 7. Commit database deletion first
        # ---------------------------------------------------------

        conn.commit()


        # ---------------------------------------------------------
        # 8. Delete image ONLY after successful DB deletion
        # ---------------------------------------------------------

        if image_name:

            image_path = os.path.join(
                app.config['UPLOAD_FOLDER'],
                image_name
            )

            if os.path.exists(image_path):

                try:

                    os.remove(image_path)

                except OSError as image_error:

                    # Product is already deleted from DB.
                    # Image cleanup failure should not undo DB deletion.

                    app.logger.warning(
                        "Product deleted but image could not be removed: %s",
                        image_error
                    )


        # ---------------------------------------------------------
        # 9. Success message
        # ---------------------------------------------------------

        flash(
            f'Product "{product_name}" deleted successfully.',
            "success"
        )

        return redirect('/admin/item-list')


    # -------------------------------------------------------------
    # Database error
    # -------------------------------------------------------------

    except Exception as e:

        if conn:
            try:
                conn.rollback()
            except Exception:
                pass


        app.logger.exception(
            "Error deleting product %s",
            item_id
        )


        flash(
            "Unable to delete product. Please try again.",
            "danger"
        )

        return redirect('/admin/item-list')


    # -------------------------------------------------------------
    # Always close database resources
    # -------------------------------------------------------------

    finally:

        if cursor:

            try:
                cursor.close()
            except Exception:
                pass


        if conn:

            try:
                conn.close()
            except Exception:
                pass


# =========================================================
# ROUTE: ADMIN PRODUCT LIST
# =========================================================

@app.route('/admin/item-list')
def item_list():

    if 'admin_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/admin-login')

    search = request.args.get(
        'search',
        ''
    ).strip()

    category_filter = request.args.get(
        'category',
        ''
    ).strip()

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT DISTINCT category
        FROM products
        """
    )

    categories = cursor.fetchall()

    query = """
        SELECT *
        FROM products
        WHERE 1 = 1
    """

    params = []

    if search:

        query += " AND name LIKE %s"

        params.append(
            "%" + search + "%"
        )

    if category_filter:

        query += " AND category = %s"

        params.append(
            category_filter
        )

    cursor.execute(
        query,
        params
    )

    products = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        "admin/item_list.html",
        products=products,
        categories=categories
    )


# =========================================================
# ADMIN PROFILE
# =========================================================

@app.route(
    '/admin/profile',
    methods=['GET']
)
def admin_profile():

    if 'admin_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/admin-login')

    admin_id = session['admin_id']

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM admin
        WHERE admin_id = %s
        """,
        (admin_id,)
    )

    admin = cursor.fetchone()

    cursor.close()
    conn.close()

    return render_template(
        "admin/admin_profile.html",
        admin=admin
    )


# =========================================================
# ADMIN PROFILE UPDATE
# =========================================================

@app.route(
    '/admin/profile',
    methods=['POST']
)
def admin_profile_update():

    if 'admin_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/admin-login')

    admin_id = session['admin_id']

    name = request.form.get(
        'name',
        ''
    ).strip()

    email = request.form.get(
        'email',
        ''
    ).strip()

    new_password = request.form.get(
        'password',
        ''
    )

    new_image = request.files.get(
        'profile_image'
    )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT *
            FROM admin
            WHERE admin_id = %s
            """,
            (admin_id,)
        )

        admin = cursor.fetchone()

        if not admin:

            flash(
                "Admin account not found.",
                "danger"
            )

            return redirect('/admin/profile')

        old_image_name = admin.get(
            'profile_image'
        )

        if new_password:

            hashed_password = bcrypt.hashpw(
                new_password.encode('utf-8'),
                bcrypt.gensalt()
            )

        else:

            hashed_password = admin['password']

        if new_image and new_image.filename != "":

            new_filename = secure_filename(
                new_image.filename
            )

            image_path = os.path.join(
                app.config['ADMIN_UPLOAD_FOLDER'],
                new_filename
            )

            new_image.save(
                image_path
            )

            if old_image_name:

                old_image_path = os.path.join(
                    app.config['ADMIN_UPLOAD_FOLDER'],
                    old_image_name
                )

                if os.path.exists(
                    old_image_path
                ):
                    os.remove(
                        old_image_path
                    )

            final_image_name = new_filename

        else:

            final_image_name = old_image_name

        cursor.execute(
            """
            UPDATE admin

            SET
                name = %s,
                email = %s,
                password = %s,
                profile_image = %s

            WHERE admin_id = %s
            """,
            (
                name,
                email,
                hashed_password,
                final_image_name,
                admin_id
            )
        )

        conn.commit()

        session['admin_name'] = name
        session['admin_email'] = email

        flash(
            "Profile updated successfully!",
            "success"
        )

        return redirect('/admin/profile')

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "Admin profile update error: %s",
            str(e)
        )

        flash(
            "Unable to update profile.",
            "danger"
        )

        return redirect('/admin/profile')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# USER REGISTRATION
# =========================================================

@app.route(
    '/user-register',
    methods=['GET', 'POST']
)
def user_register():

    if request.method == 'GET':

        return render_template(
            "user/user_register.html"
        )

    name = request.form.get(
        'name',
        ''
    ).strip()

    email = request.form.get(
        'email',
        ''
    ).strip()

    password = request.form.get(
        'password',
        ''
    )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT *
            FROM users
            WHERE email = %s
            """,
            (email,)
        )

        existing_user = cursor.fetchone()

        if existing_user:

            flash(
                "Email already registered! Please login.",
                "danger"
            )

            return redirect('/user-register')

        hashed_password = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt()
        )

        cursor.execute(
            """
            INSERT INTO users (
                name,
                email,
                password
            )
            VALUES (%s, %s, %s)
            """,
            (
                name,
                email,
                hashed_password
            )
        )

        conn.commit()

        flash(
            "Registration successful! Please login.",
            "success"
        )

        return redirect('/user-login')

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "User registration error: %s",
            str(e)
        )

        flash(
            "Unable to complete registration.",
            "danger"
        )

        return redirect('/user-register')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# USER LOGIN
# =========================================================

@app.route(
    '/user-login',
    methods=['GET', 'POST']
)
def user_login():

    if request.method == 'GET':

        return render_template(
            "user/user_login.html"
        )

    email = request.form.get(
        'email',
        ''
    ).strip()

    password = request.form.get(
        'password',
        ''
    )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT *
            FROM users
            WHERE email = %s
            """,
            (email,)
        )

        user = cursor.fetchone()

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()

    if not user:

        flash(
            "Email not found! Please register.",
            "danger"
        )

        return redirect('/user-login')

    stored_password = user['password']

    if isinstance(
        stored_password,
        str
    ):

        stored_password = stored_password.encode(
            'utf-8'
        )

    if not bcrypt.checkpw(
        password.encode('utf-8'),
        stored_password
    ):

        flash(
            "Incorrect password!",
            "danger"
        )

        return redirect('/user-login')

    session['user_id'] = user['user_id']
    session['user_name'] = user['name']
    session['user_email'] = user['email']

    flash(
        "Login successful!",
        "success"
    )

    return redirect('/user-dashboard')


# =========================================================
# FORGOT PASSWORD
# =========================================================

@app.route(
    '/forgot-password',
    methods=['GET', 'POST']
)
def forgot_password():

    if request.method == 'POST':

        email = request.form.get(
            'email',
            ''
        ).strip().lower()

        if not email:

            flash(
                'Please enter your email address.',
                'error'
            )

            return redirect('/forgot-password')

        db = None
        cursor = None

        try:

            db = get_db_connection()

            cursor = db.cursor(
                dictionary=True
            )

            cursor.execute(
                """
                SELECT
                    user_id,
                    name,
                    email

                FROM users

                WHERE email = %s
                """,
                (email,)
            )

            user = cursor.fetchone()

            if not user:

                flash(
                    'No account was found with this email address.',
                    'error'
                )

                return redirect('/forgot-password')

            otp = str(
                random.randint(
                    100000,
                    999999
                )
            )

            session['forgot_email'] = email
            session['forgot_otp'] = otp
            session['forgot_otp_created_at'] = time.time()
            session['forgot_otp_attempts'] = 0

            message = Message(
                subject='SmartCart Password Reset OTP',
                sender=config.MAIL_USERNAME,
                recipients=[email]
            )

            message.body = f"""
Hello {user['name']},

We received a request to reset your SmartCart password.

Your OTP is:

{otp}

This OTP is valid for 30 seconds.

If you did not request a password reset, please ignore this email.

Regards,
SmartCart Team
"""

            mail.send(message)

            flash(
                'OTP has been sent to your registered email address.',
                'success'
            )

            return redirect(
                '/verify-forgot-otp'
            )

        except Exception as e:

            app.logger.error(
                "Forgot password error: %s",
                str(e)
            )

            flash(
                'Unable to send OTP. Please try again.',
                'error'
            )

            return redirect('/forgot-password')

        finally:

            if cursor:
                cursor.close()

            if db:
                db.close()

    return render_template(
        'user/forgot_password.html'
    )


# =========================================================
# VERIFY FORGOT OTP
# =========================================================

@app.route(
    '/verify-forgot-otp',
    methods=['GET', 'POST']
)
def verify_forgot_otp():

    if (
        'forgot_email' not in session
        or
        'forgot_otp' not in session
    ):

        flash(
            'Please request a password reset first.',
            'warning'
        )

        return redirect('/forgot-password')

    if request.method == 'POST':

        entered_otp = request.form.get(
            'otp',
            ''
        ).strip()

        attempts = (
            session.get(
                'forgot_otp_attempts',
                0
            )
            + 1
        )

        session['forgot_otp_attempts'] = attempts

        if attempts > 5:

            session.pop(
                'forgot_otp',
                None
            )

            session.pop(
                'forgot_otp_created_at',
                None
            )

            session.pop(
                'forgot_otp_attempts',
                None
            )

            flash(
                'Too many incorrect attempts. Please request a new OTP.',
                'error'
            )

            return redirect('/forgot-password')

        created_at = session.get(
            'forgot_otp_created_at'
        )

        if not created_at:

            flash(
                'OTP session expired. Please request a new OTP.',
                'error'
            )

            return redirect('/forgot-password')

        if time.time() - created_at >= 30:

            session.pop(
                'forgot_otp',
                None
            )

            session.pop(
                'forgot_otp_created_at',
                None
            )

            session.pop(
                'forgot_otp_attempts',
                None
            )

            flash(
                'OTP has expired. Please request a new OTP.',
                'error'
            )

            return redirect('/forgot-password')

        if entered_otp != session.get(
            'forgot_otp'
        ):

            flash(
                'Invalid OTP. Please try again.',
                'error'
            )

            return redirect(
                '/verify-forgot-otp'
            )

        session['forgot_otp_verified'] = True

        session.pop(
            'forgot_otp',
            None
        )

        session.pop(
            'forgot_otp_created_at',
            None
        )

        session.pop(
            'forgot_otp_attempts',
            None
        )

        flash(
            'OTP verified successfully.',
            'success'
        )

        return redirect('/reset-password')

    return render_template(
        'user/verify_otp.html'
    )


# =========================================================
# RESET PASSWORD
# =========================================================

@app.route(
    '/reset-password',
    methods=['GET', 'POST']
)
def reset_password():

    if not session.get(
        'forgot_otp_verified'
    ):

        flash(
            'Please verify the OTP first.',
            'warning'
        )

        return redirect('/forgot-password')

    email = session.get(
        'forgot_email'
    )

    if not email:

        flash(
            'Password reset session has expired.',
            'error'
        )

        return redirect('/forgot-password')

    if request.method == 'POST':

        password = request.form.get(
            'password',
            ''
        )

        confirm_password = request.form.get(
            'confirm_password',
            ''
        )

        if len(password) < 8:

            flash(
                'Password must contain at least 8 characters.',
                'error'
            )

            return redirect('/reset-password')

        if password != confirm_password:

            flash(
                'Passwords do not match.',
                'error'
            )

            return redirect('/reset-password')

        db = None
        cursor = None

        try:

            hashed_password = bcrypt.hashpw(
                password.encode('utf-8'),
                bcrypt.gensalt()
            ).decode('utf-8')

            db = get_db_connection()

            cursor = db.cursor()

            cursor.execute(
                """
                UPDATE users
                SET password = %s
                WHERE email = %s
                """,
                (
                    hashed_password,
                    email
                )
            )

            db.commit()

            session.pop(
                'forgot_email',
                None
            )

            session.pop(
                'forgot_otp_verified',
                None
            )

            flash(
                'Password reset successfully. Please login.',
                'success'
            )

            return redirect('/user-login')

        except Exception as e:

            if db:
                db.rollback()

            app.logger.error(
                "Reset password error: %s",
                str(e)
            )

            flash(
                'Unable to update password. Please try again.',
                'error'
            )

            return redirect('/reset-password')

        finally:

            if cursor:
                cursor.close()

            if db:
                db.close()

    return render_template(
        'user/reset_password.html'
    )


# =========================================================
# USER DASHBOARD
# =========================================================

@app.route('/user-dashboard')
def user_dashboard():

    if 'user_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/user-login')

    return render_template(
        "user/user_home.html",
        user_name=session.get(
            'user_name'
        )
    )


# =========================================================
# USER LOGOUT
# =========================================================

@app.route('/user-logout')
def user_logout():

    session.pop(
        'user_id',
        None
    )

    session.pop(
        'user_name',
        None
    )

    session.pop(
        'user_email',
        None
    )

    flash(
        "Logged out successfully!",
        "success"
    )

    return redirect('/user-login')


# =========================================================
# USER PRODUCTS
# =========================================================

@app.route('/user/products')
def user_products():

    if 'user_id' not in session:

        flash(
            "Please login to view products!",
            "danger"
        )

        return redirect('/user-login')

    search = request.args.get(
        'search',
        ''
    ).strip()

    category_filter = request.args.get(
        'category',
        ''
    ).strip()

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT DISTINCT category
        FROM products
        """
    )

    categories = cursor.fetchall()

    query = """
        SELECT *
        FROM products
        WHERE 1 = 1
    """

    params = []

    if search:

        query += " AND name LIKE %s"

        params.append(
            "%" + search + "%"
        )

    if category_filter:

        query += " AND category = %s"

        params.append(
            category_filter
        )

    cursor.execute(
        query,
        params
    )

    products = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        "user/user_products.html",
        products=products,
        categories=categories
    )


# =========================================================
# USER PRODUCT DETAILS
# =========================================================

@app.route(
    '/user/product/<int:product_id>'
)
def user_product_details(product_id):

    if 'user_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/user-login')

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM products
        WHERE product_id = %s
        """,
        (product_id,)
    )

    product = cursor.fetchone()

    cursor.close()
    conn.close()

    if not product:

        flash(
            "Product not found!",
            "danger"
        )

        return redirect('/user/products')

    return render_template(
        "user/product_details.html",
        product=product
    )


# =========================================================
# ADD TO CART
# =========================================================

@app.route(
    '/user/add-to-cart/<int:product_id>'
)
def add_to_cart(product_id):

    if 'user_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/user-login')

    if 'cart' not in session:

        session['cart'] = {}

    cart = session['cart']

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM products
        WHERE product_id = %s
        """,
        (product_id,)
    )

    product = cursor.fetchone()

    cursor.close()
    conn.close()

    if not product:

        flash(
            "Product not found.",
            "danger"
        )

        return redirect(
            request.referrer or
            '/user/products'
        )

    pid = str(product_id)

    if pid in cart:

        cart[pid]['quantity'] += 1

    else:

        cart[pid] = {
            'name': product['name'],
            'price': float(product['price']),
            'image': product['image'],
            'quantity': 1
        }

    session['cart'] = cart

    flash(
        "Item added to cart!",
        "success"
    )

    return redirect(
        request.referrer or
        '/user/products'
    )


# =========================================================
# VIEW CART
# =========================================================

@app.route('/user/cart')
def view_cart():

    if 'user_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/user-login')

    cart = session.get(
        'cart',
        {}
    )

    grand_total = sum(
        item['price'] * item['quantity']
        for item in cart.values()
    )

    return render_template(
        "user/cart.html",
        cart=cart,
        grand_total=grand_total
    )


# =========================================================
# INCREASE QUANTITY
# =========================================================

@app.route(
    '/user/cart/increase/<pid>'
)
def increase_quantity(pid):

    cart = session.get(
        'cart',
        {}
    )

    if pid in cart:

        cart[pid]['quantity'] += 1

    session['cart'] = cart

    return redirect('/user/cart')


# =========================================================
# DECREASE QUANTITY
# =========================================================

@app.route(
    '/user/cart/decrease/<pid>'
)
def decrease_quantity(pid):

    cart = session.get(
        'cart',
        {}
    )

    if pid in cart:

        cart[pid]['quantity'] -= 1

        if cart[pid]['quantity'] <= 0:

            cart.pop(pid)

    session['cart'] = cart

    return redirect('/user/cart')


# =========================================================
# REMOVE ITEM
# =========================================================

@app.route(
    '/user/cart/remove/<pid>'
)
def remove_from_cart(pid):

    cart = session.get(
        'cart',
        {}
    )

    if pid in cart:

        cart.pop(pid)

    session['cart'] = cart

    flash(
        "Item removed!",
        "success"
    )

    return redirect('/user/cart')


# =========================================================
# AJAX ADD TO CART
# =========================================================

@app.route(
    '/user/add-to-cart-ajax/<int:product_id>'
)
def add_to_cart_ajax(product_id):

    if 'user_id' not in session:

        return {
            "error": "not_logged_in"
        }, 401

    if 'cart' not in session:

        session['cart'] = {}

    cart = session['cart']

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM products
        WHERE product_id = %s
        """,
        (product_id,)
    )

    product = cursor.fetchone()

    cursor.close()
    conn.close()

    if not product:

        return {
            "error": "Product not found"
        }, 404

    pid = str(product_id)

    if pid in cart:

        cart[pid]['quantity'] += 1

    else:

        cart[pid] = {
            'name': product['name'],
            'price': float(product['price']),
            'image': product['image'],
            'quantity': 1
        }

    session['cart'] = cart

    return {
        "message": "Item added to cart!",
        "cart_count": len(cart)
    }


# =========================================================
# ADDRESS
# =========================================================

@app.route(
    '/user/address',
    methods=['GET', 'POST']
)
def address():

    if 'user_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/user-login')

    if request.method == 'POST':

        name = request.form.get(
            'name',
            ''
        )

        phone = request.form.get(
            'phone',
            ''
        )

        street = request.form.get(
            'street',
            ''
        )

        city = request.form.get(
            'city',
            ''
        )

        state = request.form.get(
            'state',
            ''
        )

        pincode = request.form.get(
            'pincode',
            ''
        )

        session['address'] = {
            'name': name,
            'phone': phone,
            'street': street,
            'city': city,
            'state': state,
            'pincode': pincode
        }

        flash(
            "Address saved successfully!",
            "success"
        )

        return redirect('/user/pay')

    return render_template(
        "user/address.html"
    )


# =========================================================
# CREATE RAZORPAY ORDER
# =========================================================

@app.route('/user/pay')
def user_pay():

    if 'user_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/user-login')

    cart = session.get(
        'cart',
        {}
    )

    if not cart:

        flash(
            "Your cart is empty!",
            "danger"
        )

        return redirect('/user/products')

    total_amount = sum(
        item['price'] * item['quantity']
        for item in cart.values()
    )

    razorpay_amount = int(
        total_amount * 100
    )

    razorpay_order = razorpay_client.order.create(
        {
            "amount": razorpay_amount,
            "currency": "INR",
            "payment_capture": "1"
        }
    )

    session['razorpay_order_id'] = (
        razorpay_order['id']
    )

    return render_template(
        "user/payment.html",
        amount=total_amount,
        key_id=config.RAZORPAY_KEY_ID,
        order_id=razorpay_order['id']
    )


# =========================================================
# PAYMENT SUCCESS
# =========================================================

@app.route('/payment-success')
def payment_success():

    payment_id = request.args.get(
        'payment_id'
    )

    order_id = request.args.get(
        'order_id'
    )

    if not payment_id:

        flash(
            "Payment failed!",
            "danger"
        )

        return redirect('/user/cart')

    return render_template(
        "user/payment_success.html",
        payment_id=payment_id,
        order_id=order_id
    )


# =========================================================
# VERIFY PAYMENT
# =========================================================

@app.route(
    '/verify-payment',
    methods=['POST']
)
def verify_payment():

    if 'user_id' not in session:

        flash(
            "Please login to complete the payment.",
            "danger"
        )

        return redirect('/user-login')

    razorpay_payment_id = request.form.get(
        'razorpay_payment_id'
    )

    razorpay_order_id = request.form.get(
        'razorpay_order_id'
    )

    razorpay_signature = request.form.get(
        'razorpay_signature'
    )

    if not (
        razorpay_payment_id
        and razorpay_order_id
        and razorpay_signature
    ):

        flash(
            "Payment verification failed (missing data).",
            "danger"
        )

        return redirect('/user/cart')

    payload = {
        'razorpay_order_id': razorpay_order_id,
        'razorpay_payment_id': razorpay_payment_id,
        'razorpay_signature': razorpay_signature
    }

    try:

        razorpay_client.utility.verify_payment_signature(
            payload
        )

    except Exception as e:

        app.logger.error(
            "Razorpay signature verification failed: %s",
            str(e)
        )

        flash(
            "Payment verification failed. Please contact support.",
            "danger"
        )

        return redirect('/user/cart')

    user_id = session['user_id']

    cart = session.get(
        'cart',
        {}
    )

    if not cart:

        flash(
            "Cart is empty. Cannot create order.",
            "danger"
        )

        return redirect('/user/products')

    total_amount = sum(
        item['price'] * item['quantity']
        for item in cart.values()
    )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor()

        address_data = session.get(
            'address',
            {}
        )

        customer_name = address_data.get(
            'name',
            ''
        )

        customer_phone = address_data.get(
            'phone',
            ''
        )

        delivery_street = address_data.get(
            'street',
            ''
        )

        delivery_city = address_data.get(
            'city',
            ''
        )

        delivery_state = address_data.get(
            'state',
            ''
        )

        delivery_pincode = address_data.get(
            'pincode',
            ''
        )

        cursor.execute(
            """
            INSERT INTO orders (
                user_id,
                razorpay_order_id,
                razorpay_payment_id,
                amount,
                payment_status,
                order_status,
                customer_name,
                customer_phone,
                delivery_street,
                delivery_city,
                delivery_state,
                delivery_pincode
            )

            VALUES (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                user_id,
                razorpay_order_id,
                razorpay_payment_id,
                total_amount,
                'paid',
                'Placed',
                customer_name,
                customer_phone,
                delivery_street,
                delivery_city,
                delivery_state,
                delivery_pincode
            )
        )

        order_db_id = cursor.lastrowid

        # Every new item starts with Not Requested

        for pid_str, item in cart.items():

            product_id = int(pid_str)

            cursor.execute(
                """
                INSERT INTO order_items (
                    order_id,
                    product_id,
                    product_name,
                    quantity,
                    price,
                    return_status
                )

                VALUES (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s
                )
                """,
                (
                    order_db_id,
                    product_id,
                    item['name'],
                    item['quantity'],
                    item['price'],
                    'Not Requested'
                )
            )

        conn.commit()

        session.pop(
            'cart',
            None
        )

        session.pop(
            'razorpay_order_id',
            None
        )

        flash(
            "Payment successful and order placed!",
            "success"
        )

        return redirect(
            f"/user/order-success/{order_db_id}"
        )

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "Order storage failed: %s\n%s",
            str(e),
            traceback.format_exc()
        )

        flash(
            "There was an error saving your order. Contact support.",
            "danger"
        )

        return redirect('/user/cart')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# ORDER SUCCESS
# =========================================================

@app.route(
    '/user/order-success/<int:order_db_id>'
)
def order_success(order_db_id):

    if 'user_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/user-login')

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM orders
        WHERE order_id = %s
          AND user_id = %s
        """,
        (
            order_db_id,
            session['user_id']
        )
    )

    order = cursor.fetchone()

    cursor.execute(
        """
        SELECT *
        FROM order_items
        WHERE order_id = %s
        ORDER BY id ASC
        """,
        (
            order_db_id,
        )
    )

    items = cursor.fetchall()

    cursor.close()
    conn.close()

    if not order:

        flash(
            "Order not found.",
            "danger"
        )

        return redirect('/user/products')

    return render_template(
        "user/order_success.html",
        order=order,
        items=items
    )


# =========================================================
# USER MY ORDERS
# =========================================================

@app.route('/user/my-orders')
def my_orders():

    if 'user_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/user-login')

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                *,
                TRIM(
                    COALESCE(
                        order_status,
                        'Placed'
                    )
                ) AS clean_order_status

            FROM orders

            WHERE user_id = %s

            ORDER BY created_at DESC
            """,
            (
                session['user_id'],
            )
        )

        orders = cursor.fetchall()

        for order in orders:

            order['order_status'] = (
                order.get(
                    'clean_order_status'
                )
                or 'Placed'
            )

        order_items_by_order = {
            order['order_id']: []
            for order in orders
        }

        if orders:

            order_ids = [
                order['order_id']
                for order in orders
            ]

            placeholders = ','.join(
                ['%s'] * len(order_ids)
            )

            query = f"""
                SELECT
                    id,
                    order_id,
                    product_id,
                    product_name,
                    quantity,
                    price,

                    CASE
                        WHEN return_status IS NULL
                             OR TRIM(return_status) = ''
                        THEN 'Not Requested'
                        ELSE TRIM(return_status)
                    END AS return_status,

                    return_reason,
                    return_requested_at

                FROM order_items

                WHERE order_id IN ({placeholders})

                ORDER BY id ASC
            """

            cursor.execute(
                query,
                order_ids
            )

            items = cursor.fetchall()

            for item in items:

                item['return_status'] = (
                    item.get(
                        'return_status'
                    )
                    or 'Not Requested'
                )

                order_items_by_order.setdefault(
                    item['order_id'],
                    []
                ).append(
                    item
                )

        return render_template(
            "user/my_orders.html",
            orders=orders,
            order_items_by_order=order_items_by_order
        )

    except Exception as e:

        app.logger.error(
            "My orders error: %s",
            str(e)
        )

        flash(
            "Unable to load your orders. Please try again.",
            "danger"
        )

        return redirect('/user-dashboard')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# CANCEL ORDER
# =========================================================

@app.route(
    '/user/cancel-order/<int:order_id>',
    methods=['POST']
)
def cancel_order(order_id):

    if 'user_id' not in session:

        flash(
            "Please login first.",
            "danger"
        )

        return redirect('/user-login')

    user_id = session['user_id']

    cancellation_reason = request.form.get(
        'cancellation_reason',
        ''
    ).strip()

    if not cancellation_reason:

        flash(
            "Please provide a cancellation reason.",
            "danger"
        )

        return redirect('/user/my-orders')

    if len(cancellation_reason) < 5:

        flash(
            "Cancellation reason must contain at least 5 characters.",
            "danger"
        )

        return redirect('/user/my-orders')

    if len(cancellation_reason) > 500:

        flash(
            "Cancellation reason cannot exceed 500 characters.",
            "danger"
        )

        return redirect('/user/my-orders')

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                order_id,
                order_status

            FROM orders

            WHERE order_id = %s
              AND user_id = %s
            """,
            (
                order_id,
                user_id
            )
        )

        order = cursor.fetchone()

        if not order:

            flash(
                "Order not found or you do not have permission to access it.",
                "danger"
            )

            return redirect('/user/my-orders')

        order_status = (
            order['order_status'] or ''
        ).strip()

        if order_status not in [
            'Placed',
            'Processing'
        ]:

            flash(
                "This order cannot be cancelled at its current status.",
                "warning"
            )

            return redirect('/user/my-orders')

        cursor.execute(
            """
            UPDATE orders

            SET
                order_status = 'Cancelled',
                cancellation_reason = %s,
                cancelled_by = 'User',
                cancelled_at = NOW()

            WHERE order_id = %s
              AND user_id = %s
            """,
            (
                cancellation_reason,
                order_id,
                user_id
            )
        )

        conn.commit()

        flash(
            f"Order #{order_id} has been cancelled successfully.",
            "success"
        )

        return redirect('/user/my-orders')

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "Order cancellation error: %s",
            str(e)
        )

        flash(
            "Unable to cancel the order. Please try again.",
            "danger"
        )

        return redirect('/user/my-orders')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# USER REQUEST RETURN
# =========================================================

@app.route(
    '/user/order/<int:order_id>/return/<int:order_item_id>',
    methods=['POST']
)
def request_return(
    order_id,
    order_item_id
):

    if 'user_id' not in session:

        flash(
            "Please login first.",
            "danger"
        )

        return redirect('/user-login')

    user_id = session['user_id']

    return_reason = request.form.get(
        'return_reason',
        ''
    ).strip()

    if not return_reason:

        flash(
            "Please provide a reason for returning the product.",
            "danger"
        )

        return redirect('/user/my-orders')

    if len(return_reason) < 5:

        flash(
            "Return reason must contain at least 5 characters.",
            "danger"
        )

        return redirect('/user/my-orders')

    if len(return_reason) > 500:

        flash(
            "Return reason cannot exceed 500 characters.",
            "danger"
        )

        return redirect('/user/my-orders')

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                order_id,

                TRIM(
                    COALESCE(
                        order_status,
                        'Placed'
                    )
                ) AS order_status

            FROM orders

            WHERE order_id = %s
              AND user_id = %s
            """,
            (
                order_id,
                user_id
            )
        )

        order = cursor.fetchone()

        if not order:

            flash(
                "Order not found or you do not have permission to access it.",
                "danger"
            )

            return redirect('/user/my-orders')

        order_status = (
            order['order_status']
            or 'Placed'
        ).strip()

        allowed_order_statuses = [
            'Shipped',
            'Out for Delivery',
            'Delivered'
        ]

        if order_status not in allowed_order_statuses:

            flash(
                "This product cannot be returned at the current order status.",
                "warning"
            )

            return redirect('/user/my-orders')

        cursor.execute(
            """
            SELECT
                id,
                order_id,
                product_id,
                product_name,
                quantity,

                CASE

                    WHEN return_status IS NULL
                         OR TRIM(return_status) = ''

                    THEN 'Not Requested'

                    ELSE TRIM(return_status)

                END AS return_status

            FROM order_items

            WHERE id = %s
              AND order_id = %s
            """,
            (
                order_item_id,
                order_id
            )
        )

        item = cursor.fetchone()

        if not item:

            flash(
                "Order item not found.",
                "danger"
            )

            return redirect('/user/my-orders')

        current_return_status = (
            item['return_status']
            or 'Not Requested'
        ).strip()

        if current_return_status not in [
            '',
            'Not Requested'
        ]:

            flash(
                "A return request already exists for this product.",
                "warning"
            )

            return redirect('/user/my-orders')

        cursor.execute(
            """
            UPDATE order_items

            SET
                return_status = %s,
                return_reason = %s,
                return_requested_at = NOW()

            WHERE id = %s
              AND order_id = %s
            """,
            (
                'Return Requested',
                return_reason,
                order_item_id,
                order_id
            )
        )

        conn.commit()

        flash(
            f"Return request submitted for {item['product_name']}.",
            "success"
        )

        return redirect('/user/my-orders')

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "Return request error: %s",
            str(e)
        )

        flash(
            "Unable to submit the return request. Please try again.",
            "danger"
        )

        return redirect('/user/my-orders')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# ADMIN ORDERS LIST
#
# UPDATED:
# Loads order-level information AND return information
# from order_items.
# =========================================================

@app.route('/admin/orders')
def admin_orders():

    if 'admin_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/admin-login')

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # GET ALL ORDERS
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                o.order_id,
                o.user_id,
                o.customer_name,
                o.customer_phone,
                o.amount,
                o.payment_status,
                o.order_status,
                o.created_at

            FROM orders o

            ORDER BY o.created_at DESC
            """
        )

        orders = cursor.fetchall()

        # -------------------------------------------------
        # GET RETURN REQUESTS
        #
        # Only return-requested items are loaded here.
        # -------------------------------------------------

        return_requests_by_order = {
            order['order_id']: []
            for order in orders
        }

        if orders:

            order_ids = [
                order['order_id']
                for order in orders
            ]

            placeholders = ','.join(
                ['%s'] * len(order_ids)
            )

            return_query = f"""
                SELECT
                    id,
                    order_id,
                    product_id,
                    product_name,
                    quantity,

                    CASE
                        WHEN return_status IS NULL
                             OR TRIM(return_status) = ''
                        THEN 'Not Requested'
                        ELSE TRIM(return_status)
                    END AS return_status,

                    return_reason,
                    return_requested_at

                FROM order_items

                WHERE order_id IN (
                    {placeholders}
                )

                  AND return_status IS NOT NULL

                  AND TRIM(return_status) <> ''

                  AND TRIM(return_status) <> 'Not Requested'

                ORDER BY
                    return_requested_at DESC,
                    id ASC
            """

            cursor.execute(
                return_query,
                order_ids
            )

            return_items = cursor.fetchall()

            for item in return_items:

                return_requests_by_order.setdefault(
                    item['order_id'],
                    []
                ).append(
                    item
                )

        return render_template(
            "admin/admin_orders.html",
            orders=orders,
            return_requests_by_order=return_requests_by_order
        )

    except Exception as e:

        app.logger.error(
            "Admin orders error: %s",
            str(e)
        )

        flash(
            "Unable to load orders.",
            "danger"
        )

        return redirect('/admin-dashboard')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# ADMIN ORDER DETAILS
# =========================================================

@app.route(
    '/admin/order/<int:order_id>'
)
def admin_order_details(order_id):

    if 'admin_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/admin-login')

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                o.*,

                u.name AS customer_user_name,

                u.email AS customer_email

            FROM orders o

            LEFT JOIN users u
                ON o.user_id = u.user_id

            WHERE o.order_id = %s
            """,
            (order_id,)
        )

        order = cursor.fetchone()

        if not order:

            flash(
                "Order not found!",
                "danger"
            )

            return redirect('/admin/orders')

        cursor.execute(
            """
            SELECT
                id,
                order_id,
                product_id,
                product_name,
                quantity,
                price,

                CASE
                    WHEN return_status IS NULL
                         OR TRIM(return_status) = ''
                    THEN 'Not Requested'
                    ELSE TRIM(return_status)
                END AS return_status,

                return_reason,
                return_requested_at

            FROM order_items

            WHERE order_id = %s

            ORDER BY id ASC
            """,
            (order_id,)
        )

        items = cursor.fetchall()

        return render_template(
            "admin/admin_order_details.html",
            order=order,
            items=items
        )

    except Exception as e:

        app.logger.error(
            "Admin order details error: %s",
            str(e)
        )

        flash(
            "Unable to load order details.",
            "danger"
        )

        return redirect('/admin/orders')

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# ADMIN UPDATE ORDER STATUS
# =========================================================

@app.route(
    '/admin/order/update-status/<int:order_id>',
    methods=['POST']
)
def update_order_status(order_id):

    if 'admin_id' not in session:

        flash(
            "Please login first!",
            "danger"
        )

        return redirect('/admin-login')

    new_status = request.form.get(
        'order_status',
        ''
    ).strip()

    allowed_statuses = [
        'Placed',
        'Processing',
        'Shipped',
        'Out for Delivery',
        'Delivered',
        'Cancelled'
    ]

    if new_status not in allowed_statuses:

        flash(
            "Invalid order status.",
            "danger"
        )

        return redirect(
            f'/admin/order/{order_id}'
        )

    conn = None
    cursor = None

    try:

        conn = get_db_connection()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                order_id
            FROM orders
            WHERE order_id = %s
            """,
            (order_id,)
        )

        order = cursor.fetchone()

        if not order:

            flash(
                "Order not found!",
                "danger"
            )

            return redirect('/admin/orders')

        cursor.execute(
            """
            UPDATE orders

            SET order_status = %s

            WHERE order_id = %s
            """,
            (
                new_status,
                order_id
            )
        )

        conn.commit()

        flash(
            f"Order #{order_id} status updated to {new_status}.",
            "success"
        )

        return redirect(
            f'/admin/order/{order_id}'
        )

    except Exception as e:

        if conn:
            conn.rollback()

        app.logger.error(
            "Order status update error: %s",
            str(e)
        )

        flash(
            "Unable to update order status.",
            "danger"
        )

        return redirect(
            f'/admin/order/{order_id}'
        )

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================================================
# DOWNLOAD INVOICE
# =========================================================

@app.route(
    "/user/download-invoice/<int:order_id>"
)
def download_invoice(order_id):

    if 'user_id' not in session:

        flash(
            "Please login!",
            "danger"
        )

        return redirect('/user-login')

    conn = get_db_connection()

    cursor = conn.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT *
        FROM orders

        WHERE order_id = %s
          AND user_id = %s
        """,
        (
            order_id,
            session['user_id']
        )
    )

    order = cursor.fetchone()

    cursor.execute(
        """
        SELECT *
        FROM order_items

        WHERE order_id = %s

        ORDER BY id ASC
        """,
        (
            order_id,
        )
    )

    items = cursor.fetchall()

    cursor.close()
    conn.close()

    if not order:

        flash(
            "Order not found.",
            "danger"
        )

        return redirect('/user/my-orders')

    html = render_template(
        "user/invoice.html",
        order=order,
        items=items
    )

    pdf = generate_pdf(
        html
    )

    if not pdf:

        flash(
            "Error generating PDF",
            "danger"
        )

        return redirect('/user/my-orders')

    response = make_response(
        pdf.getvalue()
    )

    response.headers[
        'Content-Type'
    ] = 'application/pdf'

    response.headers[
        'Content-Disposition'
    ] = (
        f"attachment; "
        f"filename=invoice_{order_id}.pdf"
    )

    return response


# =========================================================
# RUN APP
# =========================================================

if __name__ == '__main__':

    app.run(
        debug=True
    )