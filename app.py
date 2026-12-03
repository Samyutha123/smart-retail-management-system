import os
import uuid

from functools import wraps
from dotenv import load_dotenv

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename

from database import get_db_connection


# ==========================================
# STEP 1 - FLASK CONFIGURATION
# ==========================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("FLASK_SECRET_KEY")


# ==========================================
# STEP 2 - PRODUCT IMAGE UPLOAD SETTINGS
# ==========================================

UPLOAD_FOLDER = os.path.join(
    app.root_path,
    "static",
    "uploads"
)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    "png",
    "jpg",
    "jpeg",
    "webp"
}


def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# ==========================================
# STEP 3 - CUSTOMER LOGIN PROTECTION
# ==========================================

def customer_login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "customer_id" not in session:

            flash("Please login first.")

            return redirect(url_for("customer_login"))

        return function(*args, **kwargs)

    return wrapper


# ==========================================
# STEP 4 - HOME PAGE
# ==========================================

@app.route("/")
def home():

    return render_template("index.html")


# ==========================================
# STEP 5 - CUSTOMER REGISTRATION
# ==========================================

@app.route("/customer/register", methods=["GET", "POST"])
def customer_register():

    if request.method == "POST":

        name = request.form["name"].strip()

        email = request.form["email"].strip().lower()

        phone = request.form.get("phone", "").strip()

        password = request.form["password"]

        if not name or not email or not password:

            flash("Please fill in all required fields.")

            return redirect(url_for("customer_register"))

        if len(password) < 8:

            flash("Password must contain at least 8 characters.")

            return redirect(url_for("customer_register"))

        hashed_password = generate_password_hash(password)

        connection = get_db_connection()

        cursor = connection.cursor()

        try:

            query = """
                INSERT INTO customers
                (name, email, password_hash, phone)
                VALUES (%s, %s, %s, %s)
            """

            cursor.execute(
                query,
                (name, email, hashed_password, phone)
            )

            connection.commit()

            flash("Registration successful! Please login.")

            return redirect(url_for("customer_login"))

        except Exception as error:

            connection.rollback()

            print("Customer registration error:", error)

            flash("Registration failed. Email may already exist.")

        finally:

            cursor.close()

            connection.close()

    return render_template("customer_register.html")


# ==========================================
# STEP 6 - CUSTOMER LOGIN
# ==========================================

@app.route("/customer/login", methods=["GET", "POST"])
def customer_login():

    if request.method == "POST":

        email = request.form["email"].strip().lower()

        password = request.form["password"]

        connection = get_db_connection()

        cursor = connection.cursor(dictionary=True)

        try:

            cursor.execute(
                "SELECT * FROM customers WHERE email = %s",
                (email,)
            )

            customer = cursor.fetchone()

            if customer and check_password_hash(
                customer["password_hash"],
                password
            ):

                session.clear()

                session["customer_id"] = customer["customer_id"]

                session["customer_name"] = customer["name"]

                return redirect(url_for("customer_dashboard"))

            flash("Invalid email or password.")

        finally:

            cursor.close()

            connection.close()

    return render_template("customer_login.html")


# ==========================================
# STEP 7 - CUSTOMER DASHBOARD
# ==========================================

@app.route("/customer/dashboard")
@customer_login_required
def customer_dashboard():

    return render_template(
        "customer_dashboard.html",
        name=session["customer_name"]
    )
@app.route("/customer/products")
def customer_products():
    if "customer_id" not in session:
        flash("Please log in as a customer first.", "error")
        return redirect(url_for("customer_login"))

    search_query = request.args.get("search", "").strip()

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    query = """
        SELECT
            p.product_id,
            p.product_name,
            p.brand,
            p.description,
            p.price,
            p.image_filename,
            c.category_name,
            COALESCE(i.stock_quantity, 0) AS stock_quantity,
            sl.aisle_number,
            sl.shelf_number,
            sl.shelf_position
        FROM products p
        LEFT JOIN categories c
            ON p.category_id = c.category_id
        LEFT JOIN inventory i
            ON p.product_id = i.product_id
        LEFT JOIN store_locations sl
            ON p.product_id = sl.product_id
        WHERE p.product_name LIKE %s
           OR p.brand LIKE %s
        ORDER BY p.product_name
    """

    search_pattern = f"%{search_query}%"

    cursor.execute(query, (search_pattern, search_pattern))
    products = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        "customer_products.html",
        products=products,
        search_query=search_query
    )

# ==========================================
# STEP 8 - CUSTOMER LOGOUT
# ==========================================

@app.route("/customer/logout")
def customer_logout():

    session.clear()

    flash("You have logged out successfully.")

    return redirect(url_for("home"))


# ==========================================
# STEP 9 - SALES OWNER LOGIN PROTECTION
# ==========================================

def owner_login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "owner_id" not in session:

            flash("Please login as Sales Owner.")

            return redirect(url_for("owner_login"))

        return function(*args, **kwargs)

    return wrapper


# ==========================================
# STEP 10 - SALES OWNER REGISTRATION
# ==========================================

@app.route("/owner/register", methods=["GET", "POST"])
def owner_register():

    if request.method == "POST":

        name = request.form["name"].strip()

        email = request.form["email"].strip().lower()

        password = request.form["password"]

        if not name or not email or len(password) < 8:

            flash("Please provide valid registration details.")

            return redirect(url_for("owner_register"))

        hashed_password = generate_password_hash(password)

        connection = get_db_connection()

        cursor = connection.cursor()

        try:

            query = """
                INSERT INTO sales_owners
                (name, email, password_hash)
                VALUES (%s, %s, %s)
            """

            cursor.execute(
                query,
                (name, email, hashed_password)
            )

            connection.commit()

            flash("Registration successful! Please login.")

            return redirect(url_for("owner_login"))

        except Exception as error:

            connection.rollback()

            print("Owner registration error:", error)

            flash("Registration failed. Email may already exist.")

        finally:

            cursor.close()

            connection.close()

    return render_template("owner_register.html")


# ==========================================
# STEP 11 - SALES OWNER LOGIN
# ==========================================

@app.route("/owner/login", methods=["GET", "POST"])
def owner_login():

    if request.method == "POST":

        email = request.form["email"].strip().lower()

        password = request.form["password"]

        connection = get_db_connection()

        cursor = connection.cursor(dictionary=True)

        try:

            cursor.execute(
                "SELECT * FROM sales_owners WHERE email = %s",
                (email,)
            )

            owner = cursor.fetchone()

            if owner and check_password_hash(
                owner["password_hash"],
                password
            ):

                session.clear()

                session["owner_id"] = owner["owner_id"]

                session["owner_name"] = owner["name"]

                return redirect(url_for("owner_dashboard"))

            flash("Invalid email or password.")

        finally:

            cursor.close()

            connection.close()

    return render_template("owner_login.html")


# ==========================================
# STEP 12 - SALES OWNER DASHBOARD
# ==========================================

@app.route("/owner/dashboard")
@owner_login_required
def owner_dashboard():

    return render_template(
        "owner_dashboard.html",
        name=session["owner_name"]
    )


# ==========================================
# STEP 13 - SALES OWNER LOGOUT
# ==========================================

@app.route("/owner/logout")
def owner_logout():

    session.clear()

    flash("Logged out successfully.")

    return redirect(url_for("home"))


# ==========================================
# STEP 14 - ADD PRODUCT WITH IMAGE UPLOAD
# ==========================================

@app.route("/owner/products/add", methods=["GET", "POST"])
@owner_login_required
def add_product():

    connection = get_db_connection()

    cursor = connection.cursor(dictionary=True)

    saved_image_path = None

    try:

        if request.method == "POST":

            # Get product details

            product_name = request.form["product_name"].strip()

            category_id = request.form["category_id"]

            brand = request.form.get("brand", "").strip()

            description = request.form.get("description", "").strip()

            try:

                price = float(request.form["price"])

                stock_quantity = int(request.form["stock_quantity"])

            except ValueError:

                flash("Enter a valid price and stock quantity.")

                return redirect(url_for("add_product"))

            aisle = request.form["aisle_number"].strip()

            shelf = request.form["shelf_number"].strip()

            position = request.form["shelf_position"].strip()

            # Validate product details

            if not product_name or not category_id:

                flash("Product name and category are required.")

                return redirect(url_for("add_product"))

            if price <= 0 or stock_quantity < 0:

                flash("Enter a positive price and non-negative stock.")

                return redirect(url_for("add_product"))

            if not aisle or not shelf or not position:

                flash("Please enter all store location details.")

                return redirect(url_for("add_product"))

            # Handle product image

            image = request.files.get("product_image")

            image_filename = None

            if image and image.filename:

                if not allowed_file(image.filename):

                    flash("Upload a JPG, JPEG, PNG or WEBP image.")

                    return redirect(url_for("add_product"))

                original_name = secure_filename(image.filename)

                if not original_name or "." not in original_name:

                    flash("Invalid image filename.")

                    return redirect(url_for("add_product"))

                extension = original_name.rsplit(".", 1)[1].lower()

                image_filename = f"{uuid.uuid4().hex}.{extension}"

                saved_image_path = os.path.join(
                    app.config["UPLOAD_FOLDER"],
                    image_filename
                )

                image.save(saved_image_path)

            try:

                # Insert product

                cursor.execute(
                    """
                    INSERT INTO products
                    (
                        product_name,
                        category_id,
                        brand,
                        description,
                        price,
                        image_filename
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        product_name,
                        int(category_id),
                        brand,
                        description,
                        price,
                        image_filename
                    )
                )

                product_id = cursor.lastrowid

                # Insert inventory

                cursor.execute(
                    """
                    INSERT INTO inventory
                    (product_id, stock_quantity)
                    VALUES (%s, %s)
                    """,
                    (product_id, stock_quantity)
                )

                # Insert store location

                cursor.execute(
                    """
                    INSERT INTO store_locations
                    (
                        product_id,
                        aisle_number,
                        shelf_number,
                        shelf_position
                    )
                    VALUES (%s, %s, %s, %s)
                    """,
                    (product_id, aisle, shelf, position)
                )

                connection.commit()

                flash("Product added successfully!")

                return redirect(url_for("owner_products"))

            except Exception as error:

                connection.rollback()

                # Remove uploaded file if database insertion fails

                if saved_image_path and os.path.exists(saved_image_path):

                    os.remove(saved_image_path)

                print("Product insertion error:", error)

                flash("Unable to add product. Please check the entered details.")

                return redirect(url_for("add_product"))

        # Load categories for dropdown

        cursor.execute(
            "SELECT * FROM categories ORDER BY category_name"
        )

        categories = cursor.fetchall()

        return render_template(
            "add_product.html",
            categories=categories
        )

    finally:

        cursor.close()

        connection.close()


# ==========================================
# STEP 15 - VIEW ALL PRODUCTS
# ==========================================

@app.route("/owner/products")
@owner_login_required
def owner_products():

    connection = get_db_connection()

    cursor = connection.cursor(dictionary=True)

    try:

        query = """
            SELECT
                p.product_id,
                p.product_name,
                p.brand,
                p.price,
                p.image_filename,
                c.category_name,
                COALESCE(i.stock_quantity, 0) AS stock_quantity,
                l.aisle_number,
                l.shelf_number,
                l.shelf_position

            FROM products p

            LEFT JOIN categories c
                ON p.category_id = c.category_id

            LEFT JOIN inventory i
                ON p.product_id = i.product_id

            LEFT JOIN store_locations l
                ON p.product_id = l.product_id

            ORDER BY p.product_id DESC
        """

        cursor.execute(query)

        products = cursor.fetchall()

        return render_template(
            "products.html",
            products=products
        )

    finally:

        cursor.close()

        connection.close()


# ==========================================
# STEP 16 - INVENTORY DASHBOARD
# ==========================================

@app.route("/owner/inventory")
@owner_login_required
def owner_inventory():

    connection = get_db_connection()

    cursor = connection.cursor(dictionary=True)

    try:

        query = """
            SELECT
                p.product_id,
                p.product_name,
                c.category_name,
                COALESCE(i.stock_quantity, 0) AS stock_quantity

            FROM products p

            LEFT JOIN categories c
                ON p.category_id = c.category_id

            LEFT JOIN inventory i
                ON p.product_id = i.product_id

            ORDER BY p.product_name
        """

        cursor.execute(query)

        products = cursor.fetchall()

        total_products = len(products)

        available_products = sum(
            1 for p in products
            if p["stock_quantity"] > 5
        )

        low_stock = sum(
            1 for p in products
            if 1 <= p["stock_quantity"] <= 5
        )

        out_of_stock = sum(
            1 for p in products
            if p["stock_quantity"] == 0
        )

        return render_template(
            "inventory.html",
            products=products,
            total_products=total_products,
            available_products=available_products,
            low_stock=low_stock,
            out_of_stock=out_of_stock
        )

    finally:

        cursor.close()

        connection.close()


# ==========================================
# STEP 17 - UPDATE PRODUCT STOCK
# ==========================================

@app.route(
    "/owner/inventory/update/<int:product_id>",
    methods=["POST"]
)
@owner_login_required
def update_stock(product_id):

    try:

        stock_quantity = int(request.form["stock_quantity"])

        if stock_quantity < 0 or stock_quantity > 1000000:

            flash("Stock must be between 0 and 1,000,000.")

            return redirect(url_for("owner_inventory"))

    except (ValueError, TypeError, KeyError):

        flash("Please enter a valid stock quantity.")

        return redirect(url_for("owner_inventory"))

    connection = get_db_connection()

    cursor = connection.cursor()

    try:

        # Confirm that the product exists

        cursor.execute(
            "SELECT product_id FROM products WHERE product_id = %s",
            (product_id,)
        )

        product = cursor.fetchone()

        if not product:

            flash("Product not found.")

            return redirect(url_for("owner_inventory"))

        # Insert or update inventory

        cursor.execute(
            """
            INSERT INTO inventory
            (product_id, stock_quantity)

            VALUES (%s, %s)

            ON DUPLICATE KEY UPDATE
                stock_quantity = VALUES(stock_quantity)
            """,
            (product_id, stock_quantity)
        )

        connection.commit()

        flash("Product stock updated successfully!")

    except Exception as error:

        connection.rollback()

        print("Inventory update error:", error)

        flash("Unable to update product stock.")

    finally:

        cursor.close()

        connection.close()

    return redirect(url_for("owner_inventory"))




# ==========================================
# STEP 18 - EDIT PRODUCT AND IMAGE
# ==========================================

@app.route("/owner/products/edit/<int:product_id>", methods=["GET", "POST"])
@owner_login_required
def edit_product(product_id):
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    new_image_path = None

    try:
        if request.method == "POST":
            product_name = request.form.get("product_name", "").strip()
            brand = request.form.get("brand", "").strip()
            description = request.form.get("description", "").strip()
            category_id = request.form.get("category_id", "").strip()
            price_text = request.form.get("price", "").strip()
            stock_text = request.form.get("stock_quantity", "").strip()
            aisle = request.form.get("aisle_number", "").strip()
            shelf = request.form.get("shelf_number", "").strip()
            position = request.form.get("shelf_position", "").strip()

            if not product_name or not category_id or not price_text or not stock_text:
                flash("Please fill in all required fields.")
                return redirect(url_for("edit_product", product_id=product_id))

            try:
                category_id = int(category_id)
                price = float(price_text)
                stock_quantity = int(stock_text)
                if category_id <= 0 or price <= 0 or stock_quantity < 0:
                    raise ValueError
            except ValueError:
                flash("Enter a valid category, positive price and non-negative stock.")
                return redirect(url_for("edit_product", product_id=product_id))

            cursor.execute(
                "SELECT image_filename FROM products WHERE product_id = %s",
                (product_id,)
            )
            existing_product = cursor.fetchone()

            if not existing_product:
                flash("Product not found.")
                return redirect(url_for("owner_products"))

            old_image = existing_product["image_filename"]
            image_filename = old_image
            uploaded_image = request.files.get("product_image")

            if uploaded_image and uploaded_image.filename:
                if not allowed_file(uploaded_image.filename):
                    flash("Upload a JPG, JPEG, PNG or WEBP image.")
                    return redirect(url_for("edit_product", product_id=product_id))

                original_name = secure_filename(uploaded_image.filename)
                if not original_name or "." not in original_name:
                    flash("Invalid image filename.")
                    return redirect(url_for("edit_product", product_id=product_id))

                extension = original_name.rsplit(".", 1)[1].lower()
                image_filename = f"{uuid.uuid4().hex}.{extension}"
                new_image_path = os.path.join(
                    app.config["UPLOAD_FOLDER"],
                    image_filename
                )
                uploaded_image.save(new_image_path)

            try:
                cursor.execute(
                    """
                    UPDATE products
                    SET product_name = %s,
                        category_id = %s,
                        brand = %s,
                        description = %s,
                        price = %s,
                        image_filename = %s
                    WHERE product_id = %s
                    """,
                    (
                        product_name,
                        category_id,
                        brand,
                        description,
                        price,
                        image_filename,
                        product_id
                    )
                )

                cursor.execute(
                    """
                    INSERT INTO inventory (product_id, stock_quantity)
                    VALUES (%s, %s)
                    ON DUPLICATE KEY UPDATE
                        stock_quantity = VALUES(stock_quantity)
                    """,
                    (product_id, stock_quantity)
                )

                cursor.execute(
                    "SELECT location_id FROM store_locations WHERE product_id = %s",
                    (product_id,)
                )
                location = cursor.fetchone()

                if location:
                    cursor.execute(
                        """
                        UPDATE store_locations
                        SET aisle_number = %s,
                            shelf_number = %s,
                            shelf_position = %s
                        WHERE product_id = %s
                        """,
                        (aisle or None, shelf or None, position or None, product_id)
                    )
                else:
                    cursor.execute(
                        """
                        INSERT INTO store_locations
                            (product_id, aisle_number, shelf_number, shelf_position)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (product_id, aisle or None, shelf or None, position or None)
                    )

                connection.commit()

            except Exception:
                connection.rollback()
                if new_image_path and os.path.isfile(new_image_path):
                    os.remove(new_image_path)
                    new_image_path = None
                raise

            # Remove the previous image only after the database update succeeds.
            if image_filename != old_image and old_image:
                old_image_path = os.path.join(
                    app.config["UPLOAD_FOLDER"],
                    old_image
                )
                if os.path.isfile(old_image_path):
                    try:
                        os.remove(old_image_path)
                    except OSError as file_error:
                        print("Could not remove previous product image:", file_error)

            flash("Product updated successfully!")
            return redirect(url_for("owner_products"))

        cursor.execute(
            """
            SELECT
                p.product_id,
                p.product_name,
                p.category_id,
                p.brand,
                p.description,
                p.price,
                p.image_filename,
                COALESCE(i.stock_quantity, 0) AS stock_quantity,
                sl.aisle_number,
                sl.shelf_number,
                sl.shelf_position
            FROM products p
            LEFT JOIN inventory i ON p.product_id = i.product_id
            LEFT JOIN store_locations sl ON p.product_id = sl.product_id
            WHERE p.product_id = %s
            """,
            (product_id,)
        )
        product = cursor.fetchone()

        if not product:
            flash("Product not found.")
            return redirect(url_for("owner_products"))

        cursor.execute(
            "SELECT category_id, category_name FROM categories ORDER BY category_name"
        )
        categories = cursor.fetchall()

        return render_template(
            "edit_product.html",
            product=product,
            categories=categories
        )

    except Exception as error:
        connection.rollback()
        print("Edit product error:", error)
        flash("Could not load or update the product. Check the terminal for details.")
        return redirect(url_for("owner_products"))

    finally:
        cursor.close()
        connection.close()


# ==========================================
# STEP 19 - DELETE PRODUCT
# ==========================================

@app.route("/owner/products/delete/<int:product_id>", methods=["POST"])
@owner_login_required
def delete_product(product_id):
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT image_filename FROM products WHERE product_id = %s",
            (product_id,)
        )
        product = cursor.fetchone()

        if not product:
            flash("Product not found.")
            return redirect(url_for("owner_products"))

        # Delete dependent rows before deleting the product.
        cursor.execute(
            """
            DELETE FROM recommendations
            WHERE product_id = %s OR recommended_product_id = %s
            """,
            (product_id, product_id)
        )
        cursor.execute("DELETE FROM inventory WHERE product_id = %s", (product_id,))
        cursor.execute("DELETE FROM store_locations WHERE product_id = %s", (product_id,))
        cursor.execute("DELETE FROM products WHERE product_id = %s", (product_id,))

        connection.commit()

        image_filename = product.get("image_filename")
        if image_filename:
            image_path = os.path.join(app.config["UPLOAD_FOLDER"], image_filename)
            if os.path.isfile(image_path):
                try:
                    os.remove(image_path)
                except OSError as file_error:
                    print("Could not remove deleted product image:", file_error)

        flash("Product deleted successfully!")

    except Exception as error:
        connection.rollback()
        print("Delete product error:", error)
        flash("Could not delete the product. Check the terminal for details.")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("owner_products"))


# ==========================================
# STEP 20 - RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(debug=True)
