import os
from flask import Flask, render_template, request, redirect, url_for, flash
from pymongo import MongoClient
from bson.objectid import ObjectId
from functools import wraps
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# app.secret_key = 'a_very_secret_admin_key'
app.secret_key = os.environ.get('SECRET_KEY')
MONGO_URI = os.environ.get("MONGO_URI")
# # --- Database Connection ---
# MONGO_URI = os.environ.get("MONGO_URI", "mongodb+srv://adityadeb:eCunNWFwpyZpHdul@testid.hyqwjw5.mongodb.net/?retryWrites=true&w=majority&appName=testid")
client = MongoClient(MONGO_URI)
db = client['pos_db']

# Collections
users_col = db['users']
inventory_col = db['inventory']
sales_col = db['sales']
organizations_col = db['organizations']

# --- Flask-Login Setup (Correct Order) ---
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message_category = "info"

class User(UserMixin):
    def __init__(self, user_doc):
        self.id = str(user_doc['_id'])
        self.username = user_doc['username']
        self.password_hash = user_doc.get('password_hash')
        self.is_admin = user_doc.get('is_admin', False)

@login_manager.user_loader
def load_user(user_id):
    try:
        user_doc = users_col.find_one({"_id": ObjectId(user_id)})
        if user_doc and user_doc.get('is_admin') and user_doc.get('is_active', True):
            return User(user_doc)
    except:
        return None
    return None

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not getattr(current_user, 'is_admin', False):
            flash("You do not have permission to access this page.", "danger")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --- Main Routes ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user_doc = users_col.find_one({"username": username})
        
        if (user_doc and 
            user_doc.get('is_active', True) and 
            user_doc.get('password_hash') and 
            check_password_hash(user_doc['password_hash'], password)):
            
            if user_doc.get('is_admin'):
                user = User(user_doc)
                login_user(user)
                return redirect(url_for('dashboard'))
            else:
                flash("Access denied. Only administrators can log in here.", "danger")
        else:
            flash("Invalid username or password, or account is inactive.", "danger")
            
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("You have been successfully logged out.", "success")
    return redirect(url_for('login'))

@app.route('/')
@admin_required
def dashboard():
    user_count = users_col.count_documents({'is_active': True})
    org_count = organizations_col.count_documents({})
    inventory_agg = list(inventory_col.aggregate([
        {"$group": {"_id": None, "total": {"$sum": {"$multiply": ["$price", "$quantity"]}}}}
    ]))
    total_inventory_value = inventory_agg[0]['total'] if inventory_agg else 0
    return render_template('dashboard.html', user_count=user_count, org_count=org_count, total_inventory_value=total_inventory_value)

# --- User and Organization Management Routes ---
@app.route('/users')
@admin_required
def manage_users():
    pipeline = [
        {'$lookup': {'from': 'organizations', 'localField': 'org_id', 'foreignField': '_id', 'as': 'organization'}},
        {'$unwind': {'path': '$organization', 'preserveNullAndEmptyArrays': True}}
    ]
    users = list(users_col.aggregate(pipeline))
    return render_template('users.html', users=users)

@app.route('/register', methods=['GET', 'POST'])
@admin_required
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        is_admin = 'is_admin' in request.form
        org_id_str = request.form.get('org_id')

        if not username or not password or not org_id_str:
            flash("Username, password, and organization are required.", "danger")
            return redirect(url_for('register'))
        if users_col.find_one({'username': username}):
            flash('Username already exists.', 'danger')
            return redirect(url_for('register'))

        hashed_pw = generate_password_hash(password)
        try:
            org_obj_id = ObjectId(org_id_str)
        except:
            flash('Invalid organization ID format.', 'danger')
            return redirect(url_for('register'))

        users_col.insert_one({
            'username': username, 'password_hash': hashed_pw,
            'is_admin': is_admin, 'org_id': org_obj_id,
            'is_active': True
        })
        flash(f'User "{username}" registered successfully.', 'success')
        return redirect(url_for('manage_users'))

    organizations = list(organizations_col.find())
    return render_template('register.html', organizations=organizations)

@app.route('/users/toggle_admin/<user_id>', methods=['POST'])
@admin_required
def toggle_admin(user_id):
    if str(current_user.id) == user_id:
        admin_count = users_col.count_documents({'is_admin': True, 'is_active': True})
        if admin_count <= 1:
            flash("Cannot remove your own admin status as you are the last active admin.", "danger")
            return redirect(url_for('manage_users'))
    try:
        user = users_col.find_one({"_id": ObjectId(user_id)})
        if user:
            new_status = not user.get('is_admin', False)
            users_col.update_one({"_id": ObjectId(user_id)}, {"$set": {"is_admin": new_status}})
            flash(f"Admin status for {user['username']} has been updated.", "success")
    except:
        flash("Invalid user ID provided.", "danger")
    return redirect(url_for('manage_users'))

@app.route('/users/toggle_active/<user_id>', methods=['POST'])
@admin_required
def toggle_active(user_id):
    if str(current_user.id) == user_id:
        flash("You cannot change your own active status.", "danger")
        return redirect(url_for('manage_users'))
    try:
        user = users_col.find_one({"_id": ObjectId(user_id)})
        if user:
            new_status = not user.get('is_active', True)
            users_col.update_one({"_id": ObjectId(user_id)}, {"$set": {"is_active": new_status}})
            status_text = "activated" if new_status else "deactivated"
            flash(f"User '{user['username']}' has been {status_text}.", "success")
        else:
            flash("User not found.", "danger")
    except:
        flash("Invalid user ID provided.", "danger")
    return redirect(url_for('manage_users'))

@app.route('/organizations/create', methods=['GET', 'POST'])
@admin_required
def create_organization():
    if request.method == 'POST':
        org_name = request.form['name'].strip()
        if org_name:
            if organizations_col.find_one({'name': {'$regex': f'^{org_name}$', '$options': 'i'}}):
                flash(f'Organization "{org_name}" already exists.', 'warning')
            else:
                organizations_col.insert_one({'name': org_name})
                flash(f'Organization "{org_name}" created successfully.', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash("Organization name cannot be empty.", "danger")
    return render_template('create_organization.html')

# --- Global Data Viewing Routes ---
@app.route('/inventory')
@admin_required
def view_all_inventory():
    items = list(inventory_col.find().sort("name"))
    return render_template('inventory.html', items=items)

@app.route('/sales')
@admin_required
def view_all_sales():
    sales = list(sales_col.find().sort("date", -1))
    return render_template('sales.html', sales=sales)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8001))
    app.run(host='0.0.0.0', port=port, debug=True)
