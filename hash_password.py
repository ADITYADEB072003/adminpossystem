from werkzeug.security import generate_password_hash

# Enter the password you want to use for your admin account
password = "adityadeb"

# Generate the hash
hashed_password = generate_password_hash(password)

print(f"Username: admin_user")
print(f"Hashed Password:- {hashed_password}")
