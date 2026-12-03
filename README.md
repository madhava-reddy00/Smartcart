🛒 SmartCart - Full Stack E-Commerce Web Application
SmartCart is a modern e-commerce web application developed using Flask and MySQL. The application provides a complete online shopping experience for customers and a powerful management system for administrators. Users can browse products, manage their cart, place orders, generate invoices, and track purchases, while administrators can manage inventory, products, and customer orders from a centralized dashboard.

📌 Project Overview
The objective of SmartCart is to provide a secure and user-friendly online shopping platform that simplifies product management and improves the customer shopping experience.

The system is designed with separate User and Admin modules to ensure proper access control, security, and efficient management of business operations.

🚀 Features
👤 User Features
=================
Authentication & Security
--------------------------
User Registration
User Login
Email OTP Verification
Forgot Password
Reset Password Functionality
Secure Session Management

Shopping Experience
--------------------
View Product Catalog
Product Details Page
Browse Products by Category
Add Products to Cart
Update Cart Quantity
Remove Products from Cart

Order Management
-----------------
Add Delivery Address
Place Orders
Order Confirmation
View Order History
Track Previous Orders
Download Invoice PDF

Payment Management
------------------
Payment Page
Payment Success Confirmation
Order Success Page


🔑 Admin Features
Authentication
------------------
Admin Registration
Admin Login
Email OTP Verification

Product Management
------------------
Add New Products
Update Product Details
Delete Products
Upload Product Images
View Product Inventory

Order Management
-----------------
View Customer Orders
Manage Order Information
Monitor Purchases

Dashboard
---------
Admin Dashboard
Product Statistics
Order Monitoring
Admin Profile Management

🏗️ System Architecture
The application follows a three-layer architecture:

Presentation Layer
HTML5
CSS3
Bootstrap
JavaScript
Business Logic Layer
Python
Flask Framework
Data Layer
MySQL Database

🛠️ Technologies Used

Frontend
---------
HTML5
CSS3
JavaScript
Bootstrap

Backend
----------
Python
Flask

Database
--------
MySQL

Additional Libraries
--------------------
Flask-Mail
PDF Generation Utilities
OTP Verification Services

📂 Project Structure
---------------------
SmartCart/
│
├── app.py
├── config.py
│
├── static/
│   └── uploads/
│       ├── admin_profiles/
│       └── product_images/
│
├── templates/
│   ├── admin/
│   └── user/
│
├── utils/
│   └── pdf_generator.py
│
└── README.md

⚙️ Installation Guide
Clone Repository
-----------------
git clone https://github.com/madhava-reddy00/Smartcart.git
cd Smartcart

Create Virtual Environment
python -m venv venv

Activate Environment
---------------------
Windows
---------
venv\Scripts\activate
Linux/Mac
-------------
source venv/bin/activate
Install Dependencies
--------------------
pip install -r requirements.txt
Configure Database
-----------------------
Create MySQL Database.
Update database credentials inside config.py.

Run Application
--------------
python app.py


📈 Key Functionalities
✅ User Authentication

✅ Admin Authentication

✅ OTP Verification

✅ Product Management

✅ Shopping Cart Management

✅ Order Processing

✅ Payment Workflow

✅ Invoice Generation

✅ User Order History

✅ Admin Dashboard

✅ Product Image Upload

🔒 Security Features
------------------------
OTP Verification
Password Reset Functionality
Session Based Authentication
Role Based Access Control
Secure User Login

🎯 Future Enhancements
----------------------
Razorpay Payment Gateway Integration
Product Search and Filtering
Wishlist Feature
Product Reviews and Ratings
Real-Time Notifications
AI-Based Product Recommendations
Sales Analytics Dashboard
Multi-Vendor Support

👨‍💻 Developer
--------------
Madhava Reddy

B.Tech - Computer Science Engineering

GitHub: https://github.com/madhava-reddy00

⭐ Support
-----------
If you found this project useful, please consider giving it a ⭐ on GitHub.

It helps others discover the project and motivates further development.

SmartCart - Making Online Shopping Simple, Secure, and Efficient.