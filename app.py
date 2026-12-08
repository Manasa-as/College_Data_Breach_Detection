
from flask import Flask

from config import Config

from routes.auth_routes import auth_bp
from routes.admin_routes import admin_bp
from routes.faculty_routes import faculty_bp
from routes.student_routes import student_bp
from routes.api_routes import api_bp


# Initialize Flask application
app = Flask(__name__)

# Load application configuration
app.config.from_object(Config)


# Register application routes
app.register_blueprint(auth_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(faculty_bp)
app.register_blueprint(student_bp)
app.register_blueprint(api_bp)


# Run application
if __name__ == "__main__":
    app.run(debug=True)
