from flask import Flask
from routes.main_routes import main

app = Flask(__name__)

# Registrar rutas
app.register_blueprint(main)

if __name__ == "__main__":
    app.run(debug=True)