import os #Permite interactuar con el sistema operativo

# Carpetas para almacenar archivos
UPLOAD_FOLDER = "uploads"
ENCRYPTED_FOLDER = "encrypted"
DECRYPTED_FOLDER = "decrypted"
KEYS_FOLDER = "keys"
HASH_FOLDER = "hashes"

# Crear carpetas automáticamente
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)
os.makedirs(DECRYPTED_FOLDER, exist_ok=True)
os.makedirs(KEYS_FOLDER, exist_ok=True)
os.makedirs(HASH_FOLDER, exist_ok=True)

# Extensiones permitidas
ALLOWED_EXTENSIONS = {
    "txt",
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "docx"
}