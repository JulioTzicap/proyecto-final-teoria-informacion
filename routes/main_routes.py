from flask import Blueprint #Organizador de rutas
from flask import render_template #Para renderizar las plantillas HTML
from flask import request #Para manejar las solicitudes HTTP
from flask import send_file  #Para enviar archivos

import os #Sistema operativo

from config import *
from utils.crypto_utils import encrypt_data
from utils.crypto_utils import decrypt_data

from utils.hash_utils import generate_hash
from utils.hash_utils import compare_hashes

main = Blueprint("main", __name__)


# Verificar extensión
def allowed_file(filename):

    return "." in filename and \
        filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS #Verifica que sean las permitidas


# ruta principal
@main.route("/")
def index(): #carga la pagina

    return render_template("index.html")


# Ruta para ver el cifrado
@main.route("/encrypt-page")
def encrypt_page():

    return render_template("encrypt.html")


# Ruta para decifrar
@main.route("/decrypt-page")
def decrypt_page():

    return render_template("decrypt.html")


# CIFRAR
@main.route("/encrypt", methods=["POST"])
def encrypt_file():

    file = request.files["file"] #Obtiene el archivo del formulario
    #Pequeña verificación para asegurar que se selcciono
    if file.filename == "": 
        return "No se seleccionó archivo"
    #Verifica la extension
    if not allowed_file(file.filename):
        return "Tipo de archivo no permitido"

    # Guardar original
    filepath = os.path.join(
        UPLOAD_FOLDER,
        file.filename
    )

    file.save(filepath)

    #Abre el archivo original en modo lectura binaria
    with open(filepath, "rb") as f:

        data = f.read()  #Lee todo el contenido del archivo

    # Generar hash
    sha256_hash = generate_hash(data)

    # Guardar hash en un archivo txt
    hash_path = os.path.join(
        HASH_FOLDER,
        file.filename + ".txt"
    )

    #Crea el archivo txt donde se guardará el hash
    with open(hash_path, "w") as hf:
        hf.write(sha256_hash) #Escribe el hash generado en el archivo txt

    #Cifra el archivo y la llave Fernet
    encrypted_data, encrypted_key = encrypt_data(data)

    # Guardar archivo cifrado
    encrypted_filename = file.filename + ".enc"

    #Cifra el archivo y la llave Fernet
    encrypted_path = os.path.join(
        ENCRYPTED_FOLDER,
        encrypted_filename
    )
    #Lo crea
    with open(encrypted_path, "wb") as ef:
        ef.write(encrypted_data) #escribe el contenido 

    # Guardar llave cifrada
    encrypted_key_filename = file.filename + ".key"

    #Construye la ruta de la llave
    encrypted_key_path = os.path.join(
        KEYS_FOLDER,
        encrypted_key_filename
    )

    #Crea el archivo de llave cifrada
    with open(encrypted_key_path, "wb") as ek:
        ek.write(encrypted_key) #Guarda la llave RSA

    #Carga la vista de los resultado 
    return render_template(
        "result.html",
        message="Archivo cifrado correctamente",
        hash_value=sha256_hash,  #Hash original
        encrypted_file=encrypted_filename, #Nombre del archivo cifrado
        encrypted_key=encrypted_key_filename  #Nombre de la llave cifrada
    )


# DESCIFRAR
@main.route("/decrypt", methods=["POST"])
def decrypt_file():
     #Obtiene el archivo cifrado enviado
    encrypted_file = request.files["encrypted_file"]
    key_file = request.files["key_file"] #Obtiene la llave enviada
 
    #Verificaciones para asegurar que se seleccionaron los archivos
    if encrypted_file.filename == "":
        return "No se seleccionó archivo"

    #Verifica la extension del archivo cifrado
    if key_file.filename == "":
        return "No se seleccionó llave"

    # Guardar archivo cifrado
    encrypted_path = os.path.join(
        ENCRYPTED_FOLDER,
        encrypted_file.filename
    )

    encrypted_file.save(encrypted_path)

    # Guardar llave
    key_path = os.path.join(
        KEYS_FOLDER,
        key_file.filename
    )

    key_file.save(key_path)

    # Leer archivo cifrado
    with open(encrypted_path, "rb") as ef:
        encrypted_data = ef.read()

    # Leer llave
    with open(key_path, "rb") as ek:
        encrypted_key = ek.read()

    #Descifra el contenido del archivo
    decrypted_data = decrypt_data(
        encrypted_data,
        encrypted_key
    )

    #Elimina la extensión .enc del nombre
    original_name = encrypted_file.filename.replace(
        ".enc",
        ""
    )

    # Guardar descifrado
    decrypted_path = os.path.join(
        DECRYPTED_FOLDER,
        original_name
    )
    #Crea el archivo descifrado
    with open(decrypted_path, "wb") as df:
        df.write(decrypted_data)  #Guarda los datos descifrados

    #Genera el hash del archivo descifrado    
    decrypted_hash = generate_hash(decrypted_data)

     #Construye la ruta del hash original
    original_hash_path = os.path.join(
        HASH_FOLDER,
        original_name + ".txt"
    )

    #Verifica si existe el hash original
    if os.path.exists(original_hash_path):

        #Abre el archivo txt del hash original
        with open(original_hash_path, "r") as hf:
            original_hash = hf.read() #Lee el hash original

        #Compara los hashes
        integrity = compare_hashes(
            original_hash,
            decrypted_hash
        )
    #Si el hash original no existe
    else:

        original_hash = "No se encontró hash original"
        integrity = False
    #Carga la página de resultados
    return render_template(
        "result.html",
        message="Archivo descifrado correctamente",
        decrypted_file=original_name,
        original_hash=original_hash,
        decrypted_hash=decrypted_hash,
        integrity=integrity
    )


#Ruta para descargar archivos cifrados
@main.route("/download/encrypted/<filename>")
def download_encrypted(filename): #Función de descarga
    #Construye la ruta del archivo
    path = os.path.join(
        ENCRYPTED_FOLDER,
        filename
    )
    #Envía el archivo para descarga
    return send_file(path, as_attachment=True)


#Ruta para descargar archivos descifrados
@main.route("/download/decrypted/<filename>")
def download_decrypted(filename): #Función de descarga
    #Construye la ruta del archivo
    path = os.path.join(
        DECRYPTED_FOLDER,
        filename
    )

    return send_file(path, as_attachment=True)  #Envía el archivo para descarga


# DESCARGAR LLAVE
@main.route("/download/key/<filename>")
def download_key(filename):

    path = os.path.join(
        KEYS_FOLDER,
        filename
    )

    return send_file(path, as_attachment=True)