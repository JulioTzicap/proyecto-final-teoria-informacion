from cryptography.fernet import Fernet #Se importa fernet para el cifrado simetrico

#Se importa RSA para crear las llaves y el padding para agregar seguridad matematica 
from cryptography.hazmat.primitives.asymmetric import rsa, padding 

#Serialaton permite leer llaves rsa y los hashes
from cryptography.hazmat.primitives import serialization, hashes
import os

from config import KEYS_FOLDER


# GENERAR CLAVES RSA
def generate_rsa_keys():
    #Genera la lalve privada
    private_key = rsa.generate_private_key(
        public_exponent=65537, #numero estandar para rsa
        key_size=2048 #tamaño en bits
    )

    #Se genera la llave publica con la privada
    public_key = private_key.public_key()

    # Guardar privada
    with open("keys/private_key.pem", "wb") as f:
        f.write( #Se escripe la llave privada
            #Se convierte a bytes
            private_key.private_bytes(  
                #Se vuelve formato pem para gaurdarla
                encoding=serialization.Encoding.PEM,
                #Formato estándar PKCS8 para llaves privadas
                format=serialization.PrivateFormat.PKCS8,
                #La llave privada no tendrá cifrado adicional
                encryption_algorithm=serialization.NoEncryption()
            )
        )

    # Guardar pública
    with open("keys/public_key.pem", "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM, #Formato pen
                format=serialization.PublicFormat.SubjectPublicKeyInfo #Formato estandar
            )
        )


# Generar claves si no existen
if not os.path.exists("keys/private_key.pem"):
    generate_rsa_keys()


# CIFRAR ARCHIVO
def encrypt_data(data):

    # Generar clave Fernet
    fernet_key = Fernet.generate_key()

    # Cifrar datos en un objeto fernet
    fernet = Fernet(fernet_key)

    #Se cifra el contenido del archivo
    encrypted_data = fernet.encrypt(data)

    # Leer clave pública
    with open("keys/public_key.pem", "rb") as key_file:
        #Se carga la llave publica para cifrar la clave de fernet
        public_key = serialization.load_pem_public_key(
            key_file.read()
        )

    # Cifrar clave Fernet con RSA
    encrypted_key = public_key.encrypt(
        fernet_key, #Se cifra la llave Fernet
        padding.OAEP(  #Se utiliza padding OAEP para mayor seguridad
            mgf=padding.MGF1(   #Se usa MGF1 con SHA-256
                algorithm=hashes.SHA256()   #Algoritmo hash SHA-256
            ),
            algorithm=hashes.SHA256(),  #Hash principal utilizado por OAEP
            label=None
        )
    )
     #Se retorna el archivo cifrado y la llave cifrada
    return encrypted_data, encrypted_key


# DESCIFRAR ARCHIVO
def decrypt_data(encrypted_data, encrypted_key):

    # Leer clave privada
    with open("keys/private_key.pem", "rb") as key_file:
        #Se carga la llave privada desde el archivo
        private_key = serialization.load_pem_private_key(
            key_file.read(),   #Se leen los bytes del archivo
            password=None 
        )

    # Descifrar llave Fernet utilizando RSA
    fernet_key = private_key.decrypt(
        encrypted_key, #Llave Fernet cifrada
        padding.OAEP( #Se utiliza el mismo padding OAEP del cifrado
            mgf=padding.MGF1(  #Se usa MGF1 con SHA-256
                algorithm=hashes.SHA256()  #Algoritmo hash SHA-256
            ),
            algorithm=hashes.SHA256(), #Hash principal utilizado por OAEP
            label=None
        )
    )

    #Se crea el objeto Fernet usando la llave descifrada
    fernet = Fernet(fernet_key)
   #Se descifra el contenido del archivo
    decrypted_data = fernet.decrypt(encrypted_data)
    #Se retorna el archivo descifrado
    return decrypted_data