import hashlib #Se importa hashlib para generar hashes


# Generar SHA-256
def generate_hash(data):
    #Convierte los datos a hash 256 hexadecimal
    return hashlib.sha256(data).hexdigest()


# Comparar hashes
def compare_hashes(original_hash, new_hash):
    #Retrona un true si es cierto 
    return original_hash == new_hash