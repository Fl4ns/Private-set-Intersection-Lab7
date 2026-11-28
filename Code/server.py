from flask import Flask, request, jsonify
from pathlib import Path
import csv, crypto

ruta = Path(__file__).resolve().parent.parent / "credenciales.csv"

with open(ruta, "r", encoding="utf-8-sig", newline="") as archivo:
    reader = csv.DictReader(archivo)
    passwords = {fila["contrasena"] for fila in reader}
app = Flask(__name__)

###############################

b = crypto.generate_secret() # llave privada del servidor

B = [crypto.apply_secret(crypto.hash_password(pw), b) for pw in passwords] # llave publica del servidor



@app.route("/")
def inicio():
    return "¡Servidor Flask funcionando!"





@app.route("/check", methods=["POST"])
def check():
    data = request.get_json()
    A = int(data["A"])
    C = crypto.apply_secret(A, b) # C = A^b mod p
    return jsonify({"C": str(C), "B": [str(v) for v in B]}) #Esto calcula C y devuelve C y B al cliente para que este pueda calcular la intersección de sus contraseñas con las del servidor.








if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)