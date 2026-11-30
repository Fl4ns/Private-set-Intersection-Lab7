from flask import Flask, request, jsonify
from pathlib import Path
import csv
import time
import threading
import crypto

ruta = Path(__file__).resolve().parent.parent / "credenciales.csv"

with open(ruta, "r", encoding="utf-8-sig", newline="") as archivo:
    reader = csv.DictReader(archivo)
    passwords = {fila["contrasena"] for fila in reader}
app = Flask(__name__)

###############################

b = crypto.generate_secret() # llave privada del servidor

B = [crypto.apply_secret(crypto.hash_password(pw), b) for pw in passwords] # llave publica del servidor

###############################

LIMITE_CONSULTAS = 10
VENTANA_SEGUNDOS = 60
historial = {}
candado = threading.Lock()


def limite_excedido(ip):
    ahora = time.time()
    with candado:
        registros = historial.setdefault(ip, [])
        registros[:] = [t for t in registros if ahora - t < VENTANA_SEGUNDOS]
        if len(registros) >= LIMITE_CONSULTAS:
            return True
        registros.append(ahora)
        return False


def es_residuo_cuadratico(valor):
    return pow(valor, crypto.q, crypto.p) == 1


@app.route("/")
def inicio():
    return "¡Servidor Flask funcionando!"


@app.route("/check", methods=["POST"])
def check():
    ip = request.remote_addr

    if limite_excedido(ip):
        return jsonify({"error": "demasiadas consultas, intenta mas tarde"}), 429

    data = request.get_json(silent=True)
    if not data or "A" not in data:
        return jsonify({"error": "solicitud invalida"}), 400

    try:
        A = int(data["A"])
    except (TypeError, ValueError):
        return jsonify({"error": "solicitud invalida"}), 400

    if not (1 < A < crypto.p - 1) or not es_residuo_cuadratico(A):
        return jsonify({"error": "solicitud invalida"}), 400

    C = crypto.apply_secret(A, b) # C = A^b mod p
    return jsonify({"C": str(C), "B": [str(v) for v in B]}) #Esto calcula C y devuelve C y B al cliente para que este pueda calcular la intersección de sus contraseñas con las del servidor.


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)