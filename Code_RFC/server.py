from flask import Flask, request, jsonify
from pathlib import Path
import csv
import time
import threading
import base64
import crypto

ruta = Path(__file__).resolve().parent.parent / "credenciales.csv"

with open(ruta, "r", encoding="utf-8-sig", newline="") as archivo:
    reader = csv.DictReader(archivo)
    passwords = {fila["contrasena"] for fila in reader}

app = Flask(__name__)

sk = crypto.generate_secret()

B = [crypto.salida_directa(pw.encode(), sk) for pw in passwords]
B_b64 = [base64.b64encode(v).decode() for v in B]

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


@app.route("/")
def inicio():
    return "¡Servidor Flask funcionando! (VOPRF, RFC 9497 / RFC 9380)"


@app.route("/check", methods=["POST"])
def check():
    ip = request.remote_addr

    if limite_excedido(ip):
        return jsonify({"error": "demasiadas consultas, intenta mas tarde"}), 429

    data = request.get_json(silent=True)
    if not data or "blinded" not in data:
        return jsonify({"error": "solicitud invalida"}), 400

    try:
        blinded_element = base64.b64decode(data["blinded"], validate=True)
        evaluated = crypto.evaluate(sk, blinded_element)
    except Exception:
        return jsonify({"error": "solicitud invalida"}), 400

    return jsonify({
        "evaluated": base64.b64encode(evaluated).decode(),
        "B": B_b64,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)