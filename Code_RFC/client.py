import sys
import base64
import requests
import crypto
from getpass import getpass


def consultar(password, port, sesion):
    r, blinded = crypto.blind(password.encode())
    respuesta = sesion.post(
        f"http://127.0.0.1:{port}/check",
        json={"blinded": base64.b64encode(blinded).decode()},
        timeout=10,
    )
    data = respuesta.json()
    if "error" in data:
            return data["error"]
    evaluated = base64.b64decode(data["evaluated"])
    salida = crypto.finalize(password.encode(), r, evaluated)
    B = {base64.b64decode(v) for v in data["B"]}
    return salida in B


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    if "--demo" in sys.argv:
        candidatas = ["password", "Admin", "hola123", "no_deberia_estar"]
    else:
        candidatas = [getpass("Ingrese su contraseña: ")]
    sesion = requests.Session()
    for i, pw in enumerate(candidatas, start=1):    
        resultado = consultar(pw, port, sesion)
        if isinstance(resultado, str):
            estado = resultado
        elif resultado:
            estado = "esta en la base"
        else:
            estado = "no esta en la base"
        print(f"Consulta {i}: {estado}")

if __name__ == "__main__":
    main()
    