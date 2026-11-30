import sys
import base64
import requests
import crypto


def consultar(password, port, sesion):
    r, blinded = crypto.blind(password.encode())
    respuesta = sesion.post(
        f"http://127.0.0.1:{port}/check",
        json={"blinded": base64.b64encode(blinded).decode()},
        timeout=10,
    )
    data = respuesta.json()
    if "error" in data:
        return None
    evaluated = base64.b64decode(data["evaluated"])
    salida = crypto.finalize(password.encode(), r, evaluated)
    B = {base64.b64decode(v) for v in data["B"]}
    return salida in B


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    candidatas = sys.argv[2:] if len(sys.argv) > 2 else ["password", "Admin", "hola123", "no_deberia_estar"]
    sesion = requests.Session()
    for pw in candidatas:
        resultado = consultar(pw, port, sesion)
        if resultado is None:
            estado = "error en la consulta"
        elif resultado:
            estado = "esta en la base"
        else:
            estado = "no esta en la base"
        print(f"{pw}: {estado}")


if __name__ == "__main__":
    main()
    