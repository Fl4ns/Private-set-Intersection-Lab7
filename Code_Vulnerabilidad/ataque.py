import hashlib
import sys
import time
import requests
import crypto


def h(password):
    return int(hashlib.sha256(password.encode()).hexdigest(), 16)


def diccionario():
    comunes = ["123456", "12345678", "123456789", "password", "qwerty", "abc123", "111111", "Admin", "admin", "root", "iloveyou", "letmein", "welcome", "contrasena"]
    palabras = ["hola", "clave", "admin", "chile", "amor", "futbol", "verano", "perro",
                "gato", "sol", "luna", "usm", "valpo", "colocolo", "wanderers", "pass"]
    sufijos = [""] + [str(n) for n in range(0, 200)] + [str(n) for n in range(1990, 2027)]
    return list(dict.fromkeys(comunes + [w + s for w in palabras for s in sufijos]))


def main():
    puerto = int(sys.argv[1]) if len(sys.argv) > 1 else 5001

    a = crypto.generate_secret()
    mia = "mi-propia-clave"
    A = crypto.apply_secret(crypto.hash_password(mia), a)     
    data = requests.post(f"http://127.0.0.1:{puerto}/check", json={"A": str(A)}, timeout=60).json()
    C = int(data["C"])
    base = {int(v) for v in data["B"]}

    inverso = pow(a * h(mia) % crypto.q, -1, crypto.q)
    Gb = pow(C, inverso, crypto.p)

    candidatas = diccionario()
    inicio = time.time()
    halladas = [y for y in candidatas if pow(Gb, h(y), crypto.p) in base]

    print(f"Consultas al servidor:              1")
    print(f"Probadas sin conexion:    {len(candidatas)} en {time.time() - inicio:.1f} s")
    print(f"Contrasenas de la base descubiertas: {len(halladas)} de {len(base)}")
    for i, y in enumerate(halladas, 1):
        print(f"  {i}. ******** ({len(y)} caracteres, se oculta)")
    if not halladas:
        print("El ataque NO funciono contra el servidor")


if __name__ == "__main__":
    main()