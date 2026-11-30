import sys
import time
from pathlib import Path
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "Code"))
import crypto


def diccionario():
    comunes = ["123456", "12345678", "123456789", "password", "qwerty", "abc123", "111111",
               "Admin", "admin", "root", "iloveyou", "letmein", "welcome", "contrasena"]
    palabras = ["hola", "clave", "admin", "chile", "amor", "futbol", "verano", "perro",
                "gato", "sol", "luna", "usm", "valpo", "colocolo", "wanderers", "pass"]
    sufijos = [""] + [str(n) for n in range(0, 200)] + [str(n) for n in range(1990, 2027)]
    return list(dict.fromkeys(comunes + [w + s for w in palabras for s in sufijos]))


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    candidatas = diccionario()
    sesion = requests.Session()
    a = crypto.generate_secret()
    D = None
    inicio = time.time()
    halladas = []
    for pw in candidatas:
        h = crypto.hash_password(pw)
        A = crypto.apply_secret(h, a)
        data = sesion.post(f"http://127.0.0.1:{port}/check", json={"A": str(A)}, timeout=10).json()
        C = int(data["C"])
        if D is None:
            B = [int(v) for v in data["B"]]
            D = {crypto.apply_secret(v, a) for v in B}
        if C in D:
            halladas.append(pw)
    print(f"Candidatas probadas: {len(candidatas)}")
    print(f"Tiempo: {time.time() - inicio:.1f} s")
    print(f"Encontradas: {len(halladas)} de {len(candidatas)}")
    for pw in halladas:
        print(pw)


if __name__ == "__main__":
    main()