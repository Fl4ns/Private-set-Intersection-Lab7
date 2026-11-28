import requests, crypto, secrets

a = crypto.generate_secret() #la llave privada del cliente


password = input("Ingrese su contraseña: ")
h = crypto.hash_password(password)

A = crypto.apply_secret(h, a) #la llave publica del cliente

response = requests.post(
    "http://127.0.0.1:5000/check",
    json={"A": str(A)}
)

data = response.json()

C = int(data["C"])
B = [int(v) for v in data["B"]]

D = [crypto.apply_secret(v, a) for v in B]

if C in D:
    print("Contraseña filtrada")
else:
    print("Contraseña no encontrada")