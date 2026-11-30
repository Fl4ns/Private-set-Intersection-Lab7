import crypto


def test_consistencia():
    sk = crypto.generate_secret()
    pw = b"password"

    r, blinded = crypto.blind(pw)
    evaluated = crypto.evaluate(sk, blinded)
    salida_cliente = crypto.finalize(pw, r, evaluated)

    salida_servidor = crypto.salida_directa(pw, sk)

    assert salida_cliente == salida_servidor, "la salida del cliente no coincide con la del servidor"
    print("OK: Blind/Evaluate/Finalize coincide con salida_directa")


def test_distintas_contrasenas_distinta_salida():
    sk = crypto.generate_secret()
    s1 = crypto.salida_directa(b"password", sk)
    s2 = crypto.salida_directa(b"otraclave", sk)
    assert s1 != s2, "contrasenas distintas no deberian dar la misma salida"
    print("OK: contrasenas distintas producen salidas distintas")




def test_punto_invalido():
    import requests
    import base64

    punto_invalido = bytes(32)

    respuesta = requests.post(
        "http://127.0.0.1:5000/check",
        json={
            "blinded": base64.b64encode(punto_invalido).decode()
        }
    )

    assert respuesta.status_code == 400
    print("OK: punto invalido rechazado")



def test_rfc9497():
    from unittest.mock import patch

    mensaje = bytes.fromhex("00")

    sk = bytes.fromhex(
        "5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e"
    )

    r = bytes.fromhex(
        "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"
    )

    with patch.object(crypto, "generate_secret", return_value=r):
        r, blinded = crypto.blind(mensaje)

    evaluated = crypto.evaluate(sk, blinded)
    salida = crypto.finalize(mensaje, r, evaluated)

    assert blinded.hex() == "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c"

    assert evaluated.hex() == "7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e"

    assert salida.hex() == (
        "527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb770826"
        "4e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6"
    )

    print("OK: vector oficial RFC 9497")



if __name__ == "__main__":
    test_consistencia()
    test_distintas_contrasenas_distinta_salida()
    test_punto_invalido()
    test_rfc9497()