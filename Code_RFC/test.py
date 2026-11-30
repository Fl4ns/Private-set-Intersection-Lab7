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


if __name__ == "__main__":
    test_consistencia()
    test_distintas_contrasenas_distinta_salida()