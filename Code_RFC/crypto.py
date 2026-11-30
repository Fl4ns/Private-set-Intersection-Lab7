import hashlib
import secrets
import rbcl as bindings

HASH = hashlib.sha512
SUITE = b"OPRFV1-\x00-ristretto255-SHA512"


def _i2osp(n, length):
    return n.to_bytes(length, "big")


def _expand_message_xmd(mensaje, dst, length):
    b_in_bytes = HASH().digest_size
    r_in_bytes = HASH().block_size
    ell = -(-length // b_in_bytes)
    if ell > 255:
        raise ValueError("longitud invalida para expand_message_xmd")
    dst_prime = dst + _i2osp(len(dst), 1)
    z_pad = b"\x00" * r_in_bytes
    l_i_b_str = _i2osp(length, 2)
    msg_prime = z_pad + mensaje + l_i_b_str + _i2osp(0, 1) + dst_prime
    b0 = HASH(msg_prime).digest()
    b1 = HASH(b0 + _i2osp(1, 1) + dst_prime).digest()
    uniform_bytes = b1
    bi = b1
    for i in range(2, ell + 1):
        bi = HASH(bytes(x ^ y for x, y in zip(b0, bi)) + _i2osp(i, 1) + dst_prime).digest()
        uniform_bytes += bi
    return uniform_bytes[:length]


def hash_to_group(mensaje):
    dst = b"HashToGroup-" + SUITE
    uniform_bytes = _expand_message_xmd(mensaje, dst, 64)
    return bindings.crypto_core_ristretto255_from_hash(uniform_bytes)


def generate_secret():
    while True:
        secreto = bindings.crypto_core_ristretto255_scalar_random()
        if secreto != bytes(32):
            return secreto

    

def es_punto_valido(elemento):
     return (
        len(elemento) == 32
        and elemento != bytes(32)
        and bindings.crypto_core_ristretto255_is_valid_point(elemento)
    )



def blind(mensaje):
    r = generate_secret()
    P = hash_to_group(mensaje)
    blinded = bindings.crypto_scalarmult_ristretto255(r, P)
    return r, blinded


def evaluate(secreto_servidor, blinded_element):
    if not es_punto_valido(blinded_element):
        raise ValueError("punto invalido")
    
    return bindings.crypto_scalarmult_ristretto255(
            secreto_servidor, blinded_element
        )

def _finalize_hash(mensaje, elemento_sin_ciego):
    hash_input = (
        _i2osp(len(mensaje), 2) + mensaje +
        _i2osp(len(elemento_sin_ciego), 2) + elemento_sin_ciego +
        b"Finalize"
    )
    return HASH(hash_input).digest()


def finalize(mensaje, r, evaluated_element):
    if not es_punto_valido(evaluated_element):
        raise ValueError("Punto invalido")
    
    r_inv = bindings.crypto_core_ristretto255_scalar_invert(r)
    unblinded = bindings.crypto_scalarmult_ristretto255(r_inv, evaluated_element)
    return _finalize_hash(mensaje, unblinded)


def salida_directa(mensaje, secreto_servidor):
    P = hash_to_group(mensaje)
    N = bindings.crypto_scalarmult_ristretto255(secreto_servidor, P)
    return _finalize_hash(mensaje, N)