import hashlib
import secrets
from nacl import bindings

HASH = hashlib.sha512
SUITE = b"OPRFV1-edwards25519-SHA512-adaptado"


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
    u0, u1 = uniform_bytes[:32], uniform_bytes[32:]
    Q0 = bindings.crypto_core_ed25519_from_uniform(u0)
    Q1 = bindings.crypto_core_ed25519_from_uniform(u1)
    return bindings.crypto_core_ed25519_add(Q0, Q1)


def generate_secret():
    aleatorio = secrets.token_bytes(64)
    return bindings.crypto_core_ed25519_scalar_reduce(aleatorio)


def es_punto_valido(elemento):
    try:
        return bool(bindings.crypto_core_ed25519_is_valid_point(elemento))
    except Exception:
        return False


def blind(mensaje):
    r = generate_secret()
    P = hash_to_group(mensaje)
    blinded = bindings.crypto_scalarmult_ed25519_noclamp(r, P)
    return r, blinded


def evaluate(secreto_servidor, blinded_element):
    if not es_punto_valido(blinded_element):
        raise ValueError("punto invalido")
    return bindings.crypto_scalarmult_ed25519_noclamp(secreto_servidor, blinded_element)


def _finalize_hash(mensaje, elemento_sin_ciego):
    hash_input = (
        _i2osp(len(mensaje), 2) + mensaje +
        _i2osp(len(elemento_sin_ciego), 2) + elemento_sin_ciego +
        b"Finalize"
    )
    return HASH(hash_input).digest()


def finalize(mensaje, r, evaluated_element):
    r_inv = bindings.crypto_core_ed25519_scalar_invert(r)
    unblinded = bindings.crypto_scalarmult_ed25519_noclamp(r_inv, evaluated_element)
    return _finalize_hash(mensaje, unblinded)


def salida_directa(mensaje, secreto_servidor):
    P = hash_to_group(mensaje)
    N = bindings.crypto_scalarmult_ed25519_noclamp(secreto_servidor, P)
    return _finalize_hash(mensaje, N)