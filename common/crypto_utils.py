from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa


BytesLike = Union[bytes, str]


class KeyAlgorithm(str, Enum):
    RSA = "rsa"
    ED25519 = "ed25519"


PRIVATE_KEY_FILENAME = "private_key.pem"
PUBLIC_KEY_FILENAME = "public_key.pem"


RSAPrivateKey = rsa.RSAPrivateKey
RSAPublicKey = rsa.RSAPublicKey
Ed25519PrivateKey = ed25519.Ed25519PrivateKey
Ed25519PublicKey = ed25519.Ed25519PublicKey
PrivateKey = Union[RSAPrivateKey, Ed25519PrivateKey]
PublicKey = Union[RSAPublicKey, Ed25519PublicKey]


class CryptoError(ValueError):
    pass


@dataclass(frozen=True)
class KeyPairPaths:
    private_key: Path
    public_key: Path


@dataclass(frozen=True)
class KeyPair:
    algorithm: KeyAlgorithm
    private_key: PrivateKey
    public_key: PublicKey
    private_key_pem: str
    public_key_pem: str
    paths: KeyPairPaths | None = None


def _normalize_algorithm(algorithm: str | KeyAlgorithm) -> KeyAlgorithm:
    if isinstance(algorithm, KeyAlgorithm):
        return algorithm

    value = algorithm.strip().lower()
    try:
        return KeyAlgorithm(value)
    except ValueError as exc:
        valid_algorithms = ", ".join(item.value for item in KeyAlgorithm)
        raise CryptoError(
            f"Unsupported key algorithm {algorithm!r}. Expected one of: {valid_algorithms}."
        ) from exc


def _coerce_data(data: BytesLike) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"Expected bytes or str, got {type(data)!r}.")


def generate_private_key(algorithm: str | KeyAlgorithm = KeyAlgorithm.ED25519) -> PrivateKey:
    normalized = _normalize_algorithm(algorithm)
    if normalized is KeyAlgorithm.ED25519:
        return ed25519.Ed25519PrivateKey.generate()
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def infer_key_algorithm(key: PrivateKey | PublicKey) -> KeyAlgorithm:
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return KeyAlgorithm.ED25519
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return KeyAlgorithm.RSA
    raise CryptoError(f"Unsupported key type {type(key)!r}.")


def private_key_to_pem(private_key: PrivateKey) -> str:
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem_bytes.decode("ascii")


def public_key_to_pem(public_key: PublicKey) -> str:
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem_bytes.decode("ascii")


def load_private_key(path: str | Path) -> PrivateKey:
    key_bytes = Path(path).read_bytes()
    return serialization.load_pem_private_key(key_bytes, password=None)


def load_public_key(path: str | Path) -> PublicKey:
    key_bytes = Path(path).read_bytes()
    return serialization.load_pem_public_key(key_bytes)


def load_private_key_from_pem(pem: str | bytes) -> PrivateKey:
    return serialization.load_pem_private_key(_coerce_data(pem), password=None)


def load_public_key_from_pem(pem: str | bytes) -> PublicKey:
    return serialization.load_pem_public_key(_coerce_data(pem))


def create_key_pair(algorithm: str | KeyAlgorithm = KeyAlgorithm.ED25519) -> KeyPair:
    private_key = generate_private_key(algorithm)
    public_key = private_key.public_key()
    normalized = infer_key_algorithm(private_key)
    return KeyPair(
        algorithm=normalized,
        private_key=private_key,
        public_key=public_key,
        private_key_pem=private_key_to_pem(private_key),
        public_key_pem=public_key_to_pem(public_key),
    )


def save_key_pair(
    directory: str | Path,
    algorithm: str | KeyAlgorithm = KeyAlgorithm.ED25519,
    *,
    overwrite: bool = False,
) -> KeyPair:
    base_dir = Path(directory)
    base_dir.mkdir(parents=True, exist_ok=True)

    private_key_path = base_dir / PRIVATE_KEY_FILENAME
    public_key_path = base_dir / PUBLIC_KEY_FILENAME
    paths = KeyPairPaths(private_key=private_key_path, public_key=public_key_path)

    if not overwrite and private_key_path.exists() and public_key_path.exists():
        private_key = load_private_key(private_key_path)
        public_key = load_public_key(public_key_path)
        return KeyPair(
            algorithm=infer_key_algorithm(private_key),
            private_key=private_key,
            public_key=public_key,
            private_key_pem=private_key_to_pem(private_key),
            public_key_pem=public_key_to_pem(public_key),
            paths=paths,
        )

    if not overwrite and (private_key_path.exists() or public_key_path.exists()):
        raise CryptoError(
            "Refusing to overwrite a partial keypair. Remove the existing key file or pass overwrite=True."
        )

    key_pair = create_key_pair(algorithm)
    private_key_path.write_text(key_pair.private_key_pem, encoding="ascii")
    public_key_path.write_text(key_pair.public_key_pem, encoding="ascii")
    return KeyPair(
        algorithm=key_pair.algorithm,
        private_key=key_pair.private_key,
        public_key=key_pair.public_key,
        private_key_pem=key_pair.private_key_pem,
        public_key_pem=key_pair.public_key_pem,
        paths=paths,
    )


def sign_data(private_key: PrivateKey, data: BytesLike) -> bytes:
    payload = _coerce_data(data)
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return private_key.sign(payload)
    if isinstance(private_key, rsa.RSAPrivateKey):
        return private_key.sign(
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    raise CryptoError(f"Unsupported private key type {type(private_key)!r}.")


def verify_signature(public_key: PublicKey, data: BytesLike, signature: bytes) -> bool:
    payload = _coerce_data(data)
    try:
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, payload)
            return True
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature,
                payload,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
    except InvalidSignature:
        return False

    raise CryptoError(f"Unsupported public key type {type(public_key)!r}.")
