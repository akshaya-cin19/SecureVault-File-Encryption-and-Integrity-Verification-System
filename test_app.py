import io

import pytest

import crypto_utils
from app import create_app

PASSWORD = "correct-horse-1"


def test_round_trip():
    blob = crypto_utils.encrypt(b"hello", "a.txt", PASSWORD)
    assert crypto_utils.decrypt(blob, PASSWORD) == (b"hello", "a.txt")


def test_wrong_password():
    blob = crypto_utils.encrypt(b"hello", "a.txt", PASSWORD)
    with pytest.raises(crypto_utils.DecryptError):
        crypto_utils.decrypt(blob, "wrong-password")


def test_modified_file():
    blob = bytearray(crypto_utils.encrypt(b"hello", "a.txt", PASSWORD))
    blob[-1] ^= 1
    with pytest.raises(crypto_utils.DecryptError):
        crypto_utils.decrypt(bytes(blob), PASSWORD)


def test_api_encrypt_and_verify(tmp_path):
    client = create_app(str(tmp_path / "t.db")).test_client()
    headers = {"X-Requested-With": "SecureVault"}
    res = client.post("/api/encrypt", headers=headers,
                      data={"file": (io.BytesIO(b"hi"), "a.txt"), "password": PASSWORD})
    assert res.status_code == 200
    res = client.post("/api/verify", headers=headers,
                      data={"file": (io.BytesIO(res.data), "a.txt.enc")})
    assert res.get_json()["ok"]


def test_request_without_header_is_blocked(tmp_path):
    client = create_app(str(tmp_path / "t.db")).test_client()
    assert client.post("/api/encrypt").status_code == 403
