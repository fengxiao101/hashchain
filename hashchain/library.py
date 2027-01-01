"""OpenSSL called as a library, to check signatures without starting a program
for each: 4,000 a second on one processor core in place of 80.

No cryptography here either: it is the same OpenSSL, of the same version as
the program. What it says is used in one direction only:

- "Good" counts, once this library has shown that it can tell: the first good
  signature of each suite is also given to the program, and the library must
  refuse the same signature with one bit changed.
- Anything else ("bad", an error, no memory) is no verdict. The program is
  asked, as if there were no library. So a fault here can cost time, and
  cannot make a node refuse a good block.

Secret keys never come here. Signing stays in a program of its own.
"""

import ctypes
import os
import sys

_VERSION_TEXT = 0


class Library:
    def __init__(self, path: str, version: str):
        """Raises OSError or AttributeError if this is not that OpenSSL."""
        self._lib = ctypes.CDLL(path)
        pointer, size, text, number = (
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_int,
        )
        for name, result, *takes in (
            ("OpenSSL_version", text, number),
            ("EVP_PKEY_new_raw_public_key_ex", pointer, pointer, text, text, text, size),
            ("EVP_PKEY_free", None, pointer),
            ("EVP_MD_CTX_new", pointer),
            ("EVP_MD_CTX_free", None, pointer),
            (
                "EVP_DigestVerifyInit_ex",
                number,
                pointer,
                pointer,
                text,
                pointer,
                text,
                pointer,
                pointer,
            ),
            ("EVP_DigestVerify", number, pointer, text, size, text, size),
            ("ERR_clear_error", None),
        ):
            function = getattr(self._lib, name)
            function.restype, function.argtypes = result, takes
        if self._lib.OpenSSL_version(_VERSION_TEXT).decode() != version:
            raise OSError("another version than the program")
        self._shown = set()  # suites for which it has shown that it can tell

    def good(self, name: str, pubkey: bytes, message: bytes, signature: bytes, ask_program) -> bool:
        """True: a valid signature. False: no verdict, ask the program."""
        if not self._says_good(name, pubkey, message, signature):
            return False
        if name not in self._shown:
            changed = signature[:-1] + bytes([signature[-1] ^ 1])
            if not ask_program() or self._says_good(name, pubkey, message, changed):
                return False
            self._shown.add(name)
        return True

    def _says_good(self, name: str, pubkey: bytes, message: bytes, signature: bytes) -> bool:
        lib = self._lib
        key = lib.EVP_PKEY_new_raw_public_key_ex(None, name.encode(), None, pubkey, len(pubkey))
        context = lib.EVP_MD_CTX_new()
        try:
            return bool(
                key
                and context
                and lib.EVP_DigestVerifyInit_ex(context, None, None, None, None, key, None) == 1
                and lib.EVP_DigestVerify(context, signature, len(signature), message, len(message))
                == 1
            )
        finally:
            lib.ERR_clear_error()
            lib.EVP_MD_CTX_free(context)
            lib.EVP_PKEY_free(key)


def beside(program: str, version: str):
    """The library that belongs to that program, or None."""
    folder = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(program))), "lib")
    names = (
        [os.path.join(folder, "libcrypto.3.dylib")]
        if sys.platform == "darwin"
        else [
            os.path.join(folder + "64", "libcrypto.so.3"),
            os.path.join(folder, "libcrypto.so.3"),
            "libcrypto.so.3",
        ]
    )
    for path in names:
        if os.path.isabs(path) and not os.path.exists(path):
            continue
        try:
            return Library(path, version)
        except (OSError, AttributeError):
            continue
    return None
