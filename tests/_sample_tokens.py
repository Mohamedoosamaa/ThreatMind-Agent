"""Dashboard tokens for tests. The server accepts no weak token, also not in tests, so there is no switch to turn that off."""
import base64
import hashlib


def sample_token(label: str) -> str:
    """The same token for the same label. It looks random, but it is no secret: never use it outside the tests."""
    return base64.urlsafe_b64encode(hashlib.sha256(b"treatmind test token " + label.encode()).digest()).rstrip(b"=").decode()
