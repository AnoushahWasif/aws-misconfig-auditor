from collections.abc import Iterator
from pathlib import Path

import pytest
from fake_ollama import FakeOllama
from moto import mock_aws

PROFILE = "audit"
MOTO_ACCOUNT = "123456789012"

CREDENTIAL_VARIABLES = [
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
]


@pytest.fixture(autouse=True)
def no_real_aws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Runs before every test: no real credentials can be found, from any source.

    A test that reaches boto3 outside the moto mock then fails here with NoCredentialsError,
    instead of signing a request with whatever account the machine is set up for.
    """
    for name in CREDENTIAL_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


@pytest.fixture
def aws(no_real_aws: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Fake AWS, with a throwaway config holding only the 'audit' profile and fake keys."""
    config = tmp_path / "aws-config"
    config.write_text(f"[profile {PROFILE}]\nregion = us-east-1\n")
    credentials = tmp_path / "aws-credentials"
    credentials.write_text(
        f"[{PROFILE}]\naws_access_key_id = AKIAFAKEFAKEFAKEFAKE\naws_secret_access_key = fake\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    with mock_aws():
        yield


@pytest.fixture
def server() -> Iterator[FakeOllama]:
    """A fake Ollama server on a random local port."""
    fake = FakeOllama()
    yield fake
    fake.close()
