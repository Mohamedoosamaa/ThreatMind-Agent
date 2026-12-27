import base64
import json
import time

import pytest

# These tests exercise the real optional 'auth' extra libraries; skip cleanly when it is not installed.
bcrypt = pytest.importorskip("bcrypt")
jwt = pytest.importorskip("jwt")
jose_jwt = pytest.importorskip("jose.jwt")
PasswordHasher = pytest.importorskip("argon2").PasswordHasher

from _authorization import allowed, asks
from treatmind_security_engine.core import ExecutionStatus, PluginManager, SecurityOrchestrator
from treatmind_security_engine.scanners.authentication import (
    Argon2Scanner, BcryptScanner, JoseScanner, PasslibScanner, PyJWTScanner,
    register_authentication_plugins,
)
from treatmind_security_engine.targets import AuthenticationTarget


def target():return AuthenticationTarget("local-auth-test","auth",["local-auth-test"])


TEST_KEY = "test-key-material-that-is-long-enough-for-hs256"


def jwt_token(alg="HS256",key=TEST_KEY,claims=None):
    return jwt.encode(claims or {"sub":"synthetic","exp":int(time.time())+300,"iss":"issuer-test","aud":"aud-test"},key,algorithm=alg)


def configure_pyjwt(monkeypatch,token,key=TEST_KEY,algorithms="HS256"):
    monkeypatch.setenv("TREATMIND_JWT_TOKEN",token);monkeypatch.setenv("TREATMIND_JWT_KEY",key);monkeypatch.setenv("TREATMIND_JWT_ALGORITHMS",algorithms)
    monkeypatch.setenv("TREATMIND_JWT_ISSUER","issuer-test");monkeypatch.setenv("TREATMIND_JWT_AUDIENCE","aud-test")


def configure_jose(monkeypatch,token,key=TEST_KEY,algorithms="HS256"):
    monkeypatch.setenv("TREATMIND_JOSE_TOKEN",token);monkeypatch.setenv("TREATMIND_JOSE_KEY",key);monkeypatch.setenv("TREATMIND_JOSE_ALGORITHMS",algorithms)
    monkeypatch.setenv("TREATMIND_JOSE_ISSUER","issuer-test");monkeypatch.setenv("TREATMIND_JOSE_AUDIENCE","aud-test")


def test_passlib_generates_identifies_and_verifies_synthetic_hash():
    scanner=PasslibScanner();scanner.initialize(target());result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["scheme"]=="pbkdf2_sha256"
    assert scanner.raw_results["verification_succeeded"] is True
    assert scanner.raw_results["parameters"]["rounds"]>=29000
    assert scanner.raw_results["hash_value_redacted"] is True


def test_passlib_supplied_hash_verified_without_returning_hash(monkeypatch):
    from passlib.hash import sha256_crypt
    encoded=sha256_crypt.using(rounds=1000).hash("synthetic-pass")
    monkeypatch.setenv("TREATMIND_PASSWORD_HASH",encoded);monkeypatch.setenv("TREATMIND_TEST_PASSWORD","synthetic-pass")
    scanner=PasslibScanner();scanner.initialize(target());result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["scheme"]=="sha256_crypt" and scanner.raw_results["verification_succeeded"] is True
    assert encoded not in str(scanner.raw_results)
    assert any(f.title=="Password hash scheme needs upgrade" for f in result.findings)


def test_bcrypt_synthetic_generation_verification_cost_and_invalid_hash(monkeypatch):
    scanner=BcryptScanner(cost=4);scanner.initialize(target());result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["verification_succeeded"] is True
    assert scanner.raw_results["cost"]==4
    assert any(f.title=="Bcrypt cost below policy" for f in result.findings)
    monkeypatch.setenv("TREATMIND_PASSWORD_HASH","not-a-bcrypt-hash")
    scanner=BcryptScanner(cost=4);scanner.initialize(target());result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED and scanner.raw_results["format_valid"] is False


def test_bcrypt_supplied_hash_verification_redacts_plaintext(monkeypatch):
    password="confidential-test-value"
    encoded=bcrypt.hashpw(password.encode(),bcrypt.gensalt(rounds=12)).decode()
    monkeypatch.setenv("TREATMIND_PASSWORD_HASH",encoded);monkeypatch.setenv("TREATMIND_TEST_PASSWORD",password)
    scanner=BcryptScanner();scanner.initialize(target());scanner.run_scan()
    assert scanner.raw_results["verification_succeeded"] is True
    assert encoded not in str(scanner.raw_results) and password not in str(scanner.raw_results)


def test_argon2_parameters_variant_verify_and_rehash(monkeypatch):
    old=PasswordHasher(time_cost=1,memory_cost=8192,parallelism=1).hash("synthetic")
    monkeypatch.setenv("TREATMIND_PASSWORD_HASH",old);monkeypatch.setenv("TREATMIND_TEST_PASSWORD","synthetic")
    scanner=Argon2Scanner();scanner.initialize(target());result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["variant"]=="ID"
    assert scanner.raw_results["verification_succeeded"] is True
    assert scanner.raw_results["needs_rehash"] is True
    assert any(f.title=="Argon2 parameters below policy" for f in result.findings)
    assert old not in str(scanner.raw_results)


def test_pyjwt_signature_expiration_algorithm_and_claim_policies(monkeypatch):
    token=jwt_token();configure_pyjwt(monkeypatch,token)
    scanner=PyJWTScanner();scanner.initialize(target());result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED and scanner.raw_results["metadata"]["signature_verified"] is True
    assert token not in str(scanner.raw_results)

    configure_pyjwt(monkeypatch,jwt_token(key="wrong-key-material-that-is-also-long-enough"))
    scanner=PyJWTScanner();scanner.initialize(target());result=scanner.run_scan()
    assert any(f.title=="JWT signature verification failed" for f in result.findings)

    expired=jwt_token(claims={"sub":"synthetic","exp":int(time.time())-50,"iss":"issuer-test","aud":"aud-test"})
    configure_pyjwt(monkeypatch,expired);scanner=PyJWTScanner();scanner.initialize(target());result=scanner.run_scan()
    assert any(f.title=="JWT is expired" for f in result.findings)


def test_pyjwt_none_missing_exp_issuer_audience_and_allowlist(monkeypatch):
    none_token=jwt.encode({"sub":"synthetic","exp":int(time.time())+60},key="",algorithm="none")
    configure_pyjwt(monkeypatch,none_token)
    scanner=PyJWTScanner();scanner.initialize(target());result=scanner.run_scan()
    assert any(f.title=="JWT algorithm is not allowed" for f in result.findings)
    assert scanner.raw_results["metadata"]["signature_verified"] is False

    missing=jwt_token(claims={"sub":"synthetic","iss":"bad-issuer","aud":"bad-audience"})
    configure_pyjwt(monkeypatch,missing);scanner=PyJWTScanner();scanner.initialize(target());result=scanner.run_scan()
    assert any(f.title=="JWT is missing a required claim" for f in result.findings)

    configure_pyjwt(monkeypatch,jwt_token(),algorithms="none")
    scanner=PyJWTScanner();scanner.initialize(target());assert scanner.run_scan().status is ExecutionStatus.FAILED


def test_jose_signature_and_validation(monkeypatch):
    token=jose_jwt.encode({"sub":"synthetic","exp":int(time.time())+300,"iss":"issuer-test","aud":"aud-test"},TEST_KEY,algorithm="HS256")
    configure_jose(monkeypatch,token)
    scanner=JoseScanner();scanner.initialize(target());result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED and scanner.raw_results["metadata"]["signature_verified"] is True
    assert token not in str(scanner.raw_results)

    bad=jose_jwt.encode({"sub":"synthetic","exp":int(time.time())+300,"iss":"issuer-test","aud":"aud-test"},"wrong-key-material-that-is-also-long-enough",algorithm="HS256")
    configure_jose(monkeypatch,bad);scanner=JoseScanner();scanner.initialize(target());result=scanner.run_scan()
    assert any(f.title=="JOSE token verification failed" for f in result.findings)

    expired=jose_jwt.encode({"exp":int(time.time())-20},TEST_KEY,algorithm="HS256")
    configure_jose(monkeypatch,expired);scanner=JoseScanner();scanner.initialize(target());result=scanner.run_scan()
    assert any(f.title=="JOSE token is expired" for f in result.findings)


def test_jwt_missing_configuration_and_plugin_orchestrator(monkeypatch, tmp_path):
    for name in ("TREATMIND_JWT_TOKEN","TREATMIND_JWT_KEY","TREATMIND_JOSE_TOKEN","TREATMIND_JOSE_KEY"):monkeypatch.delenv(name,raising=False)
    manager=register_authentication_plugins(PluginManager())
    assert len(manager.names())==5
    result=SecurityOrchestrator(manager,**allowed(tmp_path,approvals=asks("bcrypt.analyze_hash"))).assess(target())
    assert len(result.executions)==5
    assert next(x for x in result.executions if x.tool=="pyjwt").status is ExecutionStatus.REQUIRES_CONFIGURATION
    assert next(x for x in result.executions if x.tool=="python-jose").status is ExecutionStatus.REQUIRES_CONFIGURATION
    assert next(x for x in result.executions if x.tool=="bcrypt").status is ExecutionStatus.COMPLETED


@pytest.mark.parametrize("algorithms", ["HS256,RS256", "RS256, HS512", "ES256,HS256"])
@pytest.mark.parametrize("scanner_class, configure", [(PyJWTScanner, configure_pyjwt), (JoseScanner, configure_jose)])
def test_mixed_kinds_of_algorithms_are_refused(monkeypatch, scanner_class, configure, algorithms):
    """The published weakness of python-jose (CVE-2026-85394) needs such a list, see requirements/known-advisories.json."""
    configure(monkeypatch, jwt_token(), algorithms=algorithms)
    scanner = scanner_class()
    scanner.initialize(target())
    assert scanner.run_scan().status is ExecutionStatus.FAILED
    with pytest.raises(ValueError, match="Mixing symmetric and asymmetric"):
        scanner._policy()
