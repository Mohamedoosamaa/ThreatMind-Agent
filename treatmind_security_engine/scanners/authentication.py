"""Password hash and JWT policy checks. No credential guessing or cracking."""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import time
from dataclasses import dataclass

from ..core.base_scanner import BaseScanner
from ..core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ..targets import AuthenticationTarget

SYNTHETIC_PASSWORD = "TreatMind synthetic functional check only"
SAFE_JWT_ALGORITHMS = {"HS256","HS384","HS512","RS256","RS384","RS512","ES256","ES384","ES512","EdDSA"}


@dataclass(frozen=True)
class PasswordPolicy:
    preferred_schemes: tuple[str, ...] = ("argon2", "bcrypt", "pbkdf2_sha256")
    deprecated_schemes: tuple[str, ...] = ("sha256_crypt", "sha1_crypt", "des_crypt", "plaintext")
    minimum_bcrypt_cost: int = 12
    minimum_argon2_memory_kib: int = 19456
    minimum_argon2_time_cost: int = 2
    minimum_argon2_parallelism: int = 1


class HashConfigurationAnalyzer:
    def __init__(self, policy=None): self.policy=policy or PasswordPolicy()
    def assess_scheme(self,scheme):
        if scheme in self.policy.deprecated_schemes:return "weak"
        if scheme in self.policy.preferred_schemes:return "acceptable"
        return "review"
    def bcrypt_cost_weak(self,cost):return cost < self.policy.minimum_bcrypt_cost
    def argon2_weak(self,params):return params.memory_cost < self.policy.minimum_argon2_memory_kib or params.time_cost < self.policy.minimum_argon2_time_cost or params.parallelism < self.policy.minimum_argon2_parallelism


class TokenMetadataParser:
    """Extract claim presence only; never emit the token or claim values."""
    @staticmethod
    def parse(token):
        if not isinstance(token,str) or len(token)>16384:raise ValueError("JWT is empty or exceeds the 16 KiB limit")
        parts=token.split(".")
        if len(parts)!=3:raise ValueError("JWT must contain three compact segments")
        def decode(part):
            padded=part+"="*((4-len(part)%4)%4)
            return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        header=decode(parts[0]);claims=decode(parts[1])
        if not isinstance(header,dict) or not isinstance(claims,dict):raise ValueError("JWT header and payload must be JSON objects")
        return {"algorithm":header.get("alg"),"type":header.get("typ"),"key_id_present":bool(header.get("kid")),"claims_present":{name:name in claims for name in ("exp","nbf","iat","iss","aud","sub")},"claims_types":{name:type(claims[name]).__name__ for name in ("iss","aud") if name in claims}}


class AuthenticationScanner(BaseScanner):
    supported_target_types={"auth"}
    def __init__(self):self.policy=PasswordPolicy();self.analyzer=HashConfigurationAnalyzer(self.policy);self.raw_results={}
    def validate_target(self,target):
        super().validate_target(target)
        if not isinstance(target,AuthenticationTarget):raise ValueError("authentication scanners require AuthenticationTarget")
    def _dependency(self,module):
        try:ok=importlib.util.find_spec(module) is not None
        except (ImportError,ValueError):ok=False
        return ok,f"Install Python dependency '{module}'."
    def _finding(self,title,description,severity,evidence,classification="configuration_warning"):
        return Finding(title,description,self.target.target_id,self.name,severity,evidence=evidence,recommendation="Use an explicitly configured modern cryptographic policy and validate it against application requirements.",confidence=0.95,classification=classification)
    def parse_results(self,raw):return raw
    def generate_findings(self,parsed):return parsed.get("findings",[])
    def _execution(self,data,start,message=""):
        self.raw_results=data
        return ToolExecution(self.name,ExecutionStatus.COMPLETED,message,data.get("findings",[]),round(time.perf_counter()-start,4))


class PasslibScanner(AuthenticationScanner):
    name="passlib";package="passlib"
    def check_dependencies(self):return self._dependency(self.package)
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            from passlib.context import CryptContext
            context=CryptContext(schemes=["argon2","bcrypt","pbkdf2_sha256","sha256_crypt"],deprecated=["sha256_crypt"],default="pbkdf2_sha256")
            supplied_hash=os.getenv("TREATMIND_PASSWORD_HASH");password=os.getenv("TREATMIND_TEST_PASSWORD")
            hash_value=supplied_hash or context.hash(password or SYNTHETIC_PASSWORD)
            scheme=context.identify(hash_value)
            if not scheme:raise ValueError("unrecognized password hash format")
            verified=None
            check_password=password if supplied_hash else (password or SYNTHETIC_PASSWORD)
            if check_password is not None:
                try:verified=context.verify(check_password,hash_value)
                except Exception:verified=False
            handler=context.handler(scheme)
            parsed_hash=handler.from_string(hash_value)
            params={}
            for attr in ("rounds","memory_cost","time_cost","parallelism","salt_size"):
                value=getattr(parsed_hash,attr,getattr(handler,attr,None))
                if value is not None:params[attr]=value
            salt=getattr(parsed_hash,"salt",None)
            if salt is not None:params["salt_length_bytes"]=len(salt)
            data={"scheme":scheme,"deprecated":scheme in self.policy.deprecated_schemes,"needs_update":bool(context.needs_update(hash_value)),"verification_performed":verified is not None,"verification_succeeded":verified,"parameters":params,"hash_value_redacted":True,"synthetic_test_used":supplied_hash is None}
            findings=[]
            if data["deprecated"] or data["needs_update"]:findings.append(self._finding("Password hash scheme needs upgrade", "The inspected Passlib hash uses a deprecated scheme or current context policy marks it for update.",Severity.MEDIUM,{"scheme":scheme,"needs_update":data["needs_update"]}))
            data["findings"]=findings
            return self._execution(data,start,"Hash scheme inspected without cracking or exporting hashes.")
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"Passlib assessment failed: {type(exc).__name__}",duration_seconds=round(time.perf_counter()-start,4))


class BcryptScanner(AuthenticationScanner):
    name="bcrypt";package="bcrypt"
    def __init__(self,cost=None):
        super().__init__();self.cost=int(cost or os.getenv("TREATMIND_BCRYPT_COST","12"))
        self.policy=PasswordPolicy(minimum_bcrypt_cost=int(os.getenv("TREATMIND_BCRYPT_MIN_COST","12")));self.analyzer=HashConfigurationAnalyzer(self.policy)
    def check_dependencies(self):return self._dependency(self.package)
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            if not 4<=self.cost<=14:raise ValueError("bcrypt generation cost must be 4-14")
            import bcrypt
            supplied=os.getenv("TREATMIND_PASSWORD_HASH");password=os.getenv("TREATMIND_TEST_PASSWORD")
            value=supplied.encode() if supplied else None
            generation_seconds=0.0
            if value is None:
                began=time.perf_counter();value=bcrypt.hashpw(SYNTHETIC_PASSWORD.encode(),bcrypt.gensalt(rounds=self.cost));generation_seconds=round(time.perf_counter()-began,4)
                check_password=SYNTHETIC_PASSWORD.encode()
            else:check_password=password.encode() if password is not None else None
            match=re.fullmatch(rb"\$2[aby]\$(\d\d)\$[./A-Za-z0-9]{53}",value)
            if not match:
                data={"format_valid":False,"hash_value_redacted":True,"verification_performed":False,"findings":[self._finding("Invalid bcrypt hash format","Supplied hash does not match the bcrypt modular format.",Severity.INFORMATIONAL,{"format_valid":False},"observation")]}
                return self._execution(data,start)
            cost=int(match.group(1));verified=None
            if check_password is not None:
                try:verified=bcrypt.checkpw(check_password,value)
                except ValueError:verified=False
            data={"format_valid":True,"minor":value[:4].decode(errors="replace"),"cost":cost,"salt_length_bytes":16,"verification_performed":verified is not None,"verification_succeeded":verified,"generation_seconds":generation_seconds,"hash_value_redacted":True,"synthetic_test_used":supplied is None}
            findings=[]
            if self.analyzer.bcrypt_cost_weak(cost):findings.append(self._finding("Bcrypt cost below policy", "The bcrypt cost factor is below the configured minimum.",Severity.MEDIUM,{"cost":cost,"minimum_cost":self.policy.minimum_bcrypt_cost}))
            data["findings"]=findings
            return self._execution(data,start)
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"Bcrypt assessment failed: {type(exc).__name__}",duration_seconds=round(time.perf_counter()-start,4))


class Argon2Scanner(AuthenticationScanner):
    name="argon2-cffi";package="argon2"
    def __init__(self,memory_cost=None,time_cost=None,parallelism=None):
        super().__init__();self.memory_cost=int(memory_cost or os.getenv("TREATMIND_ARGON2_MEMORY_KIB","19456"));self.time_cost=int(time_cost or os.getenv("TREATMIND_ARGON2_TIME_COST","2"));self.parallelism=int(parallelism or os.getenv("TREATMIND_ARGON2_PARALLELISM","1"))
        self.policy=PasswordPolicy(minimum_argon2_memory_kib=int(os.getenv("TREATMIND_ARGON2_MIN_MEMORY_KIB","19456")),minimum_argon2_time_cost=int(os.getenv("TREATMIND_ARGON2_MIN_TIME_COST","2")),minimum_argon2_parallelism=int(os.getenv("TREATMIND_ARGON2_MIN_PARALLELISM","1")));self.analyzer=HashConfigurationAnalyzer(self.policy)
    def check_dependencies(self):return self._dependency(self.package)
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            if not (8<=self.memory_cost<=65536 and 1<=self.time_cost<=4 and 1<=self.parallelism<=4):raise ValueError("Argon2 runtime settings exceed safe test bounds")
            from argon2 import PasswordHasher,extract_parameters
            from argon2.low_level import Type
            hasher=PasswordHasher(time_cost=self.time_cost,memory_cost=self.memory_cost,parallelism=self.parallelism,type=Type.ID)
            supplied=os.getenv("TREATMIND_PASSWORD_HASH");password=os.getenv("TREATMIND_TEST_PASSWORD")
            started=time.perf_counter();encoded=supplied or hasher.hash(password or SYNTHETIC_PASSWORD);generation_seconds=round(time.perf_counter()-started,4) if supplied is None else 0.0
            params=extract_parameters(encoded)
            verified=None
            if supplied and password is not None:
                try:verified=hasher.verify(encoded,password)
                except Exception:verified=False
            data={"variant":params.type.name,"version":params.version,"memory_cost_kib":params.memory_cost,"time_cost":params.time_cost,"parallelism":params.parallelism,"salt_length_bytes":params.salt_len,"hash_length_bytes":params.hash_len,"needs_rehash":hasher.check_needs_rehash(encoded),"verification_performed":verified is not None,"verification_succeeded":verified,"generation_seconds":generation_seconds,"hash_value_redacted":True,"synthetic_test_used":supplied is None}
            findings=[]
            if self.analyzer.argon2_weak(params):findings.append(self._finding("Argon2 parameters below policy", "The hash parameters do not meet one or more configured minimums.",Severity.MEDIUM,{"memory_cost_kib":params.memory_cost,"time_cost":params.time_cost,"parallelism":params.parallelism,"minimum_memory_kib":self.policy.minimum_argon2_memory_kib,"minimum_time_cost":self.policy.minimum_argon2_time_cost,"minimum_parallelism":self.policy.minimum_argon2_parallelism}))
            if data["needs_rehash"]:findings.append(self._finding("Argon2 hash needs rehash", "The configured PasswordHasher policy recommends rehashing this hash.",Severity.LOW,{"variant":params.type.name,"needs_rehash":True}))
            data["findings"]=findings
            return self._execution(data,start)
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"Argon2 assessment failed: {type(exc).__name__}",duration_seconds=round(time.perf_counter()-start,4))


class JWTScanner(AuthenticationScanner):
    token_env="";key_env="";algorithms_env="";issuer_env="";audience_env="";library=""
    def __init__(self):super().__init__();self.parser=TokenMetadataParser()
    def check_dependencies(self):
        ok,msg=self._dependency(self.library)
        if not ok:return ok,msg
        token=os.getenv(self.token_env);key=os.getenv(self.key_env)
        if not token:return False,f"CONFIG: Set {self.token_env} to a locally supplied test token."
        if not key:return False,f"CONFIG: Set {self.key_env} to a trusted signing key; decode alone is not verification."
        return True,""
    def _policy(self):
        configured=os.getenv(self.algorithms_env,"HS256")
        values={item.strip() for item in configured.split(",") if item.strip()}
        if not values or "none" in {x.casefold() for x in values} or not values.issubset(SAFE_JWT_ALGORITHMS):raise ValueError("Configured JWT algorithm allowlist is invalid or includes an unsafe algorithm")
        families={"hmac" if x.startswith("HS") else "asymmetric" for x in values}
        if len(families)>1:raise ValueError("Mixing symmetric and asymmetric JWT algorithms is disallowed")
        return sorted(values)
    def _metadata(self,token,algorithm):
        metadata=self.parser.parse(token)
        metadata["algorithm_allowed"]=metadata.get("algorithm") in algorithm and metadata.get("algorithm")!="none"
        metadata["signature_verified"]=False
        return metadata
    def parse_results(self,raw):return raw
    def generate_findings(self,parsed):return parsed.get("findings",[])


class PyJWTScanner(JWTScanner):
    name="pyjwt";library="jwt";token_env="TREATMIND_JWT_TOKEN";key_env="TREATMIND_JWT_KEY";algorithms_env="TREATMIND_JWT_ALGORITHMS";issuer_env="TREATMIND_JWT_ISSUER";audience_env="TREATMIND_JWT_AUDIENCE"
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            import jwt
            token=os.environ[self.token_env];key=os.environ[self.key_env];allowed=self._policy();meta=self._metadata(token,allowed);findings=[]
            if not meta["algorithm_allowed"]:
                findings.append(self._finding("JWT algorithm is not allowed","Token header algorithm is absent from the configured server-side allowlist.",Severity.HIGH,{"algorithm":meta["algorithm"],"allowed_algorithms":allowed}))
            else:
                options={"require":["exp"] if os.getenv("TREATMIND_JWT_REQUIRE_EXP","1")=="1" else []}
                try:
                    jwt.decode(token,key,algorithms=allowed,issuer=os.getenv(self.issuer_env) or None,audience=os.getenv(self.audience_env) or None,options=options)
                    meta["signature_verified"]=True;meta["claims_validated"]=True
                except jwt.InvalidSignatureError:findings.append(self._finding("JWT signature verification failed","Token signature does not verify with the configured key.",Severity.HIGH,{"signature_verified":False,"algorithm":meta["algorithm"]},"confirmed_validation_failure"))
                except jwt.ExpiredSignatureError:findings.append(self._finding("JWT is expired","Token exp claim is in the past.",Severity.MEDIUM,{"expired":True},"confirmed_validation_failure"))
                except jwt.MissingRequiredClaimError as exc:findings.append(self._finding("JWT is missing a required claim","Token lacks a required security claim.",Severity.MEDIUM,{"missing_claim":getattr(exc,"claim",None)},"confirmed_validation_failure"))
                except jwt.InvalidIssuerError:findings.append(self._finding("JWT issuer validation failed","Token issuer does not match configured issuer.",Severity.MEDIUM,{"issuer_configured":bool(os.getenv(self.issuer_env))},"confirmed_validation_failure"))
                except jwt.InvalidAudienceError:findings.append(self._finding("JWT audience validation failed","Token audience does not match configured audience.",Severity.MEDIUM,{"audience_configured":bool(os.getenv(self.audience_env))},"confirmed_validation_failure"))
                except Exception as exc:findings.append(self._finding("JWT validation failed","Token claims or signature could not be validated.",Severity.INFORMATIONAL,{"error_type":type(exc).__name__},"confirmed_validation_failure"))
            claims=meta["claims_present"]
            if os.getenv("TREATMIND_JWT_REQUIRE_EXP","1")=="1" and not claims["exp"] and not any(f.title=="JWT is missing a required claim" for f in findings):findings.append(self._finding("JWT expiration claim missing","Token metadata contains no exp claim while policy requires expiration.",Severity.MEDIUM,{"exp_present":False}))
            data={"library":self.name,"metadata":meta,"findings":findings,"token_redacted":True,"key_redacted":True}
            return self._execution(data,start,"JWT metadata is untrusted until signature validation succeeds.")
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"PyJWT assessment failed: {type(exc).__name__}",duration_seconds=round(time.perf_counter()-start,4))


class JoseScanner(JWTScanner):
    name="python-jose";library="jose";token_env="TREATMIND_JOSE_TOKEN";key_env="TREATMIND_JOSE_KEY";algorithms_env="TREATMIND_JOSE_ALGORITHMS";issuer_env="TREATMIND_JOSE_ISSUER";audience_env="TREATMIND_JOSE_AUDIENCE"
    def run_scan(self):
        start=time.perf_counter()
        try:
            self.validate_target(self.target)
            from jose import jwt
            from jose.exceptions import ExpiredSignatureError, JWTClaimsError, JWTError
            token=os.environ[self.token_env];key=os.environ[self.key_env];allowed=self._policy();meta=self._metadata(token,allowed);findings=[]
            if not meta["algorithm_allowed"]:findings.append(self._finding("JOSE algorithm is not allowed","Token header algorithm is absent from the configured server-side allowlist.",Severity.HIGH,{"algorithm":meta["algorithm"],"allowed_algorithms":allowed}))
            else:
                options={"require_exp":os.getenv("TREATMIND_JOSE_REQUIRE_EXP","1")=="1"}
                try:
                    jwt.decode(token,key,algorithms=allowed,issuer=os.getenv(self.issuer_env) or None,audience=os.getenv(self.audience_env) or None,options=options)
                    meta["signature_verified"]=True;meta["claims_validated"]=True
                except ExpiredSignatureError:findings.append(self._finding("JOSE token is expired","Token exp claim is in the past.",Severity.MEDIUM,{"expired":True},"confirmed_validation_failure"))
                except JWTClaimsError:findings.append(self._finding("JOSE claim validation failed","Token issuer, audience, or required claims did not satisfy the configured policy.",Severity.MEDIUM,{"issuer_configured":bool(os.getenv(self.issuer_env)),"audience_configured":bool(os.getenv(self.audience_env))},"confirmed_validation_failure"))
                except JWTError as exc:findings.append(self._finding("JOSE token verification failed","Token signature or structure could not be validated.",Severity.HIGH,{"error_type":type(exc).__name__},"confirmed_validation_failure"))
            if os.getenv("TREATMIND_JOSE_REQUIRE_EXP","1")=="1" and not meta["claims_present"]["exp"] and not any("claim validation" in f.title.lower() for f in findings):findings.append(self._finding("JOSE expiration claim missing","Token metadata contains no exp claim while policy requires expiration.",Severity.MEDIUM,{"exp_present":False}))
            data={"library":self.name,"metadata":meta,"findings":findings,"token_redacted":True,"key_redacted":True}
            return self._execution(data,start,"JOSE metadata is untrusted until signature validation succeeds.")
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"JOSE assessment failed: {type(exc).__name__}",duration_seconds=round(time.perf_counter()-start,4))


AUTHENTICATION_SCANNERS=(PasslibScanner,BcryptScanner,Argon2Scanner,PyJWTScanner,JoseScanner)
def register_authentication_plugins(plugin_manager):
    for scanner in AUTHENTICATION_SCANNERS:plugin_manager.register(scanner)
    return plugin_manager
