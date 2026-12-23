import http.server
import json
import os
import threading

import pytest

from _authorization import allowed
from treatmind_security_engine.core import ExecutionStatus, PluginManager, SecurityOrchestrator
from treatmind_security_engine.scanners.api import SchemathesisScanner, register_api_plugins
from treatmind_security_engine.targets import APITarget


SPEC={"openapi":"3.0.3","info":{"title":"Local API","version":"1.0"},"paths":{"/items":{"get":{"operationId":"listItems","parameters":[{"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":10}}],"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","required":["items"],"properties":{"items":{"type":"array"}}}}}}}},"post":{"operationId":"createItem","requestBody":{"required":True,"content":{"application/json":{"schema":{"type":"object"}}}},"responses":{"201":{"description":"created"}}}}}}


class ApiHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=="/openapi.json": body=json.dumps(SPEC).encode(); status=200
        elif self.path.startswith("/items"): body=b'{"items":[]}'; status=200
        elif self.path.startswith("/broken"): body=b'{"oops":true}'; status=500
        else: body=b'{"error":"not found"}'; status=404
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def do_HEAD(self): self.send_response(200);self.end_headers()
    def log_message(self,*args):pass


class Server(http.server.ThreadingHTTPServer): daemon_threads=True


@pytest.fixture
def api_server():
    server=Server(("127.0.0.1",0),ApiHandler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:yield f"http://127.0.0.1:{server.server_port}"
    finally:server.shutdown();thread.join(timeout=2);server.server_close()


def local_target(spec_file,base_url,**kwargs):
    return APITarget(str(spec_file),"api",["127.0.0.1"],base_url=base_url,**kwargs)


def test_local_openapi_json_execution_through_orchestrator(api_server,tmp_path):
    pytest.importorskip("schemathesis")
    spec=tmp_path/"openapi.json";spec.write_text(json.dumps(SPEC),encoding="utf-8")
    target=local_target(spec,api_server,max_cases=2)
    plugins=register_api_plugins(PluginManager()); result=SecurityOrchestrator(plugins,**allowed(tmp_path,approvals=["schemathesis.test_schema"])).assess(target)
    assert len(plugins.names())==1
    assert len(result.executions)==1 and result.executions[0].status is ExecutionStatus.COMPLETED
    assert result.executions[0].tool=="schemathesis"
    scanner=SchemathesisScanner();scanner.initialize(target)
    direct=scanner.run_scan()
    assert direct.status is ExecutionStatus.COMPLETED
    assert 1 <= len(scanner.raw_results["tests"]) <= 2
    assert all(item["method"]=="GET" for item in scanner.raw_results["tests"])
    assert any(item["reason"]=="state_changing_method_requires_isolated_opt_in" for item in scanner.raw_results["skipped_operations"])


def test_yaml_loading_and_endpoint_extraction(api_server,tmp_path):
    pytest.importorskip("yaml")
    import yaml as yaml_module
    spec=tmp_path/"openapi.yaml";spec.write_text(yaml_module.safe_dump(SPEC),encoding="utf-8")
    scanner=SchemathesisScanner();scanner.initialize(local_target(spec,api_server))
    document,text,kind=scanner._load_document(); endpoints=__import__("treatmind_security_engine.scanners.api",fromlist=["_schema_summary"])._schema_summary(document)
    assert kind=="path" and {e["method"] for e in endpoints}=={"GET","POST"}
    get=next(e for e in endpoints if e["method"]=="GET")
    assert get["operation_id"]=="listItems" and get["parameters"][0]["name"]=="limit"


def test_invalid_openapi_and_unsupported_format_fail_gracefully(api_server,tmp_path):
    pytest.importorskip("schemathesis")
    spec=tmp_path/"bad.json";spec.write_text('{"swagger":"1.0","paths":{}}',encoding="utf-8")
    scanner=SchemathesisScanner();scanner.initialize(local_target(spec,api_server))
    execution=scanner.run_scan()
    assert execution.status is ExecutionStatus.FAILED and "supported" in execution.message


def test_local_openapi_size_limit_is_checked_before_unbounded_read(tmp_path):
    pytest.importorskip("yaml")
    from treatmind_security_engine.scanners.api import MAX_SPEC_BYTES
    spec=tmp_path/"too-large.json"
    spec.write_bytes(b" "*(MAX_SPEC_BYTES+1))
    scanner=SchemathesisScanner()
    scanner.initialize(APITarget(str(spec),"api",["127.0.0.1"],base_url="http://127.0.0.1:8000"))
    with pytest.raises(ValueError,match="2 MB size limit"):
        scanner._load_document()


def test_remote_openapi_size_limit_streams_and_closes_response(monkeypatch):
    pytest.importorskip("requests")
    from treatmind_security_engine.scanners.api import MAX_SPEC_BYTES
    import requests

    class LargeResponse:
        status_code=200
        headers={}
        encoding="utf-8"
        closed=False
        def raise_for_status(self):pass
        def iter_content(self,chunk_size):
            assert chunk_size==64*1024
            yield b"x"*MAX_SPEC_BYTES
            yield b"y"
        def close(self):self.closed=True

    response=LargeResponse()
    captured={}
    def fake_get(url,**kwargs):
        captured.update(url=url,kwargs=kwargs)
        return response

    monkeypatch.setattr(requests,"get",fake_get)
    target=APITarget("https://api.example.test/openapi.json","api",["api.example.test"],base_url="https://api.example.test")
    scanner=SchemathesisScanner();scanner.initialize(target)
    with pytest.raises(ValueError,match="2 MB size limit"):
        scanner._load_document()
    assert captured["kwargs"]["stream"] is True
    assert captured["kwargs"]["allow_redirects"] is False
    assert response.closed is True


def test_out_of_scope_base_and_remote_spec_rejected(tmp_path):
    spec=tmp_path/"spec.json";spec.write_text(json.dumps(SPEC),encoding="utf-8")
    with pytest.raises(ValueError): APITarget(str(spec),"api",["api.example.test"],base_url="https://other.test").validate()
    with pytest.raises(ValueError): APITarget("https://other.test/openapi.json","api",["api.example.test"],base_url="https://api.example.test").validate()


def test_state_changes_need_isolated_opt_in(api_server,tmp_path):
    spec=tmp_path/"spec.json";spec.write_text(json.dumps(SPEC),encoding="utf-8")
    with pytest.raises(ValueError):local_target(spec,api_server,allow_state_changing=True).validate()
    target=local_target(spec,api_server,allow_state_changing=True,isolated_test_environment=True)
    target.validate()


def test_auth_environment_value_is_not_recorded(api_server,tmp_path,monkeypatch):
    pytest.importorskip("schemathesis")
    spec=tmp_path/"spec.json";spec.write_text(json.dumps(SPEC),encoding="utf-8")
    monkeypatch.setenv("TREATMIND_TEST_TOKEN","very-secret")
    target=local_target(spec,api_server,auth_env="TREATMIND_TEST_TOKEN",max_cases=1)
    scanner=SchemathesisScanner();scanner.initialize(target);result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert "very-secret" not in str(scanner.raw_results)


def test_missing_auth_environment_is_reported(api_server,tmp_path,monkeypatch):
    pytest.importorskip("schemathesis")
    spec=tmp_path/"spec.json";spec.write_text(json.dumps(SPEC),encoding="utf-8")
    monkeypatch.delenv("MISSING_API_TOKEN",raising=False)
    target=local_target(spec,api_server,auth_env="MISSING_API_TOKEN")
    scanner=SchemathesisScanner();scanner.initialize(target)
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED and "MISSING_API_TOKEN" in result.message


def test_api_result_finding_classification():
    scanner=SchemathesisScanner();scanner.initialize(APITarget("https://api.example.test/openapi.json","api",["api.example.test"]))
    parsed=scanner.parse_results({"tests":[{"method":"GET","path":"/items","status_code":500,"content_type":"text/plain","validation_errors":["ST001"],"error_type":"FailureGroup"}]})
    assert {f.classification for f in scanner.generate_findings(parsed)}=={"contract_violation","potential_risk","observation"}


def test_plugin_selects_api_target_only(api_server,tmp_path):
    spec=tmp_path/"openapi.json";spec.write_text(json.dumps(SPEC),encoding="utf-8")
    manager=register_api_plugins(PluginManager())
    assert [scanner.name for scanner in manager.compatible(local_target(spec,api_server))]==["schemathesis"]


def test_authorized_remote_spec_url_is_loaded_and_tested(api_server):
    pytest.importorskip("schemathesis")
    target=APITarget(api_server+"/openapi.json","api",["127.0.0.1"],base_url=api_server,max_cases=1)
    scanner=SchemathesisScanner();scanner.initialize(target);execution=scanner.run_scan()
    assert execution.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["tests"][0]["status_code"]==200


def test_generated_case_records_reproducible_server_error(api_server,tmp_path):
    pytest.importorskip("schemathesis")
    failing={"openapi":"3.0.3","info":{"title":"Test","version":"1"},"paths":{"/broken":{"get":{"responses":{"200":{"description":"expected","content":{"application/json":{"schema":{"type":"object"}}}}}}}}}
    spec=tmp_path/"fail.json";spec.write_text(json.dumps(failing),encoding="utf-8")
    scanner=SchemathesisScanner();scanner.initialize(local_target(spec,api_server,max_cases=1));result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["tests"][0]["status_code"]==500
    assert any(f.classification=="potential_risk" for f in result.findings)
