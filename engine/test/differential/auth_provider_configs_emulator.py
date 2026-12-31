"""Compare provider configuration lifecycles in independent Auth stores."""
import csv
import http.client
import json
import sys
import tempfile
from contextlib import closing
from pathlib import Path

import cli_auth_file_roundtrip as files
from auth_providers_seed import VALID_SAML
from rest_json_errors import AUTH, PROJECT, TABLE, connections, daemon

CONFIGS = {
    "Oidc": ("oauthIdpConfigs", "oauthIdpConfigId", "oidc.demo",
             {"issuer": "https://issuer.example.test", "clientId": "client", "responseType": {"idToken": True}}),
    "Saml": ("inboundSamlConfigs", "inboundSamlConfigId", "saml.demo",
             {k: VALID_SAML[k] for k in ("idpConfig", "spConfig")}),
    "Default": ("defaultSupportedIdpConfigs", "idpId", "google.com", {"clientId": "client"}),
}


def exercise(binary, reference, cases, profile="emulator"):
    results = []
    with daemon(binary, profile, reference, auth_only=True) as (hosts, state), connections(hosts) as pool:
        conn = pool["Auth"]

        def check(method, path, body=None, expected=None, owner=True):
            headers = {"Content-Type": "application/json"}
            if owner:
                headers["Authorization"] = "Bearer owner"
            conn.request(method, path, None if body is None else json.dumps(body), headers)
            response = conn.getresponse()
            raw = response.read()
            value = json.loads(raw) if raw.startswith(b"{") else raw
            if reference and expected:
                assert response.status == expected, (method, path, response.status)
            results.append((method, path, response.status, value))

        def control(path, data):
            control_conn = pool["Control"]
            control_conn.request("POST", "/v1/sessions/default/" + path, json.dumps(data),
                                 {"Content-Type": "application/json", "Authorization": "Bearer " + state["controlToken"]})
            response = control_conn.getresponse()
            response.read()
            assert response.status == 200, (path, response.status)

        if profile == "strict":
            for kind in ("Oidc", "Default", "Saml"):
                collection, key, ident, body = CONFIGS[kind]
                base = AUTH + f"v2/projects/{PROJECT}/{collection}"
                check("GET", base, expected=200)
                create = base + "?" + key + "=" + ident
                check("POST", create, body, 200)
                if kind == "Default":
                    # Production uses CONFIGURATION_EXISTS while the Rust reference uses the status name.
                    check("POST", create, body, 409)
                    _, _, status, value = results.pop()
                    message = "ALREADY_EXISTS" if reference else "CONFIGURATION_EXISTS"
                    assert status == 409 and value == {"error": {"code": 409, "message": message, "status": "ALREADY_EXISTS"}}, (status, value)
                check("GET", base, expected=200)
                check("DELETE", base + "/" + ident, expected=200)
            return results

        for index, case in enumerate(cases):
            collection, key, ident, body = CONFIGS[case["Kind"]]
            root = AUTH + ("admin/" if case["Prefix"] == "Admin" else "") + f"v2/projects/{PROJECT}"
            project = root + "/" + collection
            tenant = root + "/tenants/tenant-a/" + collection
            base, other = (project, tenant) if case["Scope"] == "Project" else (tenant, project)
            item = base + "/" + ident
            create = base + "?" + key + "=" + ident
            check("GET", root + "/tenants/absent/" + collection)
            check("GET", base, owner=False)
            check("GET", base)
            check("GET", item, expected=404)
            check("PATCH", item, {"enabled": "invalid"}, 404)
            check("POST", create, body, owner=False)
            check("GET", item, expected=404)
            check("GET", base + "/bad!", expected=400)
            check("POST", base + "?" + key + "=bad!", body, 400)
            check("POST", create, body, 200)
            check("POST", create, body, 409)
            check("POST", create, {"enabled": 1}, 400)
            check("GET", item, expected=200)
            check("GET", other + "/" + ident, expected=404)
            check("GET", base)
            check("GET", base + "?pageToken=missing")
            check("POST", create + "2", body, 200)
            check("GET", base + "?pageSize=1")
            check("GET", base + "?pageToken=" + ident)
            check("DELETE", item + "2", expected=200)
            control("snapshots", {"name": f"providers{index}"})
            check("PATCH", item + "?updateMask=unknown", {}, 400)
            check("PATCH", item + "?updateMask=enabled", {"enabled": True}, 200)
            check("GET", item)
            control(f"snapshots/providers{index}:restore", {})
            check("GET", item)
            check("DELETE", item, expected=200)
            check("GET", item, expected=404)
            check("DELETE", item, expected=404)
            check("GET", base)
            check("POST", create, body, 200)
            control("reset", {})
            check("GET", item)
            check("DELETE", item)
    return results


def roundtrip(binary, reference):
    """Account artifacts must not carry provider configurations into a fresh daemon."""
    with tempfile.TemporaryDirectory() as folder:
        config = Path(folder) / "config.json"
        output = Path(folder) / "export"
        files.write_config(config, "emulator")
        root = AUTH + f"v2/projects/{files.PROJECT}/"
        for exporting in (True, False):
            flags = ["--export-on-exit" if exporting else "--import", str(output)]
            with files.running(binary.resolve(), reference, config, flags, None) as address:
                with closing(http.client.HTTPConnection(address, timeout=5)) as conn:
                    for collection, key, ident, body in CONFIGS.values():
                        base = root + collection
                        if exporting:
                            conn.request("POST", base + "?" + key + "=" + ident, json.dumps(body), files.HEADERS)
                        else:
                            conn.request("GET", base, headers=files.HEADERS)
                        response = conn.getresponse()
                        value = json.loads(response.read())
                        assert response.status == 200
                        if not exporting:
                            assert value == {collection: []}, collection


def main():
    with TABLE.with_name("auth-provider-configs-emulator.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    for binary, reference in ((sys.argv[2], True), (sys.argv[1], False)):
        roundtrip(Path(binary), reference)
    expected = exercise(Path(sys.argv[2]), True, cases)
    actual = exercise(Path(sys.argv[1]), False, cases)
    expected += exercise(Path(sys.argv[2]), True, cases, "strict")
    actual += exercise(Path(sys.argv[1]), False, cases, "strict")
    assert len(expected) == len(actual)
    failures = [(a[:3], b[2]) for a, b in zip(actual, expected) if a != b]
    print(f"{len(cases)} cases, {len(actual)} requests, {len(failures)} differences")
    if failures:
        raise SystemExit(str(failures[:18]))


if __name__ == "__main__":
    main()
