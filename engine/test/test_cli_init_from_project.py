"""Offline and subprocess tests for read-only init suggestions."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).resolve().parents[1] / "build/femu_cli"
SECRET = "NEVER_COPY_THIS_VALUE"
PROJECT = "demo-source"


def full():
    return dict(
        projectId=PROJECT,
        authConfig=dict(
            authorizedDomains=["localhost", "example.com"],
            signIn=dict(allowDuplicateEmails=False, email=dict(enabled=True, passwordRequired=True),
                        anonymous=dict(enabled=True), phoneNumber=dict(enabled=True, testPhoneNumbers={"+15551234567": SECRET})),
            mfa=dict(state="ENABLED", enabledProviders=["PHONE_SMS", "bad"],
                     providerConfigs=[dict(state="ENABLED", totpProviderConfig=dict(adjacentIntervals=3))]),
            multiTenant=dict(allowTenants=True), client=dict(permissions=dict(disabledUserSignup=True, disabledUserDeletion=False)),
            passwordPolicyConfig=dict(passwordPolicyEnforcementState="ENFORCE",
                                      passwordPolicyVersions=[dict(customStrengthOptions=dict(minPasswordLength=9, containsNumericCharacter=True, containsUppercaseCharacter=True))]),
            blockingFunctions=dict(triggers=dict(beforeCreate=dict(functionUri="https://region-demo-source.cloudfunctions.net/checkUser"))),
            apiKey=SECRET, secret=SECRET, privateKey=SECRET, accessToken=SECRET, refreshToken=SECRET),
        oidcConfigs=dict(oauthIdpConfigs=[dict(name="projects/demo-source/oauthIdpConfigs/oidc.local", clientId="abc",
                                               responseType=dict(idToken=True), issuer="https://example.com", enabled=True, clientSecret=SECRET)]),
        samlConfigs=dict(inboundSamlConfigs=[dict(name="saml.local", idpConfig=dict(idpEntityId="example",
                                                  idpCertificates=[dict(x509Certificate=SECRET)]))]),
        tenants=dict(tenants=[dict(name="projects/demo-source/tenants/tenant-one", displayName="TenantOne")]),
        firestoreDatabase=dict(databaseEdition="DATABASE_EDITION_ENTERPRISE", type="FIRESTORE_NATIVE", locationId="us-central1"),
        storageBuckets=dict(items=[dict(name=PROJECT + ".appspot.com", cors=[dict(origin=["*"], method=["GET"],
                                                                                 responseHeader=["Content-Type"], maxAgeSeconds=60)]),
                                   dict(name=PROJECT + ".firebasestorage.app")]),
        appCheckServices=dict(services=[dict(name="projects/123/services/" + host + ".googleapis.com",
                                            enforcementMode="UNENFORCED" if host == "firebasestorage" else "ENFORCED")
                                        for host in ("firestore", "firebasestorage", "identitytoolkit", "firebasedatabase")]),
        projectMeta=dict(name="projects/123456789"))


class Suggest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "fireemu.toml"
        self.env = dict(os.environ, PATH=str(self.root))
        self.env.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
        self.env.pop("GOOGLE_CLOUD_QUOTA_PROJECT", None)
        self.env.pop("FIREEMU_GCP_ACCESS_TOKEN", None)

    def cli(self, *args, ok=True):
        p = subprocess.run([CLI, *args], cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode == 0, ok, (p.stdout, p.stderr))
        self.assertNotIn(SECRET, p.stdout + p.stderr)
        self.assertNotIn("firebase.toml", p.stdout + p.stderr)
        return p

    def bundle(self, obj, *args, ok=True):
        (self.root / "bundle.json").write_text(json.dumps(obj))
        return self.cli("init", "--from-bundle", "bundle.json", *args, ok=ok)

    def plan(self, text):
        self.assertNotIn(SECRET, text)
        (self.root / "generated.toml").write_text(text)
        self.cli("up", "--plan", "--config", "generated.toml")

    def test_section_names(self):
        public = ["pubsubTopics", "pubsubSubscriptions", "pubsubSchemas", "firestoreIndexes", "remoteConfig",
                  "rtdbRules", "storageRules", "hostingSites", "functions", "eventarcChannels",
                  "cloudTasksQueues", "firestoreRules", "rtdbInstances", "extensions"]
        private = [SECRET, "AIzaSyFakeKeyName12345678901234567890", "pubsubTopics\0" + SECRET]
        data = dict.fromkeys(public, SECRET)
        data["projectId"] = PROJECT
        data["authConfig"] = {}
        preview = self.bundle(data)
        for output in (preview.stdout, preview.stderr):
            self.assertNotIn(SECRET, output)
            for key in public:
                self.assertIn(": " + key + "\n", output)
        redacted_data = dict.fromkeys(private, SECRET)
        redacted_data["projectId"] = PROJECT
        redacted_data["authConfig"] = {}
        preview_r = self.bundle(redacted_data)
        written = self.bundle(redacted_data, "--write")
        self.assertEqual(written.stdout, "")
        for output in (preview_r.stdout, preview_r.stderr, written.stderr, self.dest.read_text()):
            for key in private:
                self.assertNotIn(key, output)
            self.assertEqual(output.count("[redacted]"), 3)

    def test_trigger_examples(self):
        configurable = ["beforeCreate", "beforeSignIn"]
        unsupported = ["beforeSendEmail", "beforeSendSms"]
        for value in (None, False, SECRET, [], {}, {"functionUri": SECRET}):
            triggers = dict.fromkeys(configurable + unsupported, value)
            p = self.bundle(dict(projectId=PROJECT, authConfig=dict(blockingFunctions=dict(triggers=triggers))))
            for event in configurable:
                example = f'# auth.blockingFunctions.triggers.{event}.function = "localFunction"'
                self.assertEqual(p.stdout.count(example), int(bool(value) and isinstance(value, dict)), value)
            for event in unsupported:
                self.assertNotIn(f"auth.blockingFunctions.triggers.{event}.function", p.stdout)
            if bool(value) and isinstance(value, dict):
                uncommented = p.stdout.replace("# auth.blockingFunctions.triggers.", "auth.blockingFunctions.triggers.")
                self.plan(uncommented)

    def test_storage_hints(self):
        enabled = dict(enabled=True)
        for field, value in [("defaultEventBasedHold", True), ("iamConfiguration", dict(uniformBucketLevelAccess=enabled)),
                             ("retentionPolicy", dict(retentionPeriod="60")), ("versioning", enabled),
                             ("autoclass", enabled), ("lifecycle", dict(rule=[{}]))]:
            bucket = {"name": "bucket-one", field: value}
            p = self.bundle(dict(projectId=PROJECT, storageBuckets=dict(items=[bucket])))
            for output in (p.stdout, p.stderr):
                self.assertIn("storageBuckets." + field, output)
                self.assertEqual(output.count("Configure via the Storage API."), int(field != "autoclass"), field)

    def test_omissions(self):
        sections = ["pubsubTopics", "pubsubSchemas", "firestoreIndexes", "remoteConfig"]
        auth_fields = ["smsRegionConfig", "blockingFunctions", "quota"]
        storage_fields = ["defaultEventBasedHold", "uniformBucketLevelAccess", "retentionPolicy",
                          "versioning", "autoclass", "lifecycle.rule"]
        for safe, auth, storage in [(True, True, True), (False, False, False), (True, False, False),
                                    (False, True, False), (False, False, True)]:
            data = dict(projectId=PROJECT, statuses={}, appCheckServices=dict(services=[]), authConfig={k: {"value": SECRET} if auth else {} for k in auth_fields})
            if auth:
                data["authConfig"]["blockingFunctions"] = dict(triggers=dict(beforeCreate=dict(function=SECRET)))
            keys = sections if safe else ["bad\n" + SECRET, "bad\0key", "a" * 65, "token=" + SECRET, ""]
            data.update({key: SECRET for key in keys})
            enabled = dict(enabled=storage)
            bucket = dict(defaultEventBasedHold=storage, iamConfiguration=dict(uniformBucketLevelAccess=enabled),
                          retentionPolicy={"value": SECRET} if storage else {}, versioning=enabled,
                          autoclass=enabled, lifecycle=dict(rule=[SECRET] if storage else []))
            data["storageBuckets"] = dict(items=[dict(bucket, name=name) for name in ("bucket-one", "bucket-two")])
            p = self.bundle(data)
            self.plan(p.stdout)
            for output in (p.stderr, p.stdout):
                notes = "\n".join(line for line in output.splitlines() if line.startswith("# note:" if output == p.stdout else "note:"))
                self.assertEqual(notes.count("unsupported bundle section"), len(keys))
                self.assertEqual(notes.count("[redacted]"), 0 if safe else len(keys))
                self.assertEqual(notes.count("Storage API"), 5 if storage else 0)
                self.assertEqual(notes.count("Configure the Functions source in firebase.json and auth.blockingFunctions in fireemu.toml."), int(auth))
                self.assertEqual(output.count("Configure a local Functions runtime"), int(auth and output == p.stdout))
                for key in sections if safe else ["[redacted]"]:
                    self.assertIn(key, notes)
                self.assertNotIn("bad", output)
                self.assertNotIn("a" * 65, output)
                for fields, active in ((auth_fields, auth), (storage_fields, storage)):
                    for field in fields:
                        self.assertEqual(notes.count(field + " is not automatically"), int(active), notes)
        malformed = dict(name="bucket-one", retentionPolicy=[SECRET], lifecycle=dict(rule={"value": SECRET}),
                         versioning=dict(enabled="true"), defaultEventBasedHold=1)
        p = self.bundle(dict(projectId=PROJECT, authConfig=dict(blockingFunctions=[SECRET], quota=[SECRET]),
                             storageBuckets=dict(items=[malformed])))
        for output in (p.stderr, p.stdout):
            self.assertNotIn("note:", output)
            self.assertNotIn("Configure a local Functions runtime", output)
        p = self.bundle(dict(projectId=PROJECT, authConfig=dict(quota={"value": SECRET})))
        for output in (p.stderr, p.stdout):
            self.assertIn("authConfig.quota", output)
            self.assertIn("Configure auth.quota.signUpQuotaConfig in fireemu.toml.", output)
            self.assertNotIn("blockingFunctions", output)
        alias = dict(name="bucket-two", iamConfiguration=dict(bucketPolicyOnly=dict(enabled=True)))
        data = dict(projectId=PROJECT, storageBuckets=dict(items=[dict(name="bucket-one"), alias]))
        data.update({f"extra{i:02d}": SECRET for i in range(18)})
        p = self.bundle(data)
        for output in (p.stderr, p.stdout):
            self.assertIn("uniformBucketLevelAccess", output)
            self.assertEqual(output.count("Storage API"), 1)
            self.assertEqual(output.count("[redacted]"), 16)
            self.assertNotIn("extra15", output)
            self.assertNotIn("extra16", output)
            self.assertEqual(output.count("additional"), 1)

    def test_full(self):
        text = self.bundle(full()).stdout
        self.assertFalse(self.dest.exists())
        self.assertEqual(text.count("unsupported bundle section"), 1)
        self.assertNotIn("projectMeta", text)
        self.assertIn("[redacted]", text)
        self.assertNotIn("checkUser", text)
        self.plan(text)
        for part in ('auth.authorizedDomains', 'email.enabled = true', 'anonymous.enabled = true', 'phoneNumber.enabled = true',
                     'allowDuplicateEmails = false', 'disabledUserSignup = true', 'allowTenants = true', 'adjacentIntervals = 3',
                     'PHONE_SMS', 'minLength = 9', 'requireNumeric = true', 'requireUppercase = true', '# auth.blockingFunctions.triggers.beforeCreate.function = "localFunction"',
                     '[[auth.providers.oidc]]', 'oidc.local', '# [[auth.providers.saml]]', 'saml.local', 'tenant-one',
                     '"enterprise"', '"native"', '"us-central1"', 'defaultBucket = "both"', '[[storage.cors.',
                     'maxAgeSeconds = 60', 'appCheck.enabled = true', 'services.auth = "enforced"', 'services.storage = "unenforced"',
                     'services.firestore = "enforced"', 'services.database = "enforced"', 'omitted'):
            self.assertIn(part, text)
        self.assertNotIn('"+15551234567"', text)
        self.assertEqual(self.bundle(full(), "--write").stdout, "")
        self.assertEqual(self.dest.read_text(), text)

    def test_destinations(self):
        (self.root / "sub").mkdir()
        (self.root / "firebase.json").write_text("{}")
        for profile, mode, force in (("strict", "stdout", False), ("strict", "write", True), ("emulator", "output", True),
                                     ("emulator", "write", False), ("strict", "output", False), ("emulator", "stdout", True)):
            path = self.root / "sub/custom.toml" if mode == "output" else self.dest
            path.unlink(missing_ok=True)
            flags = {"stdout": [], "write": ["--write"], "output": ["--output", str(path)]}[mode]
            obj = full()
            obj["firestoreDatabase"] = {"type": "FIRESTORE_NATIVE"}
            p = self.bundle(obj, "--profile", profile, "--firebase-json", "firebase.json", *flags, *(["--force"] if force else []))
            self.assertEqual(path.exists(), mode != "stdout")
            text = p.stdout if mode == "stdout" else path.read_text()
            self.assertIn('"standard"', text)
            if mode == "output":
                self.cli("up", "--plan", "--config", path)
            self.assertIn('firebaseJson', text)
            self.plan(text)

    def test_overwrite(self):
        for flags in (["--write"], ["--output", "fireemu.toml"]):
            self.dest.write_text("keep")
            self.bundle(full(), *flags, ok=False)
            self.assertEqual(self.dest.read_text(), "keep")
            self.bundle(full(), *flags, "--force")
            self.plan(self.dest.read_text())
            self.dest.unlink()
            self.dest.symlink_to("bundle.json")
            self.bundle(full(), *flags, "--force", ok=False)
            self.assertTrue(self.dest.is_symlink())
            self.dest.unlink()

    def test_statuses(self):
        obj = full()
        obj["statuses"] = {"authConfig": 403, "storageBuckets": 404}
        p = self.bundle(obj)
        self.plan(p.stdout)
        for code in ("403", "404"):
            self.assertIn(code, p.stdout)
            self.assertIn(code, p.stderr)
        self.assertIn("authConfig unavailable; allowTenants unknown", p.stdout)
        self.assertNotIn("auth.signIn", p.stdout)
        p = self.bundle(dict(projectId=PROJECT, statuses={"authConfig": 401}), ok=False)
        self.assertIn("401", p.stderr)
        self.assertFalse(p.stdout)

    def test_defaults(self):
        p = self.bundle(dict(projectId=PROJECT, authConfig=dict(signIn=dict(anonymous={}), authorizedDomains=["example.org"])))
        for key in ("email.enabled", "anonymous.enabled", "phoneNumber.enabled", "multiTenant.allowTenants",
                    "auth.signIn.allowDuplicateEmails", "auth.signIn.email.passwordRequired",
                    "auth.client.permissions.disabledUserSignup", "auth.client.permissions.disabledUserDeletion"):
            self.assertIn(key + " = false", p.stdout)
        self.assertIn('state = "DISABLED"', p.stdout)
        self.assertIn('"localhost"', p.stdout)
        self.assertIn("localhost", p.stderr)
        self.assertNotIn("127.0.0.1", p.stdout)
        self.plan(p.stdout)

    def test_partial(self):
        self.dest.write_text("keep")
        for status in (401, 403, 0, 404):
            p = self.bundle(dict(projectId=PROJECT, statuses=dict(authConfig=status)), "--write", "--force", ok=False)
            self.assertEqual((p.returncode, p.stdout, self.dest.read_text()), (1, "", "keep"))
        obj = full()
        obj["statuses"] = dict(authConfig=403)
        self.bundle(obj, "--write", "--force", ok=False)
        self.assertEqual(self.dest.read_text(), "keep")
        text = self.bundle(obj).stdout
        self.assertNotIn("auth.signIn", text)
        self.assertNotIn("auth.client.permissions", text)
        self.assertRegex(text, r"(?m)^\[\[auth.providers.oidc\]\]")
        self.assertIn("oidc.local", text)
        self.assertIn("saml.local", text)
        self.plan(text)

    def test_storage_only(self):
        service = dict(name="projects/123/services/firebasestorage.googleapis.com", enforcementMode="ENFORCED")
        text = self.bundle(dict(projectId=PROJECT, appCheckServices=dict(services=[service]))).stdout
        for line in ('appCheck.enabled = true', 'appCheck.debugTokens = "any"', 'appCheck.services.storage = "enforced"'):
            self.assertIn(line, text.splitlines())
        self.plan(text)

    def test_incomplete_lists(self):
        self.dest.write_text("keep")
        (self.root / "firebase.json").write_text("{}")
        for key in ("oidcConfigs", "samlConfigs", "tenants", "firestoreDatabase", "storageBuckets", "appCheckServices"):
            obj = full()
            obj[key]["nextPageToken"] = SECRET
            self.assertIn("nextPageToken", self.bundle(obj).stdout)
            for flags in (["--write"], ["--output", str(self.dest)]):
                p = self.bundle(obj, *flags, "--force", "--firebase-json", "firebase.json", ok=False)
                self.assertIn("nextPageToken", p.stderr)
                self.assertIn("partial", p.stderr)
                self.assertNotIn("pass --force", p.stderr)
                self.assertEqual(self.dest.read_text(), "keep")
            obj[key]["nextPageToken"] = ""
            self.bundle(obj, "--write", "--force")
            self.plan(self.dest.read_text())
            self.dest.write_text("keep")

    def test_invalid_entries(self):
        self.dest.write_text("keep")
        for category, endpoint, field, entry in (
            ("authorizedDomains", "authConfig", "authorizedDomains", "bad domain"),
            ("OIDC", "oidcConfigs", "oauthIdpConfigs", dict(issuer="bad issuer")),
            ("OIDC", "oidcConfigs", "oauthIdpConfigs", dict(clientId="bad\nclient")),
            ("tenant", "tenants", "tenants", dict(name="bad tenant")),
            ("bucket", "storageBuckets", "items", dict(name="bad bucket")),
        ):
            obj = full()
            entries = obj[endpoint][field]
            if isinstance(entry, dict):
                entries[0].update(entry)
            else:
                entries.append(entry)
            for flags in (["--write"], ["--output", str(self.dest)]):
                with self.subTest(entry=entry, flags=flags):
                    p = self.bundle(obj, *flags, "--force", ok=False)
                    self.assertRegex(p.stderr, "warning: .*" + category)
                    self.assertNotIn(entry if isinstance(entry, str) else next(iter(entry.values())), p.stderr)
                    self.assertIn("partial", p.stderr)
                    self.assertEqual(self.dest.read_text(), "keep")

    def test_unreachable(self):
        self.env["FIREEMU_GCP_ACCESS_TOKEN"] = "fake"
        self.stub("curl", """while read -r line; do :; done
for url do :; done
case "$url" in
  */databases) echo '{"unreachable":["region"]}' ;;
  *) echo '{}' ;;
esac
printf 200""")
        self.dest.write_text("keep")
        p = self.cli("init", "--from-project", PROJECT, "--write", "--force", ok=False)
        self.assertIn("unreachable", p.stderr)
        self.assertEqual(self.dest.read_text(), "keep")

    def test_policy_default(self):
        obj = full()
        policy = obj["authConfig"]["passwordPolicyConfig"]
        del policy["passwordPolicyEnforcementState"]
        policy["passwordPolicyVersions"][0]["customStrengthOptions"]["minPasswordLength"] = 8
        text = self.bundle(obj).stdout.splitlines()
        self.assertIn('auth.passwordPolicy.enforcementState = "OFF"', text)
        self.assertIn("auth.passwordPolicy.constraints.minLength = 8", text)
        policy["passwordPolicyEnforcementState"] = "UNKNOWN"
        p = self.bundle(obj)
        self.assertNotRegex(p.stdout, r"(?m)^auth\.passwordPolicy")
        self.assertIn("schema", p.stderr)

    def test_output_type(self):
        bad = self.root / "bad.json"
        self.bundle(full(), "--output", bad, ok=False)
        self.assertFalse(bad.exists())
        (self.root / "fireemu.json").write_text("{}")
        self.bundle(full(), "--write", "--force", ok=False)
        self.assertFalse(self.dest.exists())
        nested = self.root / "nested"
        nested.mkdir()
        target = nested / "fireemu.toml"
        self.bundle(full(), "--output", target)
        (nested / "fireemu.json").write_text("{}")
        p = self.bundle(full(), "--output", target, "--force", ok=False)
        self.assertIn("fireemu.json", p.stderr)
        good = self.root / "good.toml"
        self.bundle(full(), "--output", good)
        self.plan(good.read_text())

    def test_modes(self):
        for mode in ("OFF", "UNENFORCED", "ENFORCED"):
            obj = full()
            for service in obj["appCheckServices"]["services"]:
                service["enforcementMode"] = mode
            text = self.bundle(obj).stdout
            self.plan(text)
            self.assertEqual('appCheck.debugTokens = "any"' in text, mode == "ENFORCED")
            if mode != "ENFORCED":
                self.assertNotRegex(text, r"(?m)^appCheck")
                self.assertIn('# appCheck.services.database = "metrics"', text)

    def stub(self, name, script):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n" + script + "\n")
        path.chmod(0o700)

    def test_paging(self):
        self.stub("node_modules/.bin/curl", "echo yes > shim; exit 1")
        self.env.update(FIREEMU_GCP_ACCESS_TOKEN="token", SSLKEYLOGFILE="bad",
                        GOOGLE_CLOUD_QUOTA_PROJECT="quota-project",
                        PATH=f":.:{self.root}/node_modules/.bin:{self.root}")
        self.stub("curl", r'''
[ -z "$SSLKEYLOGFILE" ] && [ "$1" = -q ] || exit 1
while read -r line; do echo "$line" >> headers; done
for url do :; done
echo "$url" >> urls
case "$url" in
  *pageToken=a%26%23%5B) echo '{"items":[{"name":"second-bucket","versioning":{"enabled":true}}],"nextPageToken":"a&#["}' ;;
  *storage/v1/b*) echo '{"items":[{"name":"first-bucket"}],"nextPageToken":"a&#["}' ;;
  *) echo '{}' ;;
esac
printf 200''')
        p = self.cli("init", "--from-project", PROJECT)
        for value in ("first-bucket", "second-bucket", "pagination cycle"):
            self.assertIn(value, p.stdout)
        for output in (p.stdout, p.stderr):
            self.assertIn("storageBuckets.versioning", output)
        self.assertIn("quota-project", (self.root / "headers").read_text())
        self.assertEqual(len((self.root / "urls").read_text().splitlines()), 8)
        self.assertFalse((self.root / "shim").exists())
        self.plan(p.stdout)

    def test_auth_failure(self):
        self.stub("gcloud", '''echo "$*" >> calls
echo "Your default credentials were not found NEVER_COPY_THIS_VALUE" >&2
exit 1''')
        self.env["FIREEMU_GCP_ACCESS_TOKEN"] = ""
        self.cli("init", "--from-project", PROJECT, ok=False)
        self.assertFalse((self.root / "calls").exists())
        del self.env["FIREEMU_GCP_ACCESS_TOKEN"]
        self.env["GOOGLE_APPLICATION_CREDENTIALS"] = "bad.json"
        self.cli("init", "--from-project", PROJECT, ok=False)
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["auth application-default print-access-token"])

    def test_timeout(self):
        for tool in ("gcloud", "curl"):
            with self.subTest(tool=tool):
                self.stub(tool, 'if [ ! -f pid ]; then echo $$ >pid; exec /bin/sleep 90; fi; exit 1')
                if tool == "curl":
                    self.env["FIREEMU_GCP_ACCESS_TOKEN"] = "token"
                p = subprocess.run([CLI, "init", "--from-project", PROJECT], cwd=self.root,
                                   env=self.env, capture_output=True, timeout=40)
                self.assertEqual((p.returncode, p.stdout), (1, b""))
                with self.assertRaises(ProcessLookupError):
                    os.kill(int((self.root / "pid").read_text()), 0)
                (self.root / "pid").unlink()

    def test_transport(self):
        self.env["FIREEMU_GCP_ACCESS_TOKEN"] = "token"
        self.dest.write_text("keep")
        for script in ("exit 1", "echo 'invalid'; printf 200", "echo '{}'; printf 403", "echo '{}'; printf 401",
                       "exec /bin/dd if=/dev/zero bs=1048576 count=17 2>/dev/null"):
            self.stub("curl", script)
            p = self.cli("init", "--from-project", PROJECT, "--write", "--force", ok=False)
            self.assertEqual((p.returncode, p.stdout, self.dest.read_text()), (1, "", "keep"))

    def test_recovery(self):
        obj = full()
        tenant = obj["tenants"]["tenants"][0]
        tenant.update(allowPasswordSignup=True, enableEmailLinkSignin=True, enableAnonymousUser=True,
                      disableAuth=False, mfaConfig=dict(state="DISABLED"))
        obj["tenants"]["tenants"].append(dict(name="bad-one", displayName="a"))
        obj["firestoreDatabase"] = dict(databases=[dict(name="db/(default)", type="FIRESTORE_NATIVE"),
                                                  dict(name="db/other")], unreachable=["region"])
        obj["storageBuckets"]["items"].append(dict(name="bad#name"))
        text = self.bundle(obj).stdout
        for value in ("# tenantId", "firestore.apiMode", "other", "region", "invalid bucket", "auth.signIn",
                      "allowPasswordSignup = true", "enableEmailLinkSignin = true", "enableAnonymousUser = true",
                      "disableAuth = false", "[auth.tenants.mfaConfig]"):
            self.assertIn(value, text)
        self.assertRegex(text, r"(?m)^allowPasswordSignup = true")
        self.plan(text)

    def test_size_and_tmp(self):
        self.dest.write_text("keep")
        obj = full()
        obj["firestoreDatabase"] = dict(unreachable=["a"*1048576])
        self.bundle(obj, "--write", "--force", ok=False)
        self.assertEqual(self.dest.read_text(), "keep")
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            target = Path(folder) / "out.toml"
            self.bundle(full(), "--output", str(target))
            self.plan(target.read_text())

    def test_unicode(self):
        for c in ("\0", "\u0085", "\u061c", "\u200e", "\u200f", "\u202e", "\u2066", "\u009f"):
            obj = full()
            obj["authConfig"]["authorizedDomains"] = ["evil" + c + "test"]
            obj["firestoreDatabase"] = dict(unreachable=["db" + c])
            p = self.bundle(obj)
            self.assertNotIn(c, p.stdout + p.stderr)
            self.assertIn("authorizedDomains", p.stderr)

    def test_active_bucket(self):
        obj = full()
        self.assertIn('storage.buckets = ["demo-source.appspot.com"', self.bundle(obj).stdout)
        (self.root / ".firebaserc").write_text(json.dumps({"projects": {"default": PROJECT}}))
        text = self.bundle(obj).stdout
        self.assertIn("storage.buckets = []", text)
        self.assertIn('storage.defaultBucket = "both"', text)

    def test_unsupported_and_validated_sections(self):
        obj = full()
        obj["firestoreDatabase"] = dict(databases=[dict(name="db/(default)", type="FIRESTORE_NATIVE",
            firestoreDataAccessMode="DATA_ACCESS_MODE_DISABLED", databaseEdition="ENTERPRISE")])
        obj["storageBuckets"]["items"][0]["cors"][0]["method"] = ["BAD METHOD"]
        obj["oidcConfigs"]["oauthIdpConfigs"][0]["responseType"] = dict(code=True)
        text = self.bundle(obj).stdout
        self.assertNotIn('firestore.apiMode = "native"', text)
        self.assertIn("# [[auth.providers.oidc]]", text)
        self.assertIn("# [[storage.cors.", text)
        self.assertIn("auth.signIn", text)
        self.plan(text)

    def test_rpc_reasons(self):
        for reason in ("SERVICE_DISABLED", "USER_PROJECT_DENIED", "ACCESS_TOKEN_SCOPE_INSUFFICIENT", SECRET):
            obj = full()
            obj["statuses"] = {"storageBuckets": 403}
            obj["storageBuckets"] = dict(error=dict(details=[dict(reason=reason)], message=SECRET))
            self.dest.write_text("keep")
            p = self.bundle(obj, "--write", "--force", ok=reason == "SERVICE_DISABLED")
            self.assertIn("PERMISSION_DENIED" if reason == SECRET else reason, p.stderr)
            self.assertEqual(self.dest.read_text() == "keep", reason != "SERVICE_DISABLED")

    def test_page_limit(self):
        self.env["FIREEMU_GCP_ACCESS_TOKEN"] = "token"
        self.stub("curl", r'''
while read -r line; do :; done
for url do :; done
case "$url" in
  *tenants*) echo x >> pages; echo "{\"nextPageToken\":\"$$\"}" ;;
  *) echo '{}' ;;
esac
printf 200''')
        self.assertIn("page limit", self.cli("init", "--from-project", PROJECT).stdout)
        self.assertEqual(len((self.root / "pages").read_text().splitlines()), 10)

    def test_policy_and_mfa_sections(self):
        obj = full()
        policy = obj["authConfig"]["passwordPolicyConfig"]
        policy["forceUpgradeOnSignin"] = True
        options = policy["passwordPolicyVersions"][0]["customStrengthOptions"]
        options.update(minPasswordLength=30, maxPasswordLength=4096)
        text = self.bundle(obj).stdout
        for setting in ("constraints.minLength = 30", "constraints.maxLength = 4096", "forceUpgradeOnSignin = true"):
            self.assertIn("auth.passwordPolicy." + setting, text)
        options["minPasswordLength"] = 31
        obj["authConfig"]["mfa"]["state"] = "INVALID"
        text = self.bundle(obj).stdout
        self.assertNotRegex(text, r"(?m)^auth\.passwordPolicy")
        self.assertIn("# [auth.mfa]", text)
        self.assertRegex(text, r"(?m)^firestore\.edition")
        self.assertRegex(text, r"(?m)^auth\.signIn")
        self.plan(text)

    def test_no_principal_switch(self):
        for script in ("echo denied >&2; exit 1", "echo", "exit 2"):
            self.stub("gcloud", 'echo "$*" >> calls; ' + script)
            self.cli("init", "--from-project", PROJECT, ok=False)
            self.assertEqual((self.root / "calls").read_text().splitlines(), ["auth application-default print-access-token"])
            (self.root / "calls").unlink()

    def test_bad_ids(self):
        for bad in ("../demo-a", "a demo", "A-demo", "short", "a"*31, "a-demo;", "a-demo-", "1demo-a"):
            for args in ((bad,), (PROJECT, "--quota-project", bad)):
                self.assertIn("invalid project", self.cli("init", "--from-project", *args, ok=False).stderr)

    def test_escaping(self):
        for c in ['"', '\\', '\n', '\t', '\r', '\x7f', '\x01', 'あ']:
            obj = full()
            obj["oidcConfigs"]["oauthIdpConfigs"][0]["clientId"] = "app" + c + "id"
            text = self.bundle(obj).stdout
            self.plan(text)
            if ord(c) < 32 or ord(c) == 127:
                self.assertNotIn("app" + c + "id", text)
                continue
            self.assertIn(json.dumps("app" + c + "id", ensure_ascii=False).replace('\x7f', r'\u007f'), text)

    def test_invalid_input(self):
        for args in (("--write",), ("--output", "file"), ("--from-bundle", "file", "--from-project", PROJECT),
                     ("--from-bundle", "file", "--write", "--output", "file"), ("--quota-project", PROJECT)):
            self.cli("init", *args, ok=False)
        for obj in ([], {}, {"projectId": "demo-abc\0truncated"}):
            self.bundle(obj, ok=False)
        self.dest.mkdir()
        self.bundle(full(), "--write", "--force", ok=False)
        self.assertTrue(self.dest.is_dir())

    def test_live_matches_bundle(self):
        data = full()
        data["statuses"] = {"storageBuckets": 403, "projectMeta": 404}
        data.pop("projectMeta")
        offline = self.bundle(data)
        lines = ["#!/bin/sh", 'while read -r line; do :; done', 'for url do :; done', 'case "$url" in']
        for suffix, key in zip(("config", "oauthIdpConfigs", "inboundSamlConfigs", "tenants", "databases",
                                "maxResults=1000", "services"), list(data)[1:9]):
            status = data["statuses"].get(key, 200)
            lines.append(f"*'{suffix}') echo '{json.dumps(data[key])}'; printf {status} ;;")
        lines.extend(["*) exit 1 ;;", "esac"])
        curl = self.root / "curl"
        curl.write_text("\n".join(lines) + "\n")
        curl.chmod(0o700)
        self.env["FIREEMU_GCP_ACCESS_TOKEN"] = "fake"
        live = self.cli("init", "--from-project", PROJECT)
        self.assertIn("authConfig.blockingFunctions", live.stderr)
        self.assertEqual(live.stdout, offline.stdout)
        curl.write_text("#!/bin/sh\necho '{}'; printf 401\n")
        self.assertIn("401", self.cli("init", "--from-project", PROJECT, ok=False).stderr)
        curl.unlink()
        self.assertIn("curl", self.cli("init", "--from-project", PROJECT, ok=False).stderr)

    def test_live_stubs(self):
        p = self.cli("init", "--from-project", PROJECT, ok=False)
        self.assertIn("GOOGLE_APPLICATION_CREDENTIALS", p.stderr)
        for name, script in {
            "gcloud": '[ "$CLOUDSDK_CORE_DISABLE_PROMPTS" = 1 ] || exit 2; echo "$*" >> calls\n[ "$2" = application-default ] && { echo "Your default credentials were not found" >&2; exit 1; }\necho fake-token',
            "curl": 'echo "$*" >> requests\nwhile read -r line; do echo "$line" >> headers; done\nprintf "{}\\n200"',
        }.items():
            path = self.root / name
            path.write_text("#!/bin/sh\n" + script + "\n")
            path.chmod(0o700)
        self.plan(self.cli("init", "--from-project", PROJECT, "--quota-project", "billing-id").stdout)
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["auth application-default print-access-token", "auth print-access-token"])
        requests = (self.root / "requests").read_text()
        base = "https://identitytoolkit.googleapis.com"
        urls = [line.split()[-1] for line in requests.splitlines()]
        self.assertIn(f"{base}/v2/projects/{PROJECT}/tenants", urls)
        for endpoint in ("config", "oauthIdpConfigs", "inboundSamlConfigs"):
            self.assertIn(f"{base}/admin/v2/projects/{PROJECT}/{endpoint}", urls)
        self.assertEqual(requests.count("-X GET"), 7)
        self.assertEqual(requests.count("--proto =https"), 7)
        for flag in ("--globoff", "--header @-", "--max-redirs 0", "--tlsv1.2", "--connect-timeout 10", "--max-time 30"):
            self.assertEqual(requests.count(flag), 7)
        self.assertNotIn("--config", requests)
        self.assertNotIn("cloudresourcemanager", requests)
        self.assertNotIn("fake-token", requests)
        self.assertEqual((self.root / "headers").read_text().count("Bearer fake-token"), 7)
        self.assertIn("x-goog-user-project: billing-id", (self.root / "headers").read_text())
        self.env["FIREEMU_GCP_ACCESS_TOKEN"] = 'bad"\nurl'
        self.cli("init", "--from-project", PROJECT, ok=False)
        self.env["FIREEMU_GCP_ACCESS_TOKEN"] = "env-token"
        self.cli("init", "--from-project", PROJECT)
        self.assertIn("Bearer env-token", (self.root / "headers").read_text())
        self.assertNotIn("env-token", (self.root / "requests").read_text())


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        CLI = Path(sys.argv.pop(1)).resolve()
    unittest.main()
