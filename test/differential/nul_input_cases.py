"""Requests with a U+0000, another control character, or a CR LF, in every place a client controls. The plain name stands
beside the name with the NUL, so a value cut at the NUL shows as an answer for the plain one."""
import struct
import urllib.parse

PROJECT = "demo-nul"
DATABASE = f"projects/{PROJECT}/databases/(default)"
BUCKET = "/storage/v1/b/demo-nul.appspot.com"


def varint(n):
    out = b""
    while n > 127:
        out += bytes([n & 127 | 128])
        n >>= 7
    return out + bytes([n])


def field(tag, value):
    if isinstance(value, int):
        return varint(tag << 3) + varint(value)
    value = value.encode() if isinstance(value, str) else value
    return varint(tag << 3 | 2) + varint(len(value)) + value


def rest_rows():
    """(service, rows) with a row (name, method, path, body, headers)."""
    docs = "/v1/projects/demo-nul/databases/(default)/documents"
    idt = "/identitytoolkit.googleapis.com/v1"
    adm = idt + "/projects/demo-nul"
    N, E = "\0", "%00"
    anon = ((b"authorization", b""),)
    S = lambda v: {"fields": {"a": {"stringValue": v}}}
    yield "firestore", [
        ("create plain", "POST", docs + "/items?documentId=x", S("v")),
        ("value", "POST", docs + "/items?documentId=v1", S("a" + N + "b")),
        ("value back", "GET", docs + "/items/v1"),
        ("field name", "POST", docs + "/items?documentId=v2", {"fields": {"a" + N + "b": {"stringValue": "1"}, "a": {"stringValue": "2"}}}),
        ("field name back", "GET", docs + "/items/v2"),
        ("doc id query", "POST", docs + "/items?documentId=x" + E, S("v")),
        ("doc id path", "GET", docs + "/items/x" + E), ("doc id path tail", "GET", docs + "/items/x" + E + "y"),
        ("collection path", "GET", docs + "/items" + E + "/x"), ("project", "GET", docs.replace("demo-nul", "demo-nul" + E) + "/items/x"),
        ("database", "GET", docs.replace("(default)", "(default)" + E) + "/items/x"),
        ("mask", "GET", docs + "/items/v2?mask.fieldPaths=a" + E + "b"), ("mask quoted", "GET", docs + "/items/v2?mask.fieldPaths=%60a" + E + "b%60"),
        ("patch", "PATCH", docs + "/items/x" + E, S("z")), ("after patch", "GET", docs + "/items/x"),
        ("delete", "DELETE", docs + "/items/x" + E), ("after delete", "GET", docs + "/items/x"),
        ("query from", "POST", docs + ":runQuery", {"structuredQuery": {"from": [{"collectionId": "items" + N}]}}),
        ("query field", "POST", docs + ":runQuery", {"structuredQuery": {"from": [{"collectionId": "items"}], "where": {"fieldFilter": {"field": {"fieldPath": "a" + N + "b"}, "op": "EQUAL", "value": {"stringValue": "1"}}}}}),
        ("query value", "POST", docs + ":runQuery", {"structuredQuery": {"from": [{"collectionId": "items"}], "where": {"fieldFilter": {"field": {"fieldPath": "a"}, "op": "EQUAL", "value": {"stringValue": "a" + N + "b"}}}}}),
        ("query value cut", "POST", docs + ":runQuery", {"structuredQuery": {"from": [{"collectionId": "items"}], "where": {"fieldFilter": {"field": {"fieldPath": "a"}, "op": "EQUAL", "value": {"stringValue": "a"}}}}}),
        ("op enum", "POST", docs + ":runQuery", {"structuredQuery": {"from": [{"collectionId": "items"}], "where": {"fieldFilter": {"field": {"fieldPath": "a"}, "op": "EQUAL" + N, "value": {"stringValue": "v"}}}}}),
        ("reference value", "POST", docs + "/items?documentId=v3", {"fields": {"r": {"referenceValue": docs[4:] + "/items/x" + N}}}),
        ("timestamp", "POST", docs + "/items?documentId=v4", {"fields": {"r": {"timestampValue": "2026-01-01T00:00:00Z" + N}}}),
        ("bytes", "POST", docs + "/items?documentId=v5", {"fields": {"r": {"bytesValue": "AAAA" + N}}}),
        ("integer", "POST", docs + "/items?documentId=v6", {"fields": {"r": {"integerValue": "12" + N}}}),
        ("json key", "POST", docs + "/items?documentId=v7", {"fields" + N: {}}),
        ("raw NUL in json", "POST", docs + "/items?documentId=v8", b'{"fields":{"a":{"stringValue":"a\0b"}}}'),
        ("raw NUL after json", "POST", docs + "/items?documentId=v9", b'{"fields":{}}\0'),
        ("rules NUL", "PUT", "/emulator/v1/projects/demo-nul:securityRules", {"rules": {"files": [{"name": "r", "content": "rules_version='2';service cloud.firestore{match /databases/{d}/documents{match /{x=**}{allow read: if resource.data.a == 'a" + N + "b';}}}"}]}}),
        ("rules NUL outside", "PUT", "/emulator/v1/projects/demo-nul:securityRules", {"rules": {"files": [{"name": "r", "content": "rules_version='2';" + N + "service cloud.firestore{match /databases/{d}/documents{match /{x=**}{allow read: if false;}}}"}]}}),
        ("raw NUL path", "GET", docs.encode() + b"/items/x\0y"), ("method", "GE\0T", docs + "/items/x"),
        ("header value", "GET", docs + "/items/x", None, ((b"x-a", b"1\0002"),)), ("header name", "GET", docs + "/items/x", None, ((b"x\0a", b"1"),)),
        ("auth cut", "GET", docs + "/items/x", None, ((b"authorization", b"Bearer owner\0x"),)),
        ("content type", "POST", docs + "/items?documentId=w1", S("v"), ((b"content-type", b"application/json\0"),)),
        ("alive", "GET", docs + "/items/v1")]
    yield "auth", [
        ("admin create", "POST", adm + "/accounts", {"localId": "u1", "email": "a@example.com", "password": "secret1"}),
        ("uid NUL", "POST", adm + "/accounts", {"localId": "u1" + N + "x", "email": "b@example.com", "password": "secret1"}),
        ("email NUL", "POST", idt + "/accounts:signUp?key=k", {"email": "a@example.com" + N + ".evil.com", "password": "secret1"}, anon),
        ("email NUL front", "POST", idt + "/accounts:signUp?key=k", {"email": "q" + N + "@example.com", "password": "secret1"}, anon),
        ("login email cut", "POST", idt + "/accounts:signInWithPassword?key=k", {"email": "a@example.com" + N + "zzz", "password": "secret1"}, anon),
        ("login password cut", "POST", idt + "/accounts:signInWithPassword?key=k", {"email": "a@example.com", "password": "secret1" + N + "zzz"}, anon),
        ("password with NUL", "POST", idt + "/accounts:signUp?key=k", {"email": "n@example.com", "password": "secret" + N + "AAA"}, anon),
        ("its other tail", "POST", idt + "/accounts:signInWithPassword?key=k", {"email": "n@example.com", "password": "secret" + N + "BBB"}, anon),
        ("its prefix", "POST", idt + "/accounts:signInWithPassword?key=k", {"email": "n@example.com", "password": "secret"}, anon),
        ("display name", "POST", adm + "/accounts:update", {"localId": "u1", "displayName": "a" + N + "b"}),
        ("claims", "POST", adm + "/accounts:update", {"localId": "u1", "customAttributes": '{"admin' + N + '":true}'}),
        ("claims escaped", "POST", adm + "/accounts:update", {"localId": "u1", "customAttributes": '{"sub\\u0000x":true}'}),
        ("phone", "POST", adm + "/accounts:update", {"localId": "u1", "phoneNumber": "+15555550100" + N}),
        ("photo", "POST", adm + "/accounts:update", {"localId": "u1", "photoUrl": "http://a/" + N}),
        ("lookup uid", "POST", adm + "/accounts:lookup", {"localId": ["u1" + N]}), ("lookup", "POST", adm + "/accounts:lookup", {"localId": ["u1"]}),
        ("delete uid", "POST", adm + "/accounts:delete", {"localId": "u1" + N}), ("still there", "POST", adm + "/accounts:lookup", {"localId": ["u1"]}),
        ("tenant", "POST", idt + "/accounts:signUp?key=k", {"tenantId": "t" + N, "returnSecureToken": True}, anon),
        ("project path", "POST", adm + E + "/accounts:lookup", {"localId": ["u1"]}),
        ("token", "POST", idt + "/accounts:lookup?key=k", {"idToken": "a.b.c" + N}, anon),
        ("refresh form", "POST", "/securetoken.googleapis.com/v1/token?key=k", b"grant_type=refresh_token%00&refresh_token=a%00b", ((b"content-type", b"application/x-www-form-urlencoded"), (b"authorization", b""))),
        ("oob", "POST", idt + "/accounts:sendOobCode?key=k", {"requestType": "PASSWORD_RESET", "email": "a@example.com" + N + "b"}, anon),
        ("oob type", "POST", idt + "/accounts:sendOobCode?key=k", {"requestType": "PASSWORD_RESET" + N, "email": "a@example.com"}, anon),
        ("idp", "POST", idt + "/accounts:signInWithIdp?key=k", {"postBody": "id_token=%7B%22sub%22%3A%22x%5Cu0000y%22%2C%22email%22%3A%22z%40example.com%22%7D&providerId=google.com%00", "requestUri": "http://localhost", "returnSecureToken": True}, anon),
        ("config", "PATCH", "/identitytoolkit.googleapis.com/v2/projects/demo-nul/config?updateMask=signIn", {"signIn": {"a" + N: True}}),
        ("auth cut", "POST", adm + "/accounts:lookup", {"localId": ["u1"]}, ((b"authorization", b"Bearer owner\0x"),)),
        ("alive", "POST", adm + "/accounts:lookup", {"localId": ["u1"]})]
    tx = ((b"content-type", b"text/plain"),)
    yield "storage", [
        ("upload", "POST", "/upload/storage/v1/b/demo-nul.appspot.com/o?uploadType=media&name=f", b"plain", tx),
        ("upload NUL name", "POST", "/upload/storage/v1/b/demo-nul.appspot.com/o?uploadType=media&name=f%00g", b"other", tx),
        ("plain content", "GET", "/storage/v1/b/demo-nul.appspot.com/o/f?alt=media"), ("NUL content", "GET", "/storage/v1/b/demo-nul.appspot.com/o/f%00g?alt=media"),
        ("list", "GET", "/storage/v1/b/demo-nul.appspot.com/o"), ("prefix", "GET", "/storage/v1/b/demo-nul.appspot.com/o?prefix=f%00"),
        ("binary body", "POST", "/upload/storage/v1/b/demo-nul.appspot.com/o?uploadType=media&name=bin", b"a\0b\0\0c", tx),
        ("binary back", "GET", "/storage/v1/b/demo-nul.appspot.com/o/bin?alt=media"),
        ("metadata", "PATCH", "/storage/v1/b/demo-nul.appspot.com/o/f", {"contentType": "a/b" + N + "c", "metadata": {"k" + N + "x": "v" + N + "w", "k": "z"}}),
        ("metadata back", "GET", "/storage/v1/b/demo-nul.appspot.com/o/f"), ("media after", "GET", "/storage/v1/b/demo-nul.appspot.com/o/f?alt=media"),
        ("bucket", "GET", "/storage/v1/b/demo-nul.appspot.com%00/o/f"), ("create bucket", "POST", "/storage/v1/b?project=demo-nul", {"name": "bb" + N + "c"}),
        ("firebase upload", "POST", "/v0/b/demo-nul.appspot.com/o?name=dir%2Ff%00", b"x", tx), ("firebase get", "GET", "/v0/b/demo-nul.appspot.com/o/f%00"),
        ("delete NUL", "DELETE", "/storage/v1/b/demo-nul.appspot.com/o/f%00"), ("plain still there", "GET", "/storage/v1/b/demo-nul.appspot.com/o/f?alt=media"),
        ("copy", "POST", "/storage/v1/b/demo-nul.appspot.com/o/f/copyTo/b/demo-nul.appspot.com/o/h%00i", {}),
        ("xml", "GET", "/demo-nul.appspot.com/f%00"), ("multipart", "POST", "/upload/storage/v1/b/demo-nul.appspot.com/o?uploadType=multipart",
         b'--b\r\nContent-Type: application/json\r\n\r\n{"name":"m\\u0000n"}\r\n--b\r\nContent-Type: text/plain\r\n\r\na\0b\r\n--b--', ((b"content-type", b"multipart/related; boundary=b"),)),
        ("boundary", "POST", "/upload/storage/v1/b/demo-nul.appspot.com/o?uploadType=multipart", b"--b\0\r\n\r\n{}\r\n--b\0--", ((b"content-type", b"multipart/related; boundary=b\0"),)),
        *((f"{fault} {root[:4]} {name[-6:]}", "GET", f"{root}/b/demo-nul.appspot.com{bucket}/o/f{name}")
          for root in ("/storage/v1", "/download/storage/v1", "/v0")
          for fault, bucket, name in (("bucket first", "%00x", "%0A"), ("bucket first", "%00x", "a" * 1030), ("NUL first", "", "%00%0A"),
                                      ("NUL first", "", "%00" + "a" * 1030), ("CR first", "", "%0D%0A"), ("line feed", "", "%0A"))),
        ("alive", "GET", "/storage/v1/b/demo-nul.appspot.com/o/f")]
    P = "/v1/projects/demo-nul"
    yield "pubsub", [
        ("topic", "PUT", P + "/topics/topic1", {}), ("topic NUL", "PUT", P + "/topics/topic1%00", {}), ("topic get NUL", "GET", P + "/topics/topic1%00x"),
        ("sub", "PUT", P + "/subscriptions/subs1", {"topic": P[4:] + "/topics/topic1"}), ("sub topic NUL", "PUT", P + "/subscriptions/subs2", {"topic": P[4:] + "/topics/topic1" + N}),
        ("sub name NUL", "PUT", P + "/subscriptions/subs1%00", {"topic": P[4:] + "/topics/topic1"}),
        ("labels", "PUT", P + "/topics/topic2", {"labels": {"a" + N: "b" + N}}), ("filter", "PUT", P + "/subscriptions/subs3", {"topic": P[4:] + "/topics/topic1", "filter": 'attributes.a = "b' + N + '"'}),
        ("ack deadline", "PUT", P + "/subscriptions/subs4", {"topic": P[4:] + "/topics/topic1", "messageRetentionDuration": "600s" + N}),
        ("push", "PUT", P + "/subscriptions/subs5", {"topic": P[4:] + "/topics/topic1", "pushConfig": {"pushEndpoint": "http://127.0.0.1:1/" + N + "x"}}),
        ("publish attr", "POST", P + "/topics/topic1:publish", {"messages": [{"data": "YQ==", "attributes": {"k" + N: "v"}}]}),
        ("publish value", "POST", P + "/topics/topic1:publish", {"messages": [{"data": "YQ==", "attributes": {"k": "v" + N + "w"}}]}),
        ("publish key", "POST", P + "/topics/topic1:publish", {"messages": [{"data": "YQ==", "orderingKey": "o" + N}]}),
        ("publish data", "POST", P + "/topics/topic1:publish", {"messages": [{"data": "AAAA"}]}), ("publish b64", "POST", P + "/topics/topic1:publish", {"messages": [{"data": "AAAA" + N}]}),
        ("pull", "POST", P + "/subscriptions/subs1:pull", {"maxMessages": 10, "returnImmediately": True}), ("ack", "POST", P + "/subscriptions/subs1:acknowledge", {"ackIds": ["x" + N]}),
        ("schema", "POST", P + "/schemas?schemaId=schema1%00", {"type": "AVRO", "definition": '{"type":"string"}'}),
        ("schema def", "POST", P + "/schemas?schemaId=schema2", {"type": "AVRO", "definition": '{"type":"string"}' + N + "x"}),
        ("delete NUL", "DELETE", P + "/topics/topic1%00"), ("alive", "GET", P + "/topics/topic1")]
    yield "rtdb", [
        ("put", "PUT", "/a.json?ns=demo-nul", {"k": "v"}), ("value", "PUT", "/b.json?ns=demo-nul", "x" + N + "y"), ("value back", "GET", "/b.json?ns=demo-nul"),
        ("key", "PUT", "/c.json?ns=demo-nul", {"k" + N + "z": 1}), ("path", "PUT", "/a%00.json?ns=demo-nul", 1), ("path cut", "GET", "/a%00b.json?ns=demo-nul"),
        ("ns", "GET", "/a.json?ns=demo-nul%00"), ("order", "GET", "/a.json?ns=demo-nul&orderBy=%22k%00%22"), ("equal", "GET", "/a.json?ns=demo-nul&orderBy=%22$value%22&equalTo=%22v%5Cu0000%22"),
        ("print", "GET", "/a.json?ns=demo-nul&print=pretty%00"), ("callback", "GET", "/a.json?ns=demo-nul&callback=f%00"), ("auth", "GET", "/a.json?ns=demo-nul&auth=owner%00"),
        ("patch", "PATCH", "/a.json?ns=demo-nul", {"k" + N: 2}), ("rules", "PUT", "/.settings/rules.json?ns=demo-nul", b'{"rules":{".read":"data.val() == \'a\\u0000b\'",".write":true}}'),
        ("rules regex", "PUT", "/.settings/rules.json?ns=demo-nul", b'{"rules":{".read":"\'a\\u0000b\'.matches(/a\\u0000b/)",".write":true}}'), ("anon read", "GET", "/a.json?ns=demo-nul", None, anon),
        ("rules raw NUL", "PUT", "/.settings/rules.json?ns=demo-nul", b'{"rules":{".read":true}}\0'), ("alive", "GET", "/a.json?ns=demo-nul")]


def resource_rows():
    """More of Storage and the Firestore Admin API, named by their request: (service, method, path, body, headers)."""
    tx=((b"content-type",b"text/plain"),); D="/v1/projects/demo-nul/databases/(default)"; B="/storage/v1/b/demo-nul.appspot.com"
    adm="/v1/projects/demo-nul/databases/(default)/collectionGroups/g/indexes"
    st, fs = "storage", "firestore"
    q={"structuredQuery":{"from":[{"collectionId":"items"}]}}
    rows = [
     (st,"POST","/upload"+B+"/o?uploadType=media&name=f",b"secret",tx),
     (st,"GET",B+"/o"),(st,"GET",B+"%00x/o"),(st,"GET",B+"%00x"),(st,"GET",B+"%01x/o"),(st,"GET",B+"/o/f%01"),(st,"GET",B+"/o/f%0D"),(st,"DELETE",B+"/o/f%0A"),(st,"GET","/v0/b/demo-nul.appspot.com/o/f%0f"),
     (st,"GET","/v0/b/demo-nul.appspot.com%00x/o"),(st,"GET","/v0/b/demo-nul.appspot.com%00x/o",None,((b"authorization",b""),)),
     (st,"GET","/v0/b/demo-nul.appspot.com/o",None,((b"authorization",b""),)),
     (st,"GET","/demo-nul.appspot.com%00x"),(st,"GET","/demo-nul.appspot.com%00x?uploads"),(st,"DELETE",B+"%00x"),(st,"GET",B+"/o/f"),
     (st,"PATCH",B+"%00x",{"versioning":{"enabled":True}}),(st,"GET",B),
     (st,"GET",B+"%00x/o/f?alt=media"),(st,"POST",B+"/o/f/rewriteTo/b/demo-nul.appspot.com%00x/o/z",{}),
     (st,"POST",B+"/o/f/compose",{"sourceObjects":[{"name":"f\0"}]}),
     (st,"PATCH",B+"/o/f",{"contentType":"a/b\0c"}),(st,"PATCH",B+"/o/f",{"contentType":"a/b\r\nX-A: 1"}),(st,"PATCH",B+"/o/f",{"metadata":{"k\r\nX-B: 1":"v"}}),(st,"PATCH",B+"/o/f",{"metadata":{"k":"v\r\nX-B: 1"}}),(st,"PATCH",B+"/o/f",{"contentDisposition":"a\r\nX-B: 1"}),(st,"PATCH",B+"/o/f",{"cacheControl":"a\0"}),
     (st,"POST","/upload"+B+"/o?uploadType=media&name=ct",b"x",((b"content-type",b"a/b\0c"),)),
     (fs,"POST",D+"/documents/items?documentId=x",{"fields":{"a":{"stringValue":"1"}}}),
     (fs,"POST",D+"/documents:runQuery",q),
     (fs,"POST",D+"%00/documents:runQuery",q),(fs,"POST",D.replace("demo-nul","demo-nul%00")+"/documents:runQuery",q),
     (fs,"POST",D+"%00x/documents:listCollectionIds",{}),(fs,"GET",D+"%00x/documents/items"),(fs,"POST",D+"/documents/items/x%00:listCollectionIds",{}),(fs,"GET",D+"/documents/items%00"),(fs,"GET",D+"/documents/items/x%00/sub"),
     (fs,"POST",D+"/documents:batchGet",{"documents":[D[4:]+"/documents/items/x\0"]}),
     (fs,"POST",D+"/documents:commit",{"writes":[{"delete":D[4:]+"/documents/items/x\0"}]}),
     (fs,"POST",D+"/documents:batchGet",{"documents":[D[4:]+"\0/documents/items/x"]}),
     (fs,"POST",adm,{"queryScope":"COLLECTION","fields":[{"fieldPath":"a","order":"ASCENDING"},{"fieldPath":"`b\0c`","order":"ASCENDING"}]}),
     (fs,"POST",adm,{"queryScope":"COLLECTION","fields":[{"fieldPath":"a","order":"ASCENDING"},{"fieldPath":"b","order":"ASCENDING"}]}),
     (fs,"GET",adm),(fs,"GET",D+"/collectionGroups/g%00/fields/a"),(fs,"GET",D+"/collectionGroups/g/fields/%60a%00b%60"),
     (fs,"POST",D+":exportDocuments",{"outputUriPrefix":"gs://demo-nul.appspot.com/e","collectionIds":["items\0z","items"]}),
     (fs,"POST",D+":exportDocuments",{"outputUriPrefix":"gs://demo-nul.appspot.com/e\0z","collectionIds":["items"]}),
     (fs,"POST",D+":importDocuments",{"inputUriPrefix":"gs://demo-nul.appspot.com/e\0z"}),
     (fs,"POST","/v1/projects/demo-nul/databases?databaseId=abcd%00",{"type":"FIRESTORE_NATIVE","locationId":"us-east1\0"}),
     (fs,"GET","/v1/projects/demo-nul/databases"),
    ]
    return rows


def log_rows():
    """Values the daemon prints: a line of its own in the output would be a forged one."""
    anon = ((b"authorization", b""),)
    accounts = "/identitytoolkit.googleapis.com/v1/accounts:"
    rows = []
    for phone in ("+15555550100", "+15555550100\nFORGED", "+15555550100\0x", "abc", "+1 555 555 0100", "123", "+123"):
        rows.append((f"phone {phone!r}", "POST", accounts + "sendVerificationCode?key=k", {"phoneNumber": phone, "recaptchaToken": "x"}, anon))
    for email in ("z@example.com", "z@example.com\nFORGED", "\"a\nFORGED\"@example.com"):
        rows.append((f"email {email!r}", "POST", accounts + "sendOobCode?key=k", {"requestType": "EMAIL_SIGNIN", "email": email, "continueUrl": "http://localhost/\r\nFORGED"}, anon))
    return rows


def grpc_rows():
    """(name, service, gRPC path, message)."""
    rows = []
    F = "google.firestore.v1.Firestore/"

    def row(*values):
        rows.append(values)

    doc=field(2,field(1,"a")+field(2,field(17,"v")))
    row("grpc create", "firestore", F+"CreateDocument",field(1,DATABASE+"/documents")+field(2,"items")+field(3,"x")+field(4,doc))
    row("grpc create NUL id", "firestore", F+"CreateDocument",field(1,DATABASE+"/documents")+field(2,"items")+field(3,"x\0y")+field(4,doc))
    row("grpc create NUL coll", "firestore", F+"CreateDocument",field(1,DATABASE+"/documents")+field(2,"items\0")+field(3,"z")+field(4,doc))
    row("grpc get NUL", "firestore", F+"GetDocument",field(1,DATABASE+"/documents/items/x\0"))
    row("grpc get NUL db", "firestore", F+"GetDocument",field(1,DATABASE+"\0z/documents/items/x"))
    row("grpc list coll NUL parent", "firestore", F+"ListCollectionIds",field(1,DATABASE+"/documents/items/x\0"))
    row("grpc list coll NUL db", "firestore", F+"ListCollectionIds",field(1,DATABASE+"\0/documents"))
    row("grpc commit delete NUL", "firestore", F+"Commit",field(1,DATABASE)+field(2,field(2,DATABASE+"/documents/items/x\0")))
    row("grpc commit db NUL", "firestore", F+"Commit",field(1,DATABASE+"\0")+field(2,field(2,DATABASE+"/documents/items/x")))
    row("grpc field NUL", "firestore", F+"CreateDocument",field(1,DATABASE+"/documents")+field(2,"items")+field(3,"q")+field(4,field(2,field(1,"a\0b")+field(2,field(17,"v")))))
    row("grpc path NUL", "firestore", F+"RunQuery",field(1,DATABASE+"/documents")+field(2,field(2,field(2,"items"))+field(3,field(2,field(1,field(2,"a\0b"))+field(2,5)+field(3,field(17,"v"))))))
    row("grpc op NUL", "firestore", "google.longrunning.Operations/GetOperation",field(1,DATABASE+"/operations/a\0b"))
    row("grpc adm idx NUL", "firestore", "google.firestore.admin.v1.FirestoreAdmin/CreateIndex",field(1,DATABASE+"/collectionGroups/g\0h")+field(2,field(2,1)+field(3,field(1,"a")+field(2,1))+field(3,field(1,"b\0")+field(2,1))))
    row("grpc adm db NUL", "firestore", "google.firestore.admin.v1.FirestoreAdmin/GetDatabase",field(1,DATABASE+"\0z"))
    row("grpc adm export NUL", "firestore", "google.firestore.admin.v1.FirestoreAdmin/ExportDocuments",field(1,DATABASE)+field(2,"items\0z")+field(3,"gs://demo-nul.appspot.com/e"))
    for n,v in (("",""),(" NUL","\0x")):
        row("ps topic"+n, "pubsub", "google.pubsub.v1.Publisher/CreateTopic",field(1,"projects/demo-nul/topics/topic1"+v))
        row("ps sub"+n, "pubsub", "google.pubsub.v1.Subscriber/CreateSubscription",field(1,"projects/demo-nul/subscriptions/subs1"+v)+field(2,"projects/demo-nul/topics/topic1"))
        row("ps sub topic"+n, "pubsub", "google.pubsub.v1.Subscriber/CreateSubscription",field(1,"projects/demo-nul/subscriptions/subs"+("9" if n else "8"))+field(2,"projects/demo-nul/topics/topic1"+v))
        row("ps get"+n, "pubsub", "google.pubsub.v1.Publisher/GetTopic",field(1,"projects/demo-nul/topics/topicZ"+v))
        row("ps pub"+n, "pubsub", "google.pubsub.v1.Publisher/Publish",field(1,"projects/demo-nul/topics/topic1")+field(2,field(1,"d")+field(2,field(1,"k"+v)+field(2,"v"+v))))
        row("ps filter"+n, "pubsub", "google.pubsub.v1.Subscriber/CreateSubscription",field(1,"projects/demo-nul/subscriptions/subf"+("9" if n else "8"))+field(2,"projects/demo-nul/topics/topic1")+field(12,'attributes.a = "b'+v+'"'))
    return rows


FUNCTIONS = '''const {onRequest,onCall}=require("firebase-functions/v2/https");const {onTaskDispatched}=require("firebase-functions/v2/tasks");
const {onDocumentWritten}=require("firebase-functions/v2/firestore");const {onMessagePublished}=require("firebase-functions/v2/pubsub");const {onObjectFinalized}=require("firebase-functions/v2/storage");
const seen=[];
exports.echo=onRequest((q,r)=>{if(q.query.h)r.set("x-a",q.query.h);r.json({p:q.path,q:q.query,o:q.originalUrl,b:String(q.rawBody||"")})});
exports.badhead=onRequest((q,r)=>{r.socket.write("HTTP/1.1 200 OK\\r\\nX-A: a\\0b\\r\\nContent-Length: 2\\r\\n\\r\\nok")});
exports.call=onCall(q=>({d:q.data}));exports.seen=onRequest((q,r)=>r.json(seen));
exports.task=onTaskDispatched(q=>{seen.push(["task",q.data])});
exports.doc=onDocumentWritten("items/{id}",e=>{console.log("log line\\0after\\r\\nforged");seen.push(["doc",e.params.id,e.data.after&&e.data.after.data()])});
exports.msg=onMessagePublished("topic1",e=>{seen.push(["msg",e.data.message.attributes,e.data.message.orderingKey])});
exports.obj=onObjectFinalized(e=>{seen.push(["obj",e.data.name])});
'''
FIREBASE_JSON = {"functions":{"source":"functions"},"hosting":{"public":"pub","rewrites":[{"source":"/fn/**","function":"echo"}],
 "redirects":[{"source":"/r/:x","destination":"/to/:x"},{"source":"/rc","destination":"/z\r\nX-Inj: 1"}],
 "headers":[{"source":"**","headers":[{"key":"X-C","value":"a\r\nX-Inj: 1"},{"key":"X-K\r\nX-Inj","value":"1"},{"key":"X-T","value":"a\tb"}]}],"i18n":{"root":"/i18n"}}}
