---
title: Fehlerbehebung beim Umstieg von der Firebase Local Emulator Suite
description: Finde anhand der ersten fehlgeschlagenen Anfrage heraus, welche Produktionsregel in Fireemu greift.
---

| Symptom | Ursache | Lokale Abhilfe |
| --- | --- | --- |
| Firestore meldet `FAILED_PRECONDITION` | Die Abfrage erfordert einen zusammengesetzten Index. | Führe `fireemu exec --write-missing-indexes -- npm test` aus, prüfe die erzeugten Indexdefinitionen und teste erneut mit strict. |
| Firestore meldet `PERMISSION_DENIED` oder Storage meldet einen nicht eingerichteten Bucket (400) | Ohne Regeln werden Clientanfragen abgelehnt. | Setze `firestore.rules` und `storage.rules` in `firebase.json`. Nutze das Admin SDK nur für die Einrichtung mit erhöhten Rechten. |
| Pub/Sub REST antwortet bei `Bearer owner` mit 401 | strict vertraut diesen lokalen Anmeldedaten standardmäßig nicht. | Setze für Terraform und andere lokale Clients `pubsub.authentication.localBearerToken = "owner"`. |
| Functions-Tests schlagen sporadisch fehl | Hintergrundereignisse können auch über Funktionsgrenzen hinweg parallel laufen. | Prüfe mit `functions.eventConcurrency = "serial"`, ob die Reihenfolge entscheidend ist. Mit `"scaled"` lässt sich Konkurrenz zwischen Instanzen nachstellen. |
| Auth lehnt ein unsigniertes benutzerdefiniertes Token oder eine IdP-Testassertion ab | `productionExact` prüft die Signaturen. | Aktiviere nur die benötigte Ausnahme, `auth.allowUnsignedCustomTokens = true` für das Token oder `auth.idpAssertions = "fixture"` für die Assertion. Der Fixture-Modus ist mit `auth.idpSigners` unvereinbar. Entferne den Eintrag oder verwende den signierten Modus mit den passenden JWKs. |
| RTDB antwortet auf `PATCH` mit `X-Firebase-ETag` mit 400 | In Produktion ist dieser Header bei Teilaktualisierungen unzulässig. | Lies das ETag mit GET und ersetze den gesamten Knoten per `PUT` mit `If-Match`. |

Prüfe das Projekt und führe denselben Test mit beiden [Profilen](../profiles/) aus. Sieh bei einem Fehler unter strict im Bericht nach. Die Einstellungen verwenden, soweit nicht anders angegeben, die Syntax von `fireemu.toml`.

```sh
fireemu doctor
fireemu exec --profile strict --dump-on-failure ./fireemu-diag.json -- npm test
fireemu exec --profile emulator -- npm test
```
