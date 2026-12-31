---
title: Solución de problemas al migrar desde Firebase Local Emulator Suite
description: Identifica la restricción de producción a partir de la primera solicitud que falla en Fireemu.
---

| Síntoma | Causa | Solución local |
| --- | --- | --- |
| `FAILED_PRECONDITION` en Firestore | La consulta necesita un índice compuesto. | Ejecuta `fireemu exec --write-missing-indexes -- npm test`, revisa los índices generados y repite la prueba en modo strict. |
| `PERMISSION_DENIED` en Firestore o error 400 de Storage por un bucket sin configurar | Sin reglas se rechazan las solicitudes de clientes. | Define `firestore.rules` y `storage.rules` en `firebase.json`. Reserva el SDK de Admin para preparar datos con privilegios. |
| Pub/Sub REST devuelve 401 con `Bearer owner` | El modo strict no confía en esta credencial local de forma predeterminada. | Para Terraform y otros clientes locales, configura `pubsub.authentication.localBearerToken = "owner"`. |
| Las pruebas de Functions fallan a veces | Los eventos en segundo plano pueden ejecutarse en paralelo entre funciones. | Usa `functions.eventConcurrency = "serial"` para aislar problemas de orden y `"scaled"` para reproducir la contención entre instancias. |
| Auth rechaza un token personalizado sin firma o una aserción de IdP de prueba | `productionExact` exige firmas verificadas. | Activa solo la excepción necesaria, `auth.allowUnsignedCustomTokens = true` para el token o `auth.idpAssertions = "fixture"` para la aserción. El modo fixture es incompatible con `auth.idpSigners`. Elimina esa opción o mantén la verificación de firmas y proporciona las JWK correspondientes. |
| RTDB devuelve 400 al enviar `PATCH` con `X-Firebase-ETag` | Producción rechaza esta cabecera en actualizaciones parciales. | Lee el ETag con GET y usa `PUT` con `If-Match` para reemplazar el nodo completo. |

Comprueba el proyecto y ejecuta la misma prueba con ambos [perfiles](../profiles/). Si falla en strict, consulta el informe. Salvo indicación contraria, los ajustes usan la sintaxis de `fireemu.toml`.

```sh
fireemu doctor
fireemu exec --profile strict --dump-on-failure ./fireemu-diag.json -- npm test
fireemu exec --profile emulator -- npm test
```
