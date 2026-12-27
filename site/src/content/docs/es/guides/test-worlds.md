---
title: Mundos de prueba
description: Ejecuta pruebas de integración en paralelo en mundos independientes, cada uno con su propio reloj, sus puertos y sus datos, usando el helper fireemu/testing.
---

El helper `fireemu/testing` inicia mundos independientes para pruebas en paralelo. Cada mundo tiene su propio daemon, puertos, reloj y datos, incluso con el mismo ID de proyecto. Úsalo cuando una prueba cambie el reloj, las Rules o las Functions: una sesión dentro de un daemon comparte las tres cosas con el daemon.

Un mundo fija el inicio de su reloj, de modo que el reloj permanece detenido y una prueba lo mueve a mano (consulta [Tiempo y funciones programadas](../time/)).

## Alcance del reloj y reinicio

Lee estas dos secciones antes de escribir una prueba: indican qué no alcanza un movimiento del reloj y qué deja obsoleto `reset()`.

### Qué alcanza un movimiento del reloj

`world.clock` mueve el reloj del daemon. No mueve el reloj de tu proceso de prueba ni el de nada de lo que inicies.

| Superficie | ¿Lo mueve `world.clock`? |
| --- | --- |
| `Date`, `Date.now()`, `new Date()` en Functions | Sí, por defecto en un mundo (`functions.clock.date` es `virtual`). |
| `request.time` de las Security Rules, y las marcas de tiempo de Auth, Storage y App Check | Sí. |
| Horas de programación de Cloud Tasks, backoff de reintentos y reposición de tasa | Sí, por defecto en un mundo (`functions.clock.tasks` es `virtual`). |
| Funciones programadas | Sí. |
| Temporizadores de JavaScript en Functions (`setTimeout`, `setInterval`) | No por defecto (`functions.clock.timers` es `real`). Con `timers: 'virtual'`, un movimiento los hace vencer y `world.clock.runDue()` los ejecuta. |
| El proceso de prueba: `Date.now()`, `performance.now()`, sus temporizadores | No. Pasa instantes explícitos a tus propios helpers. |
| Comandos iniciados con `world.run()`: su `Date.now()` y su `performance.now()` | No. Solo reciben el enrutamiento hacia el mundo. |
| Servicios externos y cualquier otra cosa fuera del daemon | No. |

### Qué invalida `reset()`

`world.reset()` detiene el daemon e inicia uno nuevo, una nueva *generación*, a partir de la instantánea tomada cuando se creó el mundo.

- Todo lo que leíste de la generación anterior queda obsoleto: `world.endpoints`, `world.environment`, `world.uiUrl`, las instancias de SDK y los clientes construidos a partir de ellos, y los clientes de control creados con la URL y el token de control antiguos. Vuelve a leer los getters y reconecta cuando `reset()` se resuelva.
- `world.control()`, `world.clock.*` y `world.run()` usan siempre la generación actual. Un cliente creado con `createControlClient({ env: world.environment })` o con un origen y un token explícitos conserva el endpoint y la credencial de la generación anterior: créalo de nuevo después de `reset()`.
- Los comandos iniciados con `world.run()` en la generación anterior se terminan.
- `reset()` vuelve a la *instantánea de creación*, no a tus fuentes actuales. Las ediciones hechas al código de Functions, a las Rules, a los índices o a la configuración después de crear el mundo no se recogen. Crea un mundo nuevo para usarlas.

### Restablecer el estado sin reiniciar

Desde v0.69.0, `world.resetState()` recupera el estado inicial y conserva los endpoints. Usa `world.checkpoint()`, `world.restore()` y `world.deleteCheckpoint()` para gestionar puntos de restauración. Espera a que no haya trabajo pendiente antes de capturar un punto de control; restaurar un punto de control creado con `allowNonQuiescent: true` descarta las tareas en segundo plano y los eventos pendientes o en cola que estaban en curso cuando se tomó el punto de control.

## Iniciar un mundo

```js
import { withTestWorld } from 'fireemu/testing';

await withTestWorld(
  {
    projectId: 'demo-parallel',
    clockStart: '2026-01-31T23:59:00Z',
    functionsSource: './functions',
    services: ['auth', 'firestore', 'storage', 'functions'],
  },
  async (world) => {
    await world.clock.advance(59999); // milliseconds: one millisecond before midnight
    await world.run(process.execPath, ['./trial-before-expiry.mjs']);
    await world.clock.advance(1);
    await world.run(process.execPath, ['./trial-expired.mjs']);
  },
);
```

- `world.run` lanza un comando con el proyecto y los hosts de emulador del mundo.
- `world.reset()` inicia el mundo de nuevo desde su instantánea de creación.
- `world.dispose()` detiene el mundo y elimina sus archivos. `withTestWorld` lo libera por ti, también cuando el callback lanza una excepción.

Los mundos separados aíslan sus relojes, Rules, Functions y estado de los servicios.

El cliente `fireemu/control` también funciona en comandos `fireemu exec` y comparte con `world.control()` la resolución de URL y la autenticación, de modo que quien llama no necesita concatenar URL de control (consulta la [guía de mundos de prueba](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md)).

### Varios mundos en una prueba

- Con `Promise.all`, da a cada mundo su propio `withTestWorld()` para que todos los mundos se liberen incluso cuando falla uno hermano.
- Los mundos que deben coexistir dentro de una prueba se crean con `Promise.allSettled` y se liberan en `finally`.
- `Promise.all([createTestWorld(), ...])` seguido de `try/finally` pierde los mundos que ya iniciaron cuando falla una creación (consulta la [guía de mundos de prueba](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#create-parallel-worlds)).

## Clonar un mundo con datos

Carga los datos en un mundo una sola vez y da a cada prueba una copia. `world.clone()` devuelve otro mundo con su propio `id`, sus puertos, su reloj y sus credenciales, que parte de los datos actuales del mundo original. Los cambios en un clon nunca llegan al mundo original ni a otro clon.

```ts
import { withClonedWorld, withTestWorld } from 'fireemu/testing';

await withTestWorld({ services: ['auth', 'firestore'] }, async (world) => {
  await world.run(process.execPath, ['./seed.mjs']);
  await Promise.all([
    withClonedWorld(world, (clone) => clone.run(process.execPath, ['./checkout.test.mjs'])),
    withClonedWorld(world, async (clone) => {
      await clone.clock.advance({ days: 30 });
      await clone.run(process.execPath, ['./expiry.test.mjs']);
    }),
  ]);
});
```

- Un clon se ejecuta dentro del daemon del mundo original y comparte con él los datos sin cambios, así que no hace falta otro arranque ni volver a cargar datos.
- Parte de los datos de Firestore, Auth, Storage, Realtime Database y Pub/Sub y de las Security Rules del original. Hosting, la UI, el Hub y los puntos de control con nombre no se copian.
- Si el mundo original ejecuta Functions, indica qué recibe el clon. `{ functions: 'isolate' }` inicia un worker solo para el clon, con sus propios endpoints y su propio reloj; `{ functions: 'none' }` clona los datos sin Functions y es mucho más rápido. Ninguno copia el trabajo que sigue en cola o en ejecución, así que llama antes a `awaitIdle()` en el mundo original.
- `clone.dispose()` cierra el clon y `withClonedWorld` lo llama por ti, también cuando el callback lanza una excepción. Al liberar el mundo original o llamar a su `reset()` también se liberan sus clones.
- `clone.reset()` y `clone.resetState()` devuelven el clon al estado con el que se creó, en los mismos puertos.
- Un daemon admite hasta 32 clones por defecto (configurable hasta 1024 mediante `daemon.maxWorlds` o `FIREEMU_MAX_WORLDS`). `clone()` está limitado a una sola generación desde el daemon original: llamar a `clone()` en un mundo clonado devuelve HTTP 409 `FAILED_PRECONDITION`. Para fixtures en varias etapas, usa puntos de control (`checkpoint()` / `restore()`) o vuelve a cargar datos en el daemon original.
- Los clones se ejecutan en un grupo bajo demanda de hilos reactores por shard (`daemon.worldThreads` o `FIREEMU_WORLD_THREADS`, por defecto `"auto"`, escalando hasta `min(maxWorlds, clamp(cpus - 1, 1, 32))`), de modo que los clones en paralelo aprovechan varios núcleos sin añadir sobrecarga cuando no hay clones activos. Establece `daemon.worldThreads = 0` (o `FIREEMU_WORLD_THREADS=0`) para ejecutar los clones en línea en el único bucle de eventos del daemon original para depuración determinista.

## Probar un sitio de Hosting

Selecciona `hosting` para servir los sitios de `firebase.json` en puertos asignados a tu mundo. Si el sitio reescribe solicitudes a funciones, incluye `functions` y los servicios que usan esas funciones.

```js
import { withTestWorld } from 'fireemu/testing';

await withTestWorld(
  { firebaseJson: 'firebase.json', services: ['hosting', 'functions', 'firestore'] },
  async (world) => {
    const url = world.hostingUrl;
    if (!url) throw new Error('The world has no Hosting site');
    await page.goto(url);
  },
);
```

`world.hostingUrl` es la URL del primer sitio. `world.endpoints.hosting` describe su punto de conexión. `world.hostingSites` enumera el `site` y la `url` de cada sitio en el orden de la configuración. Un sitio sin nombre ni destino explícitos usa el ID del proyecto del mundo. Cuando Hosting está desactivado, la URL principal y su punto de conexión son `undefined`, y la lista de sitios está vacía.

Los workers del navegador pueden usar el mismo ID de proyecto y las mismas rutas relativas de API en paralelo. Cada worker abre la URL de su propio mundo. Al reiniciar, se restauran los archivos públicos y las reglas de Firestore y Realtime Database que se guardaron al crear el mundo. Vuelve a leer las URL de Hosting después de cada reinicio.

## Mover el reloj por unidades de calendario

`world.clock.advance` también acepta una duración ISO 8601 o unidades de calendario. `world.clock.to` mueve el reloj al inicio o al final de un día, mes o año. Tanto las unidades de calendario como esos puntos de referencia usan `timeZone`. Si se omite, se usa `scheduler.defaultTimeZone` del mundo y, si tampoco se ha configurado, UTC. Consulta las reglas en [Tiempo y funciones programadas](../time/#mover-el-reloj-una-duración-determinada-o-hasta-un-límite-del-calendario).

```js
await world.clock.advance({ months: 1 });                      // El 31 de enero pasa al 28 o 29 de febrero
await world.clock.advance('PT36H');                            // Tiempo exacto transcurrido
await world.clock.advance({ days: -3 }, { allowBackwards: true });
await world.clock.to('endOfMonth');                            // 23:59:59.999999 en hora local
await world.clock.to('startOfMonth', { duration: { months: 1 }, timeZone: 'Asia/Tokyo' });
```

Un número sigue indicando milisegundos, y los objetos `{ seconds }` o `{ millis }` siguen moviendo el reloj por el tiempo exacto indicado. Las unidades de calendario deben tener el mismo signo y no se pueden combinar con `millis`. Como `world.clock.to` usa `clock:set`, un destino anterior a la hora actual requiere `allowBackwards: true`. `advanceAndSettle` acepta las mismas duraciones e incluye `timeZone` y `allowBackwards` entre sus opciones. En `advance` y `advanceAndSettle`, las opciones `timeZone` y `allowBackwards` se aplican a cadenas ISO 8601 y a objetos con unidades de calendario. Los números y las formas `{ seconds }` y `{ millis }` rechazan esas opciones.

## Avanzar el reloj y esperar el trabajo

`world.clock.advanceAndSettle(duration, { scope, timeoutSeconds, runTimers })` avanza el reloj, ejecuta los temporizadores virtuales vencidos y espera a que el daemon esté inactivo, en ese orden. El alcance predeterminado es `runnable`, que no espera el trabajo programado más allá del movimiento. Se rechaza cuando el movimiento falla o la espera agota su tiempo.

```js
const { clock, timers, idle } = await world.clock.advanceAndSettle({ seconds: 60 });
```

Un `awaitIdle` concurrente y un movimiento del reloj también funcionan, porque un `awaitIdle` pendiente no retiene las llamadas posteriores al reloj del mismo mundo:

```js
await Promise.all([
  world.control('POST', 'sessions/default:awaitIdle', { timeoutSeconds: 20 }),
  world.clock.advance({ seconds: 60 }),
]);
```

`reset()` y `dispose()` cancelan una espera pendiente en lugar de esperar a que agote su presupuesto. Las reglas de ordenación están en la [guía de mundos de prueba](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#advance-the-clock-and-wait-for-work).

## Esperar el trabajo ejecutable

`POST /v1/sessions/default:awaitIdle` acepta `{ "scope": "runnable" }` (desde v0.26.0). En un mundo:

```js
await world.control('POST', 'sessions/default:awaitIdle', { scope: 'runnable' });
```

- El alcance `runnable` excluye de la espera las programaciones futuras de tareas y el backoff de reintentos futuros. El alcance predeterminado sigue esperando todo el trabajo.
- Las tareas vencidas bloqueadas por límites de tasa o de concurrencia, y las solicitudes HTTP activas, siguen pendientes. Avanza el reloj correspondiente o espera el trabajo activo; los diagnósticos identifican la fase de espera y el plazo.
- No espera a temporizadores de JavaScript arbitrarios creados por el usuario.

Consulta [alcances de inactividad y relojes de tareas](https://github.com/fireemu/fireemu/blob/main/docs/tasks-idle.md).

## Fixtures para Vitest y Playwright

Si adelantas el reloj virtual y luego llamas a `resetState()` o `restore()`, el valor de `readTime` de Firestore puede retroceder. No solo los listeners activos de `onSnapshot` del SDK web de Firestore y los datos persistidos en IndexedDB, sino también las lecturas puntuales del SDK web (`getDoc`/`getDocs`) pueden quedar bloqueadas porque el cliente guarda en caché un tiempo de lectura futuro. Llama a `terminate()` y vuelve a crear el cliente de Firestore (en Playwright, cierra el `BrowserContext` anterior, crea uno nuevo y llama a `await fireemu.wireBrowser(context)` antes de navegar; si reutilizas el contexto, cancela las suscripciones, llama a `terminate()`, borra la persistencia de IndexedDB, recrea el cliente y vuelve a cargar las páginas).

Crea el mundo en un fixture, da a cada prueba su propia app Admin SDK con nombre y elimina la app al terminar. Después de `reset()`, elimina la app, vuelve a leer `world.endpoints` y crea una app nueva. La app Admin predeterminada se almacena en caché a nivel de proceso y no se puede redirigir a un mundo.

### Limpiar el host de Firestore heredado

El SDK de Firestore de Firebase Admin da a `FIRESTORE_EMULATOR_HOST` precedencia sobre `db.settings({ host })`. Ejecuta Vitest y Playwright directamente, sin envolver el runner en un `fireemu exec` externo, y limpia el host heredado una vez en el proceso runner dedicado antes de que inicie los workers. Por ejemplo, en shells POSIX:

```sh
env -u FIRESTORE_EMULATOR_HOST npx vitest run
env -u FIRESTORE_EMULATOR_HOST npx playwright test
```

Las protecciones de los fixtures siguientes fallan antes de conectar si un worker aún tiene esa variable. No cambies el `process.env` compartido desde cada prueba. Cuando una prueba mantiene intencionadamente un host de emulador en su entorno, ejecuta esa prueba mediante `world.run()` para que su proceso hijo reciba los endpoints del mundo.

### Ejemplos de fixtures

```ts
// Vitest: test/world.ts
import { test as base } from 'vitest';
import { createTestWorld, type TestWorld } from 'fireemu/testing';
import { initializeApp, deleteApp, type App } from 'firebase-admin/app';
import { getFirestore, type Firestore } from 'firebase-admin/firestore';

function assertFirestoreHostIsNotInherited() {
  if ('FIRESTORE_EMULATOR_HOST' in process.env) {
    throw new Error('Start Vitest with FIRESTORE_EMULATOR_HOST cleared before workers start');
  }
}

export const test = base.extend<{ world: TestWorld; admin: { db: () => Firestore; reset: () => Promise<Firestore> } }>({
  world: async ({}, use) => {
    assertFirestoreHostIsNotInherited();
    const world = await createTestWorld({ services: ['auth', 'firestore'] });
    try {
      await use(world);
    } finally {
      await world.dispose();
    }
  },
  admin: async ({ world }, use) => {
    assertFirestoreHostIsNotInherited();
    let app: App | undefined;
    let db: Firestore;
    const connect = () => {
      const { host, port } = world.endpoints.firestore!;
      app = initializeApp({ projectId: world.projectId }, `world-${world.id}-${world.generation}`);
      db = getFirestore(app);
      db.settings({ host: `${host}:${port}`, ssl: false });
      return db;
    };
    connect();
    try {
      await use({
        db: () => db,
        reset: async () => {
          await deleteApp(app!);
          app = undefined;
          await world.reset();
          return connect();
        },
      });
    } finally {
      if (app) await deleteApp(app);
    }
  },
});
```

```ts
// Playwright: one world per worker, a clean generation and a new Admin app per test
import { test as base } from '@playwright/test';
import { createTestWorld, type TestWorld } from 'fireemu/testing';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getFirestore, type Firestore } from 'firebase-admin/firestore';

function assertFirestoreHostIsNotInherited() {
  if ('FIRESTORE_EMULATOR_HOST' in process.env) {
    throw new Error('Start Playwright with FIRESTORE_EMULATOR_HOST cleared before workers start');
  }
}

export const test = base.extend<{ db: Firestore }, { world: TestWorld }>({
  world: [
    async ({}, use) => {
      assertFirestoreHostIsNotInherited();
      const world = await createTestWorld({ services: ['auth', 'firestore'] });
      try {
        await use(world);
      } finally {
        await world.dispose();
      }
    },
    { scope: 'worker' },
  ],
  db: async ({ world }, use, testInfo) => {
    assertFirestoreHostIsNotInherited();
    await world.reset(); // endpoints below are read after the reset
    const { host, port } = world.endpoints.firestore!;
    const app = initializeApp({ projectId: world.projectId }, `test-${testInfo.testId}-${world.generation}`);
    const db = getFirestore(app);
    db.settings({ host: `${host}:${port}`, ssl: false });
    try {
      await use(db);
    } finally {
      await deleteApp(app);
    }
  },
});
```

Los clientes que leen el host de su emulador del entorno, como Admin Auth, no se pueden apuntar a un mundo mediante una app con nombre: ejecuta ese código con `world.run()`, que pasa `world.environment` al proceso hijo.

## Python / Go

Consulta [Python / Go / Swift](https://fireemu.github.io/guides/test-worlds/#other-languages-python-go-jvm-swift-dart).

En Go, `World.FirestoreClientOptions()` usa `OwnerCredentials` para conectar cada prueba de `t.Parallel()` a su propia instancia de Firestore sin modificar las variables de entorno globales del proceso.

En Swift 6, puedes llamar a `controlData()` en `TestWorld` y `ClonedTestWorld` desde `@MainActor` para recibir la respuesta como `Data`, que cumple el protocolo `Sendable`.

## TypeScript

`fireemu/testing` y `fireemu/control` incluyen declaraciones de tipos para la resolución de módulos estricta `NodeNext` y para bundlers; importa los subpaths directamente, sin un paquete de tipos aparte.

```ts
import { withTestWorld, type TestWorldOptions } from 'fireemu/testing';
import { createControlClient } from 'fireemu/control';

const options = { services: ['auth', 'firestore'] as const } satisfies TestWorldOptions;
const projectId: string = await withTestWorld(options, (world) => world.projectId);

const client = createControlClient({ origin: 'http://127.0.0.1:9000', token: 'your-control-token' });
const response: unknown = await client.request('GET', 'sessions/default');
```

- Un nombre de servicio mal escrito, un modo de reloj no soportado o una opción desconocida es un error de compilación.
- Las propiedades del mundo y del cliente son de solo lectura, `uiUrl` es `string | undefined` y cada endpoint de servicio es opcional porque solo inician los servicios seleccionados.
- Las solicitudes de control genéricas se resuelven como `unknown`: acota la respuesta antes de leer campos.
- Los tipos no demuestran límites en tiempo de ejecución (por ejemplo, `runDue` necesita un presupuesto entero de 1 a 10000); el helper los comprueba cuando se ejecuta.

Consulta la [guía de mundos de prueba](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#typescript-consumers) para los detalles.

## Inspeccionar un mundo en la UI

La UI está desactivada por defecto. Para inspeccionar un mundo en la UI de depuración, pasa `ui: true` a `createTestWorld()` y abre `world.uiUrl`.

- Cada mundo habilitado recibe su propio puerto loopback y comparte su estado en vivo de Firestore, Auth, Storage y Functions.
- Mantén el mundo activo mientras lo inspeccionas; `dispose()` también detiene su UI.
- Después de `reset()`, vuelve a leer `world.uiUrl` y reabre la página.

Consulta [mundos de prueba](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#inspect-a-world-in-the-ui) para un ejemplo interactivo.

## Exportar e importar

Activa `hub: true` para exportar un mundo de prueba e importar sus datos en uno nuevo; consulta [Exportar mundos de prueba independientes](../data/#exportar-mundos-de-prueba-independientes).

## Inyectar fallos

`world.faults` permite hacer que determinadas operaciones de Firestore, Storage y Functions fallen, se retrasen o se repitan, para probar reintentos y manejo de errores:

```ts
await world.faults.set([
  { match: { operation: 'firestore.commit', nth: 1 }, action: { type: 'returnError', code: 'ABORTED' } },
]);
// Ejecute el código bajo prueba y compruebe que el fallo se disparó.
const { fired } = await world.faults.get();
await world.faults.clear();
```

Consulte la [guía de inyección de fallos](https://github.com/fireemu/fireemu/blob/main/docs/fault-injection.md) para ver todas las operaciones, claves de coincidencia y acciones.

## Coste de las instantáneas

Un mundo copia las fuentes de Functions, los enlaces de dependencias y las raíces de `NODE_PATH` solo cuando carga Functions: con `services` omitido (la selección predeterminada incluye Functions cuando la configuración nombra una fuente o un manifiesto), o listando `functions` o `functions:<codebase>`.

Una selección como `['auth', 'firestore']` se salta todo eso y quita la sección de Functions de la configuración de la instantánea. Las funciones de bloqueo de Auth y las funciones activadas por eventos se ejecutan en el servicio Functions, así que selecciona `functions` para usarlas.

`world.snapshotStats` informa de lo que costó cada copia:

- `initial` es la copia única de tus entradas.
- Cada entrada de `generations` es la copia que inició una generación (la creación y cada `reset()`).
- Cada una tiene `files`, `directories`, `symlinks`, `bytes`, `method` (`copy`, `clone` o `mixed`) y `elapsedMs`.

Establece `FIREEMU_TEST_WORLD_STATS=1` para imprimir una línea por copia en stderr.

```js
const { initial, generations } = world.snapshotStats;
console.log(initial.functions, initial.files, initial.elapsedMs, generations.at(-1).method);
```

Las copias de generación usan copy-on-write donde la plataforma lo soporta (`cp -c` de macOS en APFS; reflinks en sistemas de archivos de Linux que los permiten) y una copia simple en caso contrario; en ambos casos cada generación es dueña de sus bytes. Consulta [qué copia una instantánea](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#what-a-snapshot-copies-and-what-it-costs).

## Instantáneas y tiempos de espera

| Opción | Acota | Predeterminado |
| --- | --- | --- |
| `snapshotTimeoutMs` | La instantánea inicial de las entradas y la preparación de la primera generación en conjunto, y cada preparación de reset por separado. Acepta enteros de 1 a 2,147,483,647. | 60,000 ms |
| `startupTimeoutMs` | La disponibilidad del daemon tras la preparación. | 60,000 ms |

- Un tiempo de espera agotado o una cancelación detiene la copia de archivos, espera a que se asienten las copias activas y limpia las instantáneas parciales, incluidos los directorios copiados de solo lectura.
- Los archivos de configuración deben resolverse a archivos regulares. Los árboles copiados pueden contener directorios, archivos regulares y enlaces de dependencias soportados, pero se rechazan otros tipos de sistema de archivos.
- Si la preparación agota su tiempo, reduce las dependencias sin usar o aumenta `snapshotTimeoutMs`; aumentar el tiempo de espera de disponibilidad no ayuda.
- Reset retira primero la generación anterior, de modo que una preparación fallida no deja el daemon antiguo en ejecución.

### Instantáneas de dependencias y NODE_PATH global

Los mundos con Functions toman una instantánea de las fuentes y dependencias locales para que las ediciones del llamador no afecten a reset. El `NODE_PATH` ambiental se limpia por defecto (desde v0.27.0), mientras que las variables de entorno ordinarias del padre siguen heredándose. Las fuentes locales y los `node_modules` ancestros se siguen copiando en la instantánea.

- Para conservar los globales, pasa `env: { ...process.env }`, o suministra un `env.NODE_PATH` reducido con solo los directorios que necesitas. Un objeto de entorno que contiene `NODE_PATH` es una opción expresa incluso cuando se construye con un spread.
- `nodePathExcludes` omite nombres exactos de paquetes sin usar, incluidos los nombres con scope, antes de seguir sus enlaces. Los fallos de dependencias requeridas siguen siendo errores.
- Antes de v0.27.0, los mundos también copiaban los directorios heredados de `NODE_PATH`, incluidos los repositorios de desarrollo globales enlazados, por lo que un repositorio enlazado sin usar podía ralentizar el inicio o hacer fallar la copia antes de que empezaran las pruebas. En esas versiones, pasa `env: { ...process.env, NODE_PATH: '' }` para dependencias solo locales.

Consulta [límites de las instantáneas de dependencias](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#create-parallel-worlds).

## Relacionado

- [Tiempo y funciones programadas](../time/)
- [Exportar e importar datos](../data/#exportar-mundos-de-prueba-independientes)
- [UI del emulador](../ui/)
- [Cloud Functions](../../products/functions/)
