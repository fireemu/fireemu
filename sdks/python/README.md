# Fireemu Python Test World SDK

See the [package README](fireemu_testing/README.md) for installation and setup.

## Binary and compatibility profiles

Set `FIREEMU_BINARY_PATH=/absolute/path/to/fireemu` for your own tests if the executable is outside `PATH`. The SDK's integration test harness uses `FIREEMU_TEST_BINARY` to select the binary under test.

Run the same test with `--profile strict` (the default) and `--profile emulator` by forwarding the flag to the daemon.

```python
from fireemu_testing import create_test_world

for profile in ("strict", "emulator"):
    with create_test_world(extra_args=("--profile", profile)) as world:
        print(profile, world.endpoints["firestore"].url)
        world.await_idle(fail_on_error=True)
```

The optional failure check reports new dead-lettered events and failed tasks during the wait when Functions is enabled.

## Clone a seeded world

```python
from fireemu_testing import create_test_world

with create_test_world(services=("firestore",)) as world:
    # Seed the parent here before cloning.
    with world.clone() as child:
        print(child.project_id, child.endpoints["firestore"].url)
        child.clock.advance(1000)
        child.reset_state()  # Back to the state at clone time.
```

The inner context releases only the clone. Use `child.environment` or `child.run(...)` to route clients to its services. `child.sdk_config` contains the Firebase project configuration. If the parent runs Functions, pass `functions="none"` to omit the worker or `functions="isolate"` to start a separate worker.
