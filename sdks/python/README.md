# Fireemu Python Test World SDK

See the [package README](fireemu_testing/README.md) for installation and setup.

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
