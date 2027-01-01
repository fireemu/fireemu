from urllib.request import urlopen

import pytest
from fireemu_testing import TestWorld as World


@pytest.fixture
def world():
    with World(project_id="demo-clock", services=("functions",),
               clock_start="2026-01-01T00:00:00Z") as parent:
        yield parent


def timestamp(world):
    origin = world.endpoints["functions"].url
    with urlopen(f"{origin}/{world.project_id}/us-central1/timestamp", timeout=10) as response:
        return int(response.read())


def test_function_clock_is_isolated(world):
    start = timestamp(world)
    with world.clone(functions="isolate") as child:
        child.clock.advance(60_000)
        assert timestamp(child) == start + 60
        assert timestamp(world) == start
