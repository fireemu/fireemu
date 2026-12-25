from unittest.mock import Mock

from fireemu_testing.pytest_plugin import make_pytest_fixtures


def test_reset_before_every_use():
    _, fixture = make_pytest_fixtures()
    world = Mock()
    for expected in (1, 2):
        assert fixture.__wrapped__(world) is world
        assert world.reset_state.call_count == expected
