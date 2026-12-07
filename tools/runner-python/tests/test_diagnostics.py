"""Diagnostics helpers of the runner."""

def test_snapshot_paths_are_rewritten_only_when_the_snapshot_differs_from_the_source(monkeypatch):
    from fireemu_runner.diagnostics import rewrite_snapshot_paths

    monkeypatch.setenv("FIREEMU_SNAPSHOT_SOURCE", "/tmp/snap")
    monkeypatch.setenv("FIREEMU_ORIGINAL_SOURCE", "/home/me/functions")
    assert rewrite_snapshot_paths('File "/tmp/snap/main.py"') == 'File "/home/me/functions/main.py"'
    monkeypatch.setenv("FIREEMU_ORIGINAL_SOURCE", "/tmp/snap")
    assert rewrite_snapshot_paths('File "/tmp/snap/main.py"') == 'File "/tmp/snap/main.py"'
    monkeypatch.delenv("FIREEMU_ORIGINAL_SOURCE")
    assert rewrite_snapshot_paths('File "/tmp/snap/main.py"') == 'File "/tmp/snap/main.py"'
