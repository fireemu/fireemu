# Move a Python Function's clock

Use Linux or macOS with Python 3.12 and Fireemu 1.8+ on PATH (or set FIREEMU_BINARY_PATH to the executable).

```sh
python3.12 -m venv functions/venv
functions/venv/bin/python -m pip install -r functions/requirements.txt -r requirements.txt
functions/venv/bin/python -m pytest -q test_clock.py
```

The runner looks for the interpreter under the Functions source directory. The pytest fixture starts a pinned TestWorld. Its clone requests an isolated worker so the HTTP function sees the clone's clock. Advancing by 60,000 milliseconds should change only the clone's response. Python sleeps still use real time.
