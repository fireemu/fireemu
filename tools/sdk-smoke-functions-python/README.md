# Python Functions fixture

A Python Functions codebase (`main.py`) and its hash-locked requirements, used by the tests of
`engine/tools/runner-python` with `firebase-functions` 0.6.0. The `functions-python` CI job uses the separate `engine/tools/runner-python/requirements-ci.txt` lock for SDK 0.7.0.

```sh
python3.12 -m venv venv
venv/bin/pip install --require-hashes -r requirements.txt
```

`requirements.txt` is generated from `requirements.in` with
`uv pip compile requirements.in --python-version 3.12 --generate-hashes -o requirements.txt`.
