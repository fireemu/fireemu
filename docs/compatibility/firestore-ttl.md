# Firestore time to live (TTL)

An expired document stays readable until a sweep deletes it. By default, Fireemu checks for expired documents every 24 hours (86400 seconds) on the emulator clock. For shorter tests, set `firestore.ttlSweepIntervalSeconds = 60` in `fireemu.toml`. The interval accepts whole seconds from 1 to 259200.

To test deletion without waiting for the next interval, advance the emulator clock past the document’s TTL timestamp and send `POST /v1/firestore/ttl:sweep` to the control API. The response field `deletedDocumentCount` gives the number of documents deleted in that sweep.
