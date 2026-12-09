# Contributing

Run `python -m pytest -q` before submitting changes. Keep sensor, detection, storage, and presentation concerns in their existing modules. Verify changes to the dashboard against real local socket observations or explicitly labeled test fixtures.

Use synthetic data, temporary SQLite databases, and mocked third-party responses in tests. Preserve DNS source labels, alert evidence, and the distinction between measured and inferred socket attributes. Include the expected result and actual test output when reporting a bug. Remove credentials, public peer addresses, user paths, and notes from examples and screenshots.

Update the API documentation when routes or response contracts change. Changes to persisted models after schema version 1 require a migration and a test that opens a database from the previous version.
