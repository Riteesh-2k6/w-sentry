# ADR-006: Reference extractor in stdlib Python first; C++ port only after the schema stabilises

Date: 2026-12-21. Status: accepted.

The brief prefers a native C/C++ extractor with Python bindings. We start with a
dependency-free Python reference implementation (`feature-extractor/python/flowmeter.py`)
because the schema will change during M1-M2, the reference is the test oracle for the
port, and it already runs on the UNO Q's Debian without a toolchain. The C++ port
(`feature-extractor/cpp/`) is scheduled once v1.0.0 of the schema is frozen, and must
reproduce the reference's output byte-for-byte on the conformance PCAPs in
`feature-extractor/tests/`. Throughput of the reference is measured, not assumed.
