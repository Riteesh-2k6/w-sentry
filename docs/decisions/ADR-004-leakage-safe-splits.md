# ADR-004: Splits are made at capture/session/device/network level before any windowing

Date: 2026-12-21. Status: accepted.

Row-level random splits and windows over shuffled rows (V1) leak. In V2 a split manifest
(`experiments/splits/<name>.json`) lists which experiment ids, devices or networks go to
train, validation and test. Windows and sequences are built per split from chronological
flow records of one device; a window never straddles a split boundary, and no time
interval appears in two splits. Required evaluations: within-network, cross-device
(held-out device), cross-network (held-out testbed configuration), cross-dataset,
unseen attack family, temporal drift (later captures as test). Test captures are
independent sessions recorded after training captures.
