# Bluetooth v19.4 — portable constitutional evidence dossier

Eight original reference database snapshots are exported in a bounded
ZIP_STORED container with an exact member list and a two-exporter signed
manifest. Offline verification requires independently supplied trust
rosters, all nine head/count pairs, nonce and bundle digest. It reconstructs
private temporary copies and replays the full current constitutional source,
master and finality publication histories, plus historical conflict testimony.
It checks exact member digests, sizes, policy context and matching current
coverage. The original source paths are not required for offline verification.
Two separate recipient keys can issue a receipt after full replay.
All seven external GO-13 conditions are machine-readable OPEN; never inferred
from local tests. All results retain quarantine/HOLD/DENY. The current
matching history does not select or erase an archived fork.
Limits: 64 MiB per database, 256 MiB total, exact noncompressed member list.
Separate bounded backups are not a distributed atomic snapshot. Current
sources are replayed from the exact captured bytes, but archived constitutional
forks still contain signed testimony rather than all historical source DBs.
Historical role separation is checked against available source evidence;
real independent key custody and external anchor freshness remain required.
Temporary snapshots are not encrypted by this layer; use trusted storage.
No physical BLE, external publication service, production authorization,
or global runtime gate. GO-13 DRAFT/HOLD/DENY.
