"""Threat-model regressions for third-party integrations, outbound requests and inbound webhooks
(TM-INTEG-*): what the platform does with content that comes back from a customer's own systems.
No network: every store here is a local directory laid out as the customer's bucket would be."""
from datetime import datetime, timezone

import pytest
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.io.pyarrow import PyArrowFileIO

from control_plane import errors
from control_plane.strata.pipelines import destinations as D

SCHEMA = [{"name": "id", "type_code": 20}]


class SpyIO(PyArrowFileIO):
    """A FileIO a table's properties name (py-io-impl): counts how often pyiceberg makes one."""
    made = 0

    def __init__(self, properties=None):
        SpyIO.made += 1
        super().__init__(properties or {})


def _bucket(tmp_path):
    dest, outside = tmp_path / "bucket" / "strata" / "p1", tmp_path / "outside"
    dest.mkdir(parents=True)
    outside.mkdir()
    return D.LocalStore(dest), dest, outside


def _plant_catalog(store, tmp_path, *, location: str, properties: dict | None = None, sql: str | None = None):
    """A catalog file the customer (or anyone who can write the bucket) put at _strata/catalog.db,
    and `properties` written into the table's metadata file as an editor of the bucket would."""
    import json
    import sqlite3

    sch = D.schema_for(SCHEMA)
    path = tmp_path / "planted.db"
    c = SqlCatalog("strata", uri=f"sqlite:///{path}", warehouse=store.uri())
    c.create_namespace("public")
    meta = c.create_table(("public", "t"), schema=sch, location=location).metadata_location
    c.engine.dispose()
    if properties and meta.startswith("file://"):
        f = meta.removeprefix("file://")
        doc = json.loads(open(f).read())
        doc["properties"] = {**doc.get("properties", {}), **properties}
        open(f, "w").write(json.dumps(doc))
    if sql:
        con = sqlite3.connect(path)
        con.executescript(sql)
        con.commit()
        con.close()
    store.put(D.IcebergCatalog.KEY, path.read_bytes())
    key = D.iceberg_part("public", "t", "prn_1", 0)
    store.put(key, D.parquet_bytes(D.to_table(sch, [(1,)], datetime.now(timezone.utc), "prn_1")))
    return key, sch


def _publish(store, key, sch):
    cat = D.IcebergCatalog(store)
    try:
        out = D.publish_iceberg(cat, store, "public", "t", "prn_1", [key], "incremental", sch)
        cat.save()
        return out
    finally:
        cat.close()


def test_tm_integ_1_an_iceberg_catalog_from_the_bucket_cant_aim_writes_outside_the_destination(tmp_path):
    """The catalog file and the tables' metadata live in the customer's bucket. A table whose
    location is file:///... (or another bucket) made the control plane write metadata and
    manifests to its own filesystem, outside the destination."""
    store, _, outside = _bucket(tmp_path)
    key, sch = _plant_catalog(store, tmp_path, location=f"file://{outside}/t")
    for p in list(outside.rglob("*")):
        p.unlink() if p.is_file() else None
    with pytest.raises(errors.PermanentStepError, match="outside its prefix"):
        _publish(store, key, sch)
    assert [p for p in outside.rglob("*") if p.is_file()] == []


def test_tm_integ_1_table_properties_cant_choose_the_file_io_or_its_paths(tmp_path):
    """A table property names the FileIO class pyiceberg imports and instantiates (py-io-impl), its
    S3 endpoint (s3.endpoint) or where metadata is written (write.metadata.path): Strata ignores a
    table's properties for I/O and keeps every path under the destination."""
    store, dest, outside = _bucket(tmp_path)
    key, sch = _plant_catalog(store, tmp_path, location=store.uri("public/t"), properties={
        "py-io-impl": f"{__name__}.SpyIO", "write.metadata.path": f"file://{outside}/meta"})
    SpyIO.made = 0
    with pytest.raises(errors.PermanentStepError, match="outside its prefix"):
        _publish(store, key, sch)
    assert SpyIO.made == 0
    assert [p for p in outside.rglob("*") if p.is_file()] == []


def test_tm_integ_1_a_catalog_with_triggers_is_refused(tmp_path):
    """A trigger in the catalog file could rewrite a table's metadata location after Strata wrote it."""
    store, _, outside = _bucket(tmp_path)
    key, sch = _plant_catalog(store, tmp_path, location=store.uri("public/t"), sql=(
        "CREATE TRIGGER t AFTER UPDATE ON iceberg_tables BEGIN "
        f"UPDATE iceberg_tables SET metadata_location = 'file://{outside}/x.json'; END;"))
    with pytest.raises(errors.PermanentStepError, match="outside its prefix"):
        _publish(store, key, sch)


def test_an_honest_catalog_still_publishes_and_appends(tmp_path):
    store, dest, _ = _bucket(tmp_path)
    sch = D.schema_for(SCHEMA)
    for run in ("prn_1", "prn_2"):
        key = D.iceberg_part("public", "t", run, 0)
        store.put(key, D.parquet_bytes(D.to_table(sch, [(1,), (2,)], datetime.now(timezone.utc), run)))
        cat = D.IcebergCatalog(store)
        out = D.publish_iceberg(cat, store, "public", "t", run, [key], "incremental", sch)
        cat.save()
        n = cat.cat.load_table(("public", "t")).scan().to_arrow().num_rows
        cat.close()
        assert out["metadata_location"].startswith(store.uri() + "/")
    assert n == 4
