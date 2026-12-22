"""Every test run gets its own empty data folder, so the tests also work on a machine without an installation."""
import os
import tempfile

_map = tempfile.TemporaryDirectory(prefix="aiv-tests-")
os.environ.update({"DB": os.path.join(_map.name, "verslag2.db"), "AIV_DATA": _map.name, "AIV_ENV": os.path.join(_map.name, "none.env")})
