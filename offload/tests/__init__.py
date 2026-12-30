"""Every test writes offload's job index in a throwaway folder, never in the real ~/.config/offload. And each runs as on
a Mac that runs offload as the owner, also when offload runs these tests on one that doesn't."""
import atexit
import shutil
import tempfile

import worker
from offload import jobs

worker.OWN_USER = "/nonexistent"
_index_dir = tempfile.mkdtemp(prefix="offload-test-index.")
atexit.register(shutil.rmtree, _index_dir, True)
jobs.INDEX = _index_dir + "/jobs.json"
