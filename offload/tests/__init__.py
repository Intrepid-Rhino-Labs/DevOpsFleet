"""Every test writes offload's job index in a throwaway folder, never in the real ~/.config/offload."""
import atexit
import shutil
import tempfile

from offload import jobs

_index_dir = tempfile.mkdtemp(prefix="offload-test-index.")
atexit.register(shutil.rmtree, _index_dir, True)
jobs.INDEX = _index_dir + "/jobs.json"
