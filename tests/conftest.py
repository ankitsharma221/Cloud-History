"""Test settings, applied before any project module is imported.

Tests get their own empty database and always run in sandbox mode, so they can never change a real
database or read a real AWS account, whatever the local .env file says.
"""

import atexit
import os
import shutil
import tempfile

_folder = tempfile.mkdtemp(prefix="archaeologist-tests-")
atexit.register(shutil.rmtree, _folder, ignore_errors=True)
os.environ["DATABASE_URL"] = f"sqlite:///{_folder}/test.db"
os.environ["APP_ENV"] = "development"
