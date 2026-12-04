import os
from pathlib import Path

import uvicorn
from alembic import command
from alembic.config import Config

root = Path(__file__).resolve().parents[1]
os.chdir(root)
output = Path(os.environ["ADG_E2E_OUTPUT"]).resolve()
output.mkdir(parents=True, exist_ok=True)
os.environ["ADG_DATABASE_URL"] = f"sqlite:///{(output / 'test.db').as_posix()}"
os.environ["ADG_DEV_MAIL"] = str(output / "mail")
os.environ["ADG_ORIGIN"] = "http://127.0.0.1:5179"
os.environ.pop("ADG_SMTP_HOST", None)
command.upgrade(Config("alembic.ini"), "head")
uvicorn.run("backend.main:create_app", factory=True, host="127.0.0.1", port=8101)
