import time

import pytest
from fastapi.testclient import TestClient

from lab import INTELLIGENCE, Lab
from valai import capture, db, llm
from valai.app import create_app

PASSWORD = "correct-horse-battery"


def wait(client, seconds=150):
    end = time.time() + seconds
    while time.time() < end:
        if client.app.state.patrol.idle():
            return
        time.sleep(0.2)
    raise AssertionError("The background job did not finish")


@pytest.fixture
def store(tmp_path):
    db.init(tmp_path)
    return tmp_path


@pytest.fixture(scope="session")
def patrol(tmp_path_factory):
    """The whole demo, once: 50 complaints imported, every site captured in a real browser."""
    llm.find_model = lambda cfg: None  # results must not depend on a model that happens to be running here
    capture.NAV_TIMEOUT = 5000  # the deliberately slow demo site answers after 25 seconds
    lab = Lab()
    db.init(tmp_path_factory.mktemp("demo"))
    for e in INTELLIGENCE:
        db.conn().execute("INSERT INTO intel_entries(type,value,status,source,reliability,reason,at) VALUES(?,?,?,?,?,?,?)", (*e, db.now()))
    with TestClient(create_app(lab), headers={"X-VALAI": "1"}) as client:
        client.lab = lab
        assert client.post("/api/setup", json={"username": "chief", "password": PASSWORD}).status_code == 200
        r = client.post("/api/demo/sheet")
        assert r.status_code == 200, r.text
        wait(client)
        yield client
    lab.close()
