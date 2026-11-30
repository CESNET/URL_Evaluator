import re

import pytest

from tests.factories import insert_content, insert_url

ANALYST = {"REMOTE_USER": "alice"}
URL = "http://evil.test/a.sh"


@pytest.fixture
def client(web_app):
    """Web client with CSRF protection on, as in production."""
    web_app.app.config.update(WTF_CSRF_ENABLED=True)
    return web_app.app.test_client()


def _token(page):
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


@pytest.mark.parametrize("path, data", [
    ("/", {"add-url": "http://new.test/x"}),                         # bulk add of URLs
    ("/sandbox/submit/1", {"url": URL, "environment_id": "330"}),    # sample to Hybrid Analysis
    ("/bulk_edit_action", {"class": "harmless", "urls": URL}),
    ("/edit_detail?url=" + URL, {"class": "harmless"}),
])
def test_post_without_token_is_rejected(client, db, path, data):
    insert_url(db, URL)

    response = client.post(path, data=data, environ_base=ANALYST)

    assert response.status_code == 400 and "CSRF" in response.get_json()["error"]
    assert db.execute("SELECT COUNT(*) FROM urls").fetchone()[0] == 1


def test_post_with_token_from_the_page_is_accepted(client, db):
    page = client.get("/", environ_base=ANALYST).get_data(as_text=True)

    response = client.post("/", data={"add-url": "http://new.test/x", "csrf_token": _token(page)},
                           environ_base=ANALYST)

    assert response.status_code == 200
    assert db.execute("SELECT url FROM urls").fetchall() == [("http://new.test/x",)]


def test_every_post_form_carries_the_token(client, db, content_dir):
    insert_url(db, URL, evaluated="yes")
    insert_content(db, content_dir=content_dir)
    pages = [client.get(path, environ_base=ANALYST).get_data(as_text=True)
             for path in ("/", f"/detail?url={URL}", f"/detail?url={URL}&tab=sandbox", f"/edit_detail?url={URL}")]

    for page in pages:
        forms = re.findall(r'<form\b[^>]*method="post"[^>]*>(.*?)</form>', page, re.S | re.I)
        assert forms and all('name="csrf_token"' in form for form in forms)


def test_sample_download_needs_no_login_nor_token(client, db, content_dir):
    content_id = insert_content(db, content_dir=content_dir)

    assert client.get(f"/content/download/{content_id}").status_code == 200
