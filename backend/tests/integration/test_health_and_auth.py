import pytest


CSRF_HEADERS = {"X-Requested-With": "wifi-scanner"}


@pytest.mark.asyncio
async def test_health_endpoint_and_security_headers(client):
    response = await client.get("/api/v1/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload == {
        "status": "ok",
        "database": "ok",
        "version": "0.1.0",
        "phase": 1,
        "auth_configured": False,
        "auto_scan_enabled": False,
    }
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


@pytest.mark.asyncio
async def test_csrf_header_and_origin_enforcement(client):
    missing_header = await client.post("/api/v1/auth/setup", json={"passcode": "strong-pass-1"})
    assert missing_header.status_code == 403

    bad_origin = await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "strong-pass-1"},
        headers={**CSRF_HEADERS, "Origin": "https://evil.example"},
    )
    assert bad_origin.status_code == 403

    cross_site = await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "strong-pass-1"},
        headers={**CSRF_HEADERS, "Sec-Fetch-Site": "cross-site"},
    )
    assert cross_site.status_code == 403


@pytest.mark.asyncio
async def test_auth_setup_login_logout_flow(client):
    status_before = await client.get("/api/v1/auth/status")
    assert status_before.status_code == 200
    assert status_before.json() == {"is_configured": False, "is_authenticated": False}

    short_pass = await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "short"},
        headers=CSRF_HEADERS,
    )
    assert short_pass.status_code == 422

    setup_res = await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "correct-horse-battery"},
        headers=CSRF_HEADERS,
    )
    assert setup_res.status_code == 201
    assert setup_res.json()["is_configured"] is True
    assert setup_res.json()["is_authenticated"] is True
    set_cookie = setup_res.headers["set-cookie"].lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie

    duplicate_setup = await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "another-pass-123"},
        headers=CSRF_HEADERS,
    )
    assert duplicate_setup.status_code == 409

    status_authed = await client.get("/api/v1/auth/status")
    assert status_authed.json() == {"is_configured": True, "is_authenticated": True}

    logout_res = await client.post("/api/v1/auth/logout", headers=CSRF_HEADERS)
    assert logout_res.status_code == 200
    assert logout_res.json()["is_authenticated"] is False

    status_after_logout = await client.get("/api/v1/auth/status")
    assert status_after_logout.json() == {"is_configured": True, "is_authenticated": False}

    bad_login = await client.post(
        "/api/v1/auth/login",
        json={"passcode": "wrong-passcode-123"},
        headers=CSRF_HEADERS,
    )
    assert bad_login.status_code == 401

    good_login = await client.post(
        "/api/v1/auth/login",
        json={"passcode": "correct-horse-battery"},
        headers=CSRF_HEADERS,
    )
    assert good_login.status_code == 200
    assert good_login.json()["is_authenticated"] is True


@pytest.mark.asyncio
async def test_login_rate_limiting(client):
    await client.post(
        "/api/v1/auth/setup",
        json={"passcode": "valid-passcode-99"},
        headers=CSRF_HEADERS,
    )
    await client.post("/api/v1/auth/logout", headers=CSRF_HEADERS)

    for _ in range(10):
        res = await client.post(
            "/api/v1/auth/login",
            json={"passcode": "wrong-passcode-00"},
            headers=CSRF_HEADERS,
        )
        assert res.status_code == 401

    throttled = await client.post(
        "/api/v1/auth/login",
        json={"passcode": "valid-passcode-99"},
        headers=CSRF_HEADERS,
    )
    assert throttled.status_code == 429
