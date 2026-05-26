import base64
import json
import ssl
import urllib.error
import urllib.request
from http.cookies import SimpleCookie
import time

SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE


def send_request(method, url, payload=None, headers=None, cookies=None):
    headers = headers.copy() if headers else {}
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")

    if cookies:
        cookie_header = "; ".join(f"{name}={value}" for name, value in cookies.items())
        headers["Cookie"] = cookie_header

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        response = urllib.request.urlopen(request, context=SSL_CONTEXT)
    except urllib.error.HTTPError as error:
        response = error

    body = response.read().decode("utf-8", errors="ignore")
    try:
        body_json = json.loads(body) if body else None
    except json.JSONDecodeError:
        body_json = body

    return response.getcode(), body_json, response.headers


def parse_set_cookie_headers(headers):
    cookies = {}
    if not headers:
        return cookies

    raw_values = []
    if hasattr(headers, "get_all"):
        raw_values = headers.get_all("Set-Cookie") or []
    else:
        value = headers.get("Set-Cookie")
        if value:
            raw_values = [value]

    for raw in raw_values:
        cookie = SimpleCookie()
        cookie.load(raw)
        for name, morsel in cookie.items():
            cookies[name] = morsel.value
    return cookies


def login(url, payload):
    print(f"Logging in to {url}")
    status, body, headers = send_request("POST", url, payload=payload)
    cookies = parse_set_cookie_headers(headers)
    access_token = None
    if isinstance(body, dict):
        access_token = body.get("token") or body.get("accessToken") or body.get("access_token")
    if not access_token:
        print("Unable to read access token from login response.")
        print("Response body:", body)
    return status, access_token, cookies, body


def call_protected(url, token, cookies=None):
    print(f"Calling protected endpoint: {url}")
    headers = {"Authorization": f"Bearer {token}"}
    return send_request("GET", url, headers=headers, cookies=cookies)


def refresh_token(url, cookies):
    print(f"Refreshing token at {url}")
    status, body, headers = send_request("POST", url, headers={}, cookies=cookies)
    cookies = {**cookies, **parse_set_cookie_headers(headers)}
    access_token = None
    if isinstance(body, dict):
        access_token = body.get("token") or body.get("accessToken") or body.get("access_token")
    if not access_token:
        print("Unable to read access token from refresh response.")
        print("Response body:", body)
    return status, access_token, cookies, body


def tamper_jwt(token):
    if not token or token.count(".") != 2:
        return token
    header_b64, payload_b64, signature = token.split(".")
    payload_bytes = base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
    payload = json.loads(payload_bytes)
    # payload["user"] = "tampered-user"
    payload["profile"] = "tampered-profile"
    new_payload_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    new_payload_b64 = new_payload_b64.decode("utf-8").rstrip("=")
    return f"{header_b64}.{new_payload_b64}.{signature}"


def main():
    login_url = "https://localhost:7112/api/auth/login"
    refresh_url = "https://localhost:7112/api/auth/refresh"
    protected_url = "https://localhost:7112/api/other/protected"

    login_payload = {
        "email": "test@example.com",
        "password": "EstaEsMiClave",
        "twoFactorCode": "none",
        "twoFactorRecoveryCode": "none",
    }

    status, access_token, cookies, login_body = login(login_url, login_payload)
    print("Login status:", status)
    print("Login body:", json.dumps(login_body, indent=2, ensure_ascii=False) if isinstance(login_body, dict) else login_body)
    print("Cookies:", cookies)

    if not access_token:
        print("Login failed, exiting.")
        return

    status, protected_body, protected_headers = call_protected(protected_url, access_token, cookies=cookies)
    print("Protected status:", status)
    print("Protected body:", json.dumps(protected_body, indent=2, ensure_ascii=False) if isinstance(protected_body, dict) else protected_body)

    if status in (401, 403):
        status, access_token, cookies, refresh_body = refresh_token(refresh_url, cookies)
        print("Refresh status:", status)
        print("Refresh body:", json.dumps(refresh_body, indent=2, ensure_ascii=False) if isinstance(refresh_body, dict) else refresh_body)
        print("Updated cookies after refresh:", cookies)

        if access_token:
            status, protected_body, protected_headers = call_protected(protected_url, access_token, cookies=cookies)
            print("Protected status after refresh:", status)
            print("Protected body after refresh:", json.dumps(protected_body, indent=2, ensure_ascii=False) if isinstance(protected_body, dict) else protected_body)
        else:
            print("Refresh did not return a valid access token. Exiting.")
            return
    
    ## ---------------------------------------------------

    print("\nWaiting for token to expire...\n")
    delay = 120
    time.sleep(delay)

    status, protected_body, protected_headers = call_protected(protected_url, access_token, cookies=cookies)
    print("Protected status:", status)
    print("Protected body:", json.dumps(protected_body, indent=2, ensure_ascii=False) if isinstance(protected_body, dict) else protected_body)


    if status in (401, 403):
        status, access_token, cookies, refresh_body = refresh_token(refresh_url, cookies)
        print("Refresh status:", status)
        print("Refresh body:", json.dumps(refresh_body, indent=2, ensure_ascii=False) if isinstance(refresh_body, dict) else refresh_body)
        print("Updated cookies after refresh:", cookies)

        if access_token:
            status, protected_body, protected_headers = call_protected(protected_url, access_token, cookies=cookies)
            print("Protected status after refresh:", status)
            print("Protected body after refresh:", json.dumps(protected_body, indent=2, ensure_ascii=False) if isinstance(protected_body, dict) else protected_body)
        else:
            print("Refresh did not return a valid access token. Exiting.")
            return

    print("\nTampering with JWT and retrying protected endpoint...")
    tampered_token = tamper_jwt(access_token)
    print("Tampered token:", tampered_token)
    status, tampered_body, _ = call_protected(protected_url, tampered_token, cookies=cookies)
    print("Protected status with tampered JWT:", status)
    print("Protected body with tampered JWT:", json.dumps(tampered_body, indent=2, ensure_ascii=False) if isinstance(tampered_body, dict) else tampered_body)


if __name__ == "__main__":
    main()
