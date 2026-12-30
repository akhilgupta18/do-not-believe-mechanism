"""Call private apps through Do Not Believe as an agent, with a key of its own (DPoP, RFC 9449).

Needs Python 3.9 or later and the `cryptography` package. Copy this file into your agent.

    from dnb_agent import DnbAgent
    dnb = DnbAgent("https://access.example.com", os.environ["DNB_CLIENT_ID"], os.environ["DNB_CLIENT_SECRET"])
    with dnb.open("https://tickets.apps.example.com/api/tickets?status=open") as res:
        print(res.read())
"""
import base64, hashlib, json, threading, time, urllib.error, urllib.parse, urllib.request, uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The next address would need a proof of its own."""

    def redirect_request(self, *args):
        return None


class DnbAgent:
    def __init__(self, url, client_id, client_secret, delegation_id=None):
        self.url, self.client_id, self.client_secret, self.delegation_id = url.rstrip("/"), client_id, client_secret, delegation_id
        # The key lives only in this process: a token copied from a log or from the network is useless without it.
        # nosemgrep: insufficient-ec-key-size -- P-256 is the key of ES256, which DPoP uses (RFC 9449)
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._token, self._until, self._lock = None, 0, threading.Lock()
        self._opener = urllib.request.build_opener(_NoRedirect)

    def proof(self, method, url, token=None):
        """A fresh proof for one request."""
        n = self._key.public_key().public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "x": _b64(n.x.to_bytes(32, "big")), "y": _b64(n.y.to_bytes(32, "big"))}
        u = urllib.parse.urlsplit(url)
        claims = {"jti": str(uuid.uuid4()), "htm": method, "htu": f"{u.scheme}://{u.netloc}{u.path or '/'}", "iat": int(time.time())}
        if token:
            claims["ath"] = _b64(hashlib.sha256(token.encode()).digest())
        text = ".".join(_b64(json.dumps(x).encode()) for x in ({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}, claims))
        r, s = decode_dss_signature(self._key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))
        return text + "." + _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    def token(self):
        """An access token, reused until shortly before it ends. Threads share one request for it."""
        with self._lock:
            if time.time() >= self._until:
                self._new_token()
            return self._token

    def _new_token(self):
        url = self.url + "/oauth2/token"
        form = {"grant_type": "client_credentials", **({"delegation_id": self.delegation_id} if self.delegation_id else {})}
        basic = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
        req = urllib.request.Request(url, urllib.parse.urlencode(form).encode(), {"DPoP": self.proof("POST", url), "Authorization": "Basic " + basic})
        try:
            with self._opener.open(req) as res:
                t = json.load(res)
        except urllib.error.HTTPError as e:
            raise RuntimeError("No token: " + json.load(e).get("error_description", str(e.code))) from None
        self._token, self._until = t["access_token"], time.time() + max(0, t["expires_in"] - 30)

    def open(self, url, data=None, headers=None, method=None):
        """Like urllib.request.urlopen(). An Authorization header of your own (the app's API key) reaches the app."""
        method, headers = method or ("POST" if data is not None else "GET"), headers or {}
        ours = "Proxy-Authorization" if any(h.lower() == "authorization" for h in headers) else "Authorization"
        if ours == "Proxy-Authorization" and urllib.parse.urlsplit(url).scheme == "https" and urllib.request.getproxies().get("https") and not urllib.request.proxy_bypass(urllib.parse.urlsplit(url).hostname or ""):
            # Python would hand this header to your company's proxy, in clear text, instead of to DNB.
            raise RuntimeError("A proxy (HTTPS_PROXY) is set: with an Authorization header of your own, add DNB's apps domain to NO_PROXY")
        for again in (False, True):
            token = self.token()
            own = {ours: "DPoP " + token, "DPoP": self.proof(method, url, token)}
            try:
                return self._opener.open(urllib.request.Request(url, data, {**headers, **own}, method=method))
            except urllib.error.HTTPError as e:
                # The token was ended early (the agent was stopped and started again, or its secret changed): a new one, once.
                why = e.headers.get("WWW-Authenticate") or ""
                if e.code != 401 or 'realm="dnb-agent"' not in why or "invalid_token" not in why:
                    raise
                with self._lock:
                    if self._token == token:
                        self._until = 0
                if again or not (data is None or isinstance(data, bytes)):  # a stream can't be sent twice
                    raise
