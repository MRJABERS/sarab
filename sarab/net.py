"""
Where `sarab watch` may send findings. A settings file, or a name in DNS that somebody changed, must not turn Sarab
into a way to reach machines inside a network, so private addresses need --allow-private. The addresses where cloud
providers hand out keys, and link-local ones, are always refused.

The address is checked at the moment of connecting, and the connection goes to exactly that address. Checking the name
first and connecting by name later would leave time to change what the name points to.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

TIMEOUT = 5
PRIVATE = "is a private address. If it is yours, add --allow-private"
_METADATA = frozenset(map(ipaddress.ip_address, (
    "169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200", "168.63.129.16", "192.0.0.192")))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class Refused(OSError):
    """An address that Sarab does not send to. Trying again does not help."""


def _inside(ip):
    """The address and any IPv4 address packed into it, because a router may unpack it."""
    found = [ip]
    if ip.version == 6:
        found += [ip.ipv4_mapped, ip.sixtofour, *(ip.teredo or ())]
        if ip in _NAT64:
            found.append(ipaddress.ip_address(int(ip) & 0xFFFFFFFF))
    return [i for i in found if i is not None]


def is_public(ip):
    packed = _inside(ip)[1:]
    return all(i.is_global for i in packed) if packed else ip.is_global


def check(ip, private=False, encrypted=True):
    """Raises Refused if Sarab must not send to this address."""
    ip = ipaddress.ip_address(str(ip).split("%")[0])
    if any(i in _METADATA or i.is_link_local or i.is_multicast or i.is_unspecified for i in _inside(ip)):
        raise Refused(f"{ip} is a link-local, cloud metadata or multicast address. Sarab never sends there")
    if not is_public(ip):
        if not private:
            raise Refused(f"{ip} {PRIVATE}")
    elif not encrypted:
        raise Refused(f"{ip} is on the internet, and this would send parts of your log there without encryption. "
                      "Use https:// or tls://")


def resolve(host, port, private=False, encrypted=True, kind=socket.SOCK_STREAM):
    """[(family, address)] for a name. One bad address is enough to refuse all of them."""
    found = [(family, address) for family, _, _, _, address in socket.getaddrinfo(host, port, type=kind)]
    for _, address in found:
        check(address[0], private, encrypted)
    return found


def connect(host, port, private=False, encrypted=True, timeout=TIMEOUT):
    problem = None
    for family, address in resolve(host, port, private, encrypted):
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(address)
            return sock
        except OSError as e:
            sock.close()
            problem = e
    raise problem or OSError("the name has no address")


def _context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2    # also where the system would accept older ones
    return context


def tls(sock, host):
    """Always checks the certificate and the name in it. There is no option to turn that off."""
    try:
        return _context().wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise


def is_closed(sock):
    """True if the other side has closed a connection that only Sarab writes to. A write would still seem to work."""
    before = sock.gettimeout()
    try:
        sock.setblocking(False)
        while data := sock.recv(4096):                  # a syslog server has nothing to say, so it is thrown away
            del data
        return True
    except (BlockingIOError, ssl.SSLWantReadError):
        return False
    except OSError:
        return True
    finally:
        sock.settimeout(before)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect could lead anywhere, also to a private address, so none is followed."""

    def redirect_request(self, *args):
        return None


class Poster:
    """Posts to one web address. str() of every problem is safe to print: the address of a webhook is a secret."""

    @staticmethod
    def parse(url):
        """(host, port, encrypted, stream), without asking the network anything."""
        try:
            parts = urlsplit(url)
            host, port = parts.hostname, parts.port
        except ValueError:
            parts = host = port = None
        if not host or parts.scheme not in ("https", "http") or not url.isascii() or re.search(r"\s", url):
            raise ValueError("The webhook must be an http or https address")
        if parts.username is not None or parts.password is not None:
            raise ValueError("The webhook address must not contain a user name or password")
        encrypted = parts.scheme == "https"
        return host, port or (443 if encrypted else 80), encrypted, True

    def __init__(self, url, private=False):
        self.host, self.port, self.encrypted, _ = self.parse(url)
        self.url, self.private, parts = url, private, urlsplit(url)
        self.secrets = sorted({s for s in (url, parts.path + "?" + parts.query, parts.path, parts.query)
                               if len(s) > 1}, key=len, reverse=True)
        poster = self

        def create(address, timeout=TIMEOUT, source_address=None):
            if address == (poster.host, poster.port):
                return connect(*address, poster.private, poster.encrypted, timeout)
            return socket.create_connection(address, timeout)       # the proxy that this computer is set up to use

        class Plain(http.client.HTTPConnection):
            def __init__(self, *args, **kw):
                super().__init__(*args, **kw)
                self._create_connection = create

        class Encrypted(http.client.HTTPSConnection):
            def __init__(self, *args, **kw):
                super().__init__(*args, **kw)
                self._create_connection = create

        class PlainHandler(urllib.request.HTTPHandler):
            def http_open(self, request):
                return self.do_open(Plain, request)

        class EncryptedHandler(urllib.request.HTTPSHandler):
            def https_open(self, request):
                return self.do_open(Encrypted, request, context=_context())

        self._open = urllib.request.build_opener(_NoRedirects, PlainHandler, EncryptedHandler).open
        try:                                            # behind a proxy the name may be unknown here
            resolve(self.host, self.port, private, self.encrypted)
        except Refused as e:
            raise ValueError(f"The webhook was refused: {e}.") from None
        except OSError:
            pass                                        # no network yet: it is checked again when sending

    def hide(self, text):
        for secret in self.secrets:
            text = text.replace(secret, "[hidden]")
        return text

    def post(self, body):
        """None if it arrived, or (the problem, seconds to wait or None, True if trying again can help)."""
        request = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})  # noqa: S310
        try:
            self._open(request, timeout=TIMEOUT).close()
            return None
        except urllib.error.HTTPError as e:
            e.close()
            wait = e.headers.get("Retry-After", "") if e.headers else ""
            if 300 <= e.code < 400:
                return f"error {e.code}: it points to another address, and Sarab does not follow", None, False
            return (f"error {e.code}", int(wait) if wait.isascii() and wait.isdigit() and len(wait) < 6 else None,
                    e.code in (408, 425, 429) or e.code >= 500)
        except urllib.error.URLError as e:
            return self.hide(str(e.reason)), None, not isinstance(e.reason, (Refused, ssl.SSLCertVerificationError))
        except (OSError, http.client.HTTPException, ValueError) as e:
            return self.hide(f"{type(e).__name__}: {e}"), None, True
