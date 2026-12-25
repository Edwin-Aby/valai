"""Local forward proxy that every browser request must pass through.

Complaint links are untrusted. The proxy resolves each name itself, refuses anything that is not a public
address, connects to the exact address it checked, and allows only GET and HEAD over plain HTTP. This also
covers redirects and sub-resources, which page-level hooks can miss.
"""

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

LAB_SUFFIX = ".example"  # reserved for documentation (RFC 2606); can never be a real site


class Blocked(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


async def public_addresses(host, port):
    """Resolve a host and return only public addresses."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise Blocked("dns_failure") from None
    found = [i[4][0].split("%")[0] for i in infos]
    if not found or not all(is_public(a) for a in found):
        raise Blocked("private_address")
    return found


def is_public(address):
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


class GuardProxy:
    def __init__(self, lab=None, internet=True):
        self.lab, self.internet = lab, internet
        self.errors, self.addresses = {}, {}
        self._tasks = set()

    async def __aenter__(self):
        self.server = await asyncio.start_server(self._accept, "127.0.0.1", 0, limit=262144)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self.server.close()
        for t in list(self._tasks):
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _accept(self, reader, writer):
        task = asyncio.current_task()
        self._tasks.add(task)
        try:
            await self._serve(reader, writer)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            pass
        except asyncio.CancelledError:
            pass
        finally:
            self._tasks.discard(task)
            writer.close()

    async def _connect(self, host, port):
        host = host.lower().rstrip(".")
        try:
            if host.endswith(LAB_SUFFIX):
                if not self.lab or not self.lab.knows(host):
                    raise Blocked("dns_failure")
                return await asyncio.open_connection("127.0.0.1", self.lab.port)
            if not self.internet:
                raise Blocked("offline")
            addresses = await asyncio.wait_for(public_addresses(host, port), 10)
            for i, address in enumerate(addresses):
                try:
                    streams = await asyncio.wait_for(asyncio.open_connection(address, port), 10)
                    self.addresses[host] = address
                    return streams
                except (OSError, TimeoutError):
                    if i == len(addresses) - 1:
                        raise
        except Blocked as e:
            self.errors[host] = e.reason
            raise
        except TimeoutError:
            self.errors[host] = "timeout"
            raise Blocked("timeout") from None
        except OSError:
            self.errors[host] = "unreachable"
            raise Blocked("unreachable") from None

    async def _serve(self, reader, writer):
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        line, _, rest = head.partition(b"\r\n")
        try:
            method, target, _ = line.decode("latin-1").split(" ", 2)
            tunnel = method == "CONNECT"
            u = urlsplit("//" + target if tunnel else target)
            host, port = u.hostname, u.port or (443 if tunnel else 80)
            if not host:
                raise ValueError
        except ValueError:
            return await self._refuse(writer, 400, "bad_request")
        if not tunnel and method not in ("GET", "HEAD"):
            return await self._refuse(writer, 405, "write_blocked")
        try:
            up_reader, up_writer = await self._connect(host, port)
        except Blocked as e:
            return await self._refuse(writer, 502, e.reason)
        try:
            if tunnel:
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                drop = (b"connection:", b"proxy-connection:", b"keep-alive:")
                headers = [h for h in rest.split(b"\r\n") if h and not h.lower().startswith(drop)]
                up_writer.write(
                    f"{method} {path} HTTP/1.1\r\n".encode("latin-1")
                    + b"".join(h + b"\r\n" for h in headers) + b"Connection: close\r\n\r\n"
                )
            pumps = [asyncio.create_task(self._pump(reader, up_writer)),
                     asyncio.create_task(self._pump(up_reader, writer))]
            try:
                if tunnel:
                    await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
                else:
                    await pumps[1]
            finally:
                for p in pumps:
                    p.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        finally:
            up_writer.close()

    @staticmethod
    async def _pump(src, dst):
        while data := await src.read(65536):
            dst.write(data)
            await dst.drain()

    @staticmethod
    async def _refuse(writer, status, reason):
        writer.write(f"HTTP/1.1 {status} Blocked\r\nX-Valai-Blocked: {reason}\r\n"
                     "Content-Length: 0\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
