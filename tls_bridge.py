"""Loopback TCP to TLS for SOCKS servers. No plaintext upstream fallback."""
import asyncio
import ssl
import threading


class TLSBridge:
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.servers = {}
        self.context = ssl.create_default_context()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()

    async def relay(self, reader, writer, spec):
        host, port, sni, insecure = spec
        upstream = None
        tasks = []

        async def copy(src, dst):
            while data := await src.read(65536):
                dst.write(data)
                await dst.drain()

        try:
            ctx = self.context
            if insecure:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            remote, upstream = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni), 12)
            tasks = [asyncio.create_task(copy(reader, upstream)),
                     asyncio.create_task(copy(remote, writer))]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            writer.close()
            if upstream:
                upstream.close()

    async def configure(self, specs):
        for key in set(self.servers) - set(specs):
            server = self.servers.pop(key)
            server.close()
            await server.wait_closed()
        for spec in specs:
            if spec not in self.servers:
                self.servers[spec] = await asyncio.start_server(
                    lambda r,w,s=spec: self.relay(r,w,s), '127.0.0.1', 0)
        return {k:v.sockets[0].getsockname()[1] for k,v in self.servers.items()}

    def update(self, specs):
        return asyncio.run_coroutine_threadsafe(self.configure(specs), self.loop).result(5)
